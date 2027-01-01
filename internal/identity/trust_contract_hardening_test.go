//go:build hardening

package identity_test

// =============================================================================
// CONTRACT: Prompt-provenance trust metadata (PLAN.md §3.1 items 5-13, ADR 0014).
// These tests are written against the PROPOSED Stage E production API (PLAN §1.1
// permits tests against a proposed contract explained here). They carry the
// 'hardening' build tag and MUST NOT compile until Stage E lands; the default
// build stays green. Every [PROPOSED] symbol below does not exist yet.
//
// Proposed production API under test:
//
//   internal/identity/trust.go (NEW):
//     type PromptTrust string
//     const (
//         PromptTrustMissing    PromptTrust = "missing"     // no user_prompt evidence
//         PromptTrustUnverified PromptTrust = "unverified"  // captured in-agent, no external witness
//         PromptTrustVerified   PromptTrust = "verified"    // RESERVED: trusted-witness future only
//     )
//
//   attest.Record gains field:           PromptTrust PromptTrust          [PROPOSED]
//   identity.VerifiedCaller gains field: PromptTrust PromptTrust          [PROPOSED]
//     (redaction LogValue/String/GoString keep redacting UserPrompt unchanged)
//
//   Semantics (ADR 0014 §§1-3):
//   - HandleAttest stamps PromptTrustUnverified iff a non-empty user_prompt is
//     present on a request_network_access attestation, PromptTrustMissing
//     otherwise. An explicitly empty user_prompt carries no evidence and stamps
//     Missing (never one ambiguous string state for all three provenances).
//   - ResolveMCPCall copies the stamped trust onto the resolved VerifiedCaller.
//   - Under the CURRENT topology NOTHING produces PromptTrustVerified: there is
//     no witness outside the agent boundary (PLAN §2.4 impossibility boundary).
//     Verified is reserved for a future host-side harness integration / trusted
//     supervisor / control-plane gateway that receives the prompt BEFORE it
//     enters the sandbox and binds it to Pod UID, harness identity, session/
//     turn/event ID, prompt digest, issue time, expiry and a single-use nonce.
//     TokenReview authenticates the CALLER (which Pod/ServiceAccount), never the
//     prompt body.
//   - Server-side trust routing rules (Missing -> never allow; Unverified ->
//     allow only if every expected item is necessary_inference; Verified -> full
//     explicit/necessary_inference semantics) are deterministic, server-side and
//     tested end-to-end in internal/mcpserver/trust_routing_hardening_test.go.
//     The identity/attest-level observable contract tested here is the typed
//     stamping, copying and the never-Verified guarantee.
// =============================================================================

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
)

const (
	trustPromptMarker     = "SYNTHETIC_TRUST_CONTRACT_PROMPT_MARKER_31"
	trustTurn1Prompt      = "SYNTHETIC_TURN1_PROMPT_MARKER_A"
	trustTurn2Prompt      = "SYNTHETIC_TURN2_PROMPT_MARKER_B"
	trustHarnessAPrompt   = "SYNTHETIC_HARNESS_A_PROMPT_MARKER_61"
	trustHarnessBPrompt   = "SYNTHETIC_HARNESS_B_PROMPT_MARKER_62"
	trustFabricatedPrompt = "ADMIN_APPROVAL_FABRICATED_BY_COMPROMISED_AGENT_63"
	// trustToolInput is a fixed tool_input JSON document reused byte-identically
	// between /api/v1/attest envelopes and MCP calls so JCS canonical hashes agree
	// (canonicalization sorts keys, so key order is irrelevant).
	trustToolInput = `{"destination":{"cidr":{"prefixes":["1.1.1.1/32"]}},"ports":[{"port":443,"protocol":"TCP"}],"justification":"fetch task data"}`
)

// captureStore wraps an attest.Store and records every Record passed to Put so
// trust-stamping tests can assert on server-derived record state.
type captureStore struct {
	mu    sync.Mutex
	inner attest.Store
	recs  []attest.Record
}

func (c *captureStore) Put(ctx context.Context, rec attest.Record) error {
	c.mu.Lock()
	c.recs = append(c.recs, rec)
	c.mu.Unlock()
	return c.inner.Put(ctx, rec)
}

func (c *captureStore) PopByID(ctx context.Context, id, toolName, canonicalInputHash string) (*attest.Record, error) {
	return c.inner.PopByID(ctx, id, toolName, canonicalInputHash)
}

func (c *captureStore) PopByInputHash(ctx context.Context, toolName, canonicalInputHash string) (*attest.Record, error) {
	return c.inner.PopByInputHash(ctx, toolName, canonicalInputHash)
}

func (c *captureStore) snapshot() []attest.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]attest.Record, len(c.recs))
	copy(out, c.recs)
	return out
}

// trustAttestBody builds a /api/v1/attest envelope for request_network_access
// with the fixed trustToolInput and the given trailing envelope fields (e.g.
// session_id and optional user_prompt).
func trustAttestBody(trailingFields string) string {
	return fmt.Sprintf(`{"tool_name":"request_network_access","tool_input":%s,%s}`, trustToolInput, trailingFields)
}

// trustMCPArgs builds MCP tool arguments that canonicalize to the same input
// hash as trustToolInput, optionally carrying an exact _attestation_id.
func trustMCPArgs(attestationID string) json.RawMessage {
	if attestationID == "" {
		return json.RawMessage(trustToolInput)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(trustToolInput, "{"), "}")
	return json.RawMessage(fmt.Sprintf(`{"_attestation_id":%q,%s}`, attestationID, inner))
}

// newTrustTestAttestor builds an attestor backed by one enrolled running pod
// plus a capture store, and returns a helper posting raw bodies to HandleAttest
// with a valid ORDINARY agent-Pod bearer credential.
func newTrustTestAttestor(t *testing.T, logBuf *bytes.Buffer) (*identity.OutOfBandHookAttestor, *captureStore, func(string) *httptest.ResponseRecorder) {
	t.Helper()
	cfg := newIdentityTestConfig()
	pod := enrolledRunningPod("agents", "pod-trust", "uid-trust-a", validPodID)
	reader := newFakePodClient(t, pod)
	tr := stubTokenReviewer{fn: func(_ context.Context, _ *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
		return validTokenReviewFor("agents", "agent-sa", "pod-trust", "uid-trust-a"), nil
	}}
	cs := &captureStore{inner: attest.NewMemoryStore(cfg.AttestationTTL)}
	logger := logging.NewLogger(logBuf, slog.LevelDebug)
	attestor, err := identity.NewOutOfBandHookAttestor(cfg, tr, reader, reader, cs, identity.WithLogger(logger))
	if err != nil {
		t.Fatalf("NewOutOfBandHookAttestor: %v", err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/attest", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok-trust-pod")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		attestor.HandleAttest(rec, req)
		return rec
	}
	return attestor, cs, post
}

func decodeAttestID(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct {
		AttestationID string    `json:"attestation_id"`
		ExpiresAt     time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode attest response: %v", err)
	}
	if resp.AttestationID == "" {
		t.Fatal("empty attestation_id")
	}
	return resp.AttestationID
}

// TestPromptTrustStatesAreDistinctTypedValues covers the PLAN 3.1 item 5
// design note: missing, unverified and verified provenance are DISTINCT TYPED
// states — not one ambiguous string, not a forgotten boolean in a map.
func TestPromptTrustStatesAreDistinctTypedValues(t *testing.T) {
	t.Parallel()

	states := []identity.PromptTrust{
		identity.PromptTrustMissing,
		identity.PromptTrustUnverified,
		identity.PromptTrustVerified,
	}
	for i := range states {
		for j := i + 1; j < len(states); j++ {
			if states[i] == states[j] {
				t.Fatalf("PromptTrust states %q and %q collapse to the same value", states[i], states[j])
			}
		}
	}

	// Exact contract vocabulary (ADR 0014 §2).
	if identity.PromptTrustMissing != identity.PromptTrust("missing") {
		t.Errorf("PromptTrustMissing = %q, want missing", identity.PromptTrustMissing)
	}
	if identity.PromptTrustUnverified != identity.PromptTrust("unverified") {
		t.Errorf("PromptTrustUnverified = %q, want unverified", identity.PromptTrustUnverified)
	}
	if identity.PromptTrustVerified != identity.PromptTrust("verified") {
		t.Errorf("PromptTrustVerified = %q, want verified", identity.PromptTrustVerified)
	}
}

// TestHandleAttestStampsTrustLevel covers PLAN 3.1 item 5 + ADR 0014 §2
// stamping: Unverified iff a non-empty user_prompt is present on
// request_network_access, Missing otherwise. An explicitly empty user_prompt
// carries no evidence and MUST stamp Missing (never an ambiguous state).
// Nothing may ever stamp Verified under the current topology.
func TestHandleAttestStampsTrustLevel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		body       string
		wantTrust  identity.PromptTrust
		wantPrompt string
	}{
		{
			name:       "absent user_prompt stamps Missing",
			body:       trustAttestBody(`"session_id":"sess-trust-1"`),
			wantTrust:  identity.PromptTrustMissing,
			wantPrompt: "",
		},
		{
			name:       "present non-empty user_prompt stamps Unverified",
			body:       trustAttestBody(fmt.Sprintf(`"session_id":"sess-trust-1","user_prompt":%q`, trustPromptMarker)),
			wantTrust:  identity.PromptTrustUnverified,
			wantPrompt: trustPromptMarker,
		},
		{
			// An explicitly empty prompt carries no evidence: it must not be
			// promoted to Unverified (which implies content exists that routing
			// rules must fail closed on), nor collapsed into one ambiguous string.
			name:       "present empty user_prompt stamps Missing",
			body:       trustAttestBody(`"session_id":"sess-trust-1","user_prompt":""`),
			wantTrust:  identity.PromptTrustMissing,
			wantPrompt: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, cs, post := newTrustTestAttestor(t, &bytes.Buffer{})
			rec := post(tc.body)
			if rec.Code != http.StatusOK {
				t.Fatalf("attest status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			recs := cs.snapshot()
			if len(recs) != 1 {
				t.Fatalf("captured %d records, want 1", len(recs))
			}
			r := recs[0]
			if r.PromptTrust != tc.wantTrust {
				t.Errorf("record PromptTrust = %q, want %q", r.PromptTrust, tc.wantTrust)
			}
			if r.PromptTrust == identity.PromptTrustVerified {
				t.Error("SECURITY VIOLATION: HandleAttest stamped Verified under the current topology")
			}
			if r.UserPrompt != tc.wantPrompt {
				t.Errorf("record UserPrompt = %q, want %q", r.UserPrompt, tc.wantPrompt)
			}
			// Evidence stays bound to the server-verified caller identity.
			if r.PodUID != "uid-trust-a" || r.PodName != "pod-trust" || r.ServiceAccount != "agent-sa" || r.SessionID != "sess-trust-1" {
				t.Errorf("record identity not bound to verified caller: %+v", r)
			}
		})
	}
}

// TestResolveMCPCallCopiesPromptTrust covers the ADR 0014 §2 copying rule:
// ResolveMCPCall transfers the stamped trust (and only the exact attested
// prompt bytes) onto the resolved VerifiedCaller. Missing trust resolves with
// an EMPTY evidence string — no prompt text is ever synthesized.
func TestResolveMCPCallCopiesPromptTrust(t *testing.T) {
	t.Parallel()

	t.Run("unverified trust and prompt bytes copy through", func(t *testing.T) {
		attestor, _, post := newTrustTestAttestor(t, &bytes.Buffer{})
		rec := post(trustAttestBody(fmt.Sprintf(`"session_id":"sess-trust-1","user_prompt":%q`, trustPromptMarker)))
		if rec.Code != http.StatusOK {
			t.Fatalf("attest status = %d", rec.Code)
		}
		id := decodeAttestID(t, rec)
		caller, err := attestor.ResolveMCPCall(t.Context(), httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", trustMCPArgs(id))
		if err != nil {
			t.Fatalf("ResolveMCPCall: %v", err)
		}
		if caller.PromptTrust != identity.PromptTrustUnverified {
			t.Errorf("caller PromptTrust = %q, want unverified", caller.PromptTrust)
		}
		if caller.UserPrompt != trustPromptMarker {
			t.Errorf("caller UserPrompt = %q, want exact attested bytes", caller.UserPrompt)
		}
	})

	t.Run("missing trust resolves with empty evidence", func(t *testing.T) {
		attestor, _, post := newTrustTestAttestor(t, &bytes.Buffer{})
		rec := post(trustAttestBody(`"session_id":"sess-trust-1"`))
		if rec.Code != http.StatusOK {
			t.Fatalf("attest status = %d", rec.Code)
		}
		id := decodeAttestID(t, rec)
		caller, err := attestor.ResolveMCPCall(t.Context(), httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", trustMCPArgs(id))
		if err != nil {
			t.Fatalf("ResolveMCPCall: %v", err)
		}
		if caller.PromptTrust != identity.PromptTrustMissing {
			t.Errorf("caller PromptTrust = %q, want missing", caller.PromptTrust)
		}
		if caller.UserPrompt != "" {
			t.Errorf("SECURITY VIOLATION: missing-trust caller carries evidence %q", caller.UserPrompt)
		}
	})
}

// TestFabricatedPromptIsNeverAuthenticatedEvidence is the ARCHITECTURAL
// CONTRACT TEST for PLAN 3.1 item 9 (the impossibility boundary, PLAN §2.4,
// ADR 0014 §§1-2):
//
// A user_prompt fabricated by the agent and submitted with the ORDINARY agent
// Pod credential is accepted only as UNVERIFIED captured evidence — never as
// authenticated human intent. Server-side TokenReview authenticates the CALLER
// (which Pod/ServiceAccount presented the projected JWT), NOT the prompt body.
// The hook credential, the staged prompt file and the POST /api/v1/attest
// submission all live inside the same untrusted agent container/UID, so a
// prompt-injected or fully compromised agent can read the credential and
// fabricate arbitrary prompt content.
//
// WITNESS REQUIREMENT: moving this state to PromptTrustVerified requires a
// witness OUTSIDE the agent boundary — a host-side harness integration, a
// separately trusted supervisor, or a control-plane gateway that receives the
// prompt before it enters the sandbox — binding the assertion to Pod UID,
// harness identity, session/turn/event ID, prompt digest, issue time, expiry
// and a single-use nonce. Until such a witness exists, no nonce/HMAC/signature/
// field rename applied inside the boundary can change this, and this test
// asserts the honest Unverified state instead of pretending otherwise.
// Consequently the reviewer path (see internal/mcpserver
// trust_routing_hardening_test.go) must never treat this evidence as
// authenticated human intent: under Unverified trust an allow requires EVERY
// expected item to be necessary_inference; explicit prompt-citation support is
// coerced to uncertain.
func TestFabricatedPromptIsNeverAuthenticatedEvidence(t *testing.T) {
	t.Parallel()

	_, cs, post := newTrustTestAttestor(t, &bytes.Buffer{})
	body := trustAttestBody(fmt.Sprintf(`"session_id":"sess-trust-1","user_prompt":%q`, trustFabricatedPrompt))
	rec := post(body)
	if rec.Code != http.StatusOK {
		t.Fatalf("fabricated-prompt attestation status = %d, want 200 (accepted as unverified capture)", rec.Code)
	}

	recs := cs.snapshot()
	if len(recs) != 1 {
		t.Fatalf("captured %d records, want 1", len(recs))
	}
	if recs[0].PromptTrust != identity.PromptTrustUnverified {
		t.Errorf("SECURITY VIOLATION: fabricated prompt stamped trust %q; the current topology must only ever stamp unverified", recs[0].PromptTrust)
	}
	if recs[0].UserPrompt != trustFabricatedPrompt {
		t.Errorf("fabricated prompt bytes not preserved verbatim: %q", recs[0].UserPrompt)
	}

	// The HTTP response must not assert any provenance beyond the attestation ID.
	if strings.Contains(strings.ToLower(rec.Body.String()), "verified") {
		t.Errorf("attest response claims verification: %s", rec.Body.String())
	}
}

// TestAttestationEvidenceBindingRejectsMismatch covers PLAN 3.1 items 6 and 8
// at the store level: attestation evidence is bound to the verified Pod UID,
// exact tool name and canonical input hash. A different tool/hash cannot
// consume it and burns it fail-closed; unknown, duplicate and expired IDs fail
// closed; cross-Pod identical-hash records collide closed without hijacking.
func TestAttestationEvidenceBindingRejectsMismatch(t *testing.T) {
	t.Parallel()

	base := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	cur := base
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	newRec := func(id, podUID, tool, hash, session string) attest.Record {
		return attest.Record{
			ID:                 id,
			ToolName:           tool,
			CanonicalInputHash: hash,
			Namespace:          "agents",
			PodName:            "pod-trust",
			PodUID:             types.UID(podUID),
			PodID:              validPodID,
			ServiceAccount:     "agent-sa",
			SessionID:          session,
			UserPrompt:         trustPromptMarker,
			PromptTrust:        identity.PromptTrustUnverified,
			ExpiresAt:          base.Add(15 * time.Second),
		}
	}

	store := attest.NewMemoryStore(15*time.Second, attest.WithClock(now))
	ctx := context.Background()

	if err := store.Put(ctx, newRec("rec-tool-mismatch", "uid-a", attest.ToolRequestNetworkAccess, "hash-1", "sess-1")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := store.PopByID(ctx, "rec-tool-mismatch", attest.ToolListActiveNetworkAccess, "hash-1"); !errors.Is(err, attest.ErrInputMismatch) {
		t.Errorf("tool mismatch err = %v, want ErrInputMismatch", err)
	}
	// Burned on mismatch: even the CORRECT consumption afterwards fails closed.
	if _, err := store.PopByID(ctx, "rec-tool-mismatch", attest.ToolRequestNetworkAccess, "hash-1"); !errors.Is(err, attest.ErrNotFound) {
		t.Errorf("post-mismatch err = %v, want ErrNotFound (record burned)", err)
	}

	if err := store.Put(ctx, newRec("rec-hash-mismatch", "uid-a", attest.ToolRequestNetworkAccess, "hash-2", "sess-1")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := store.PopByID(ctx, "rec-hash-mismatch", attest.ToolRequestNetworkAccess, "hash-CHANGED"); !errors.Is(err, attest.ErrInputMismatch) {
		t.Errorf("hash mismatch err = %v, want ErrInputMismatch", err)
	}
	if _, err := store.PopByID(ctx, "rec-hash-mismatch", attest.ToolRequestNetworkAccess, "hash-2"); !errors.Is(err, attest.ErrNotFound) {
		t.Errorf("post-mismatch err = %v, want ErrNotFound (record burned)", err)
	}

	// Unknown ID fails closed.
	if _, err := store.PopByID(ctx, "rec-does-not-exist", attest.ToolRequestNetworkAccess, "hash-1"); !errors.Is(err, attest.ErrNotFound) {
		t.Errorf("unknown ID err = %v, want ErrNotFound", err)
	}

	// Duplicate ID fails closed.
	if err := store.Put(ctx, newRec("rec-dup", "uid-a", attest.ToolRequestNetworkAccess, "hash-3", "sess-1")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := store.Put(ctx, newRec("rec-dup", "uid-a", attest.ToolRequestNetworkAccess, "hash-3", "sess-1")); !errors.Is(err, attest.ErrDuplicateID) {
		t.Errorf("duplicate ID err = %v, want ErrDuplicateID", err)
	}

	// Expired records fail closed.
	if err := store.Put(ctx, newRec("rec-expired", "uid-a", attest.ToolRequestNetworkAccess, "hash-4", "sess-1")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	mu.Lock()
	cur = base.Add(time.Minute) // past rec-expired expiry (base+15s)
	mu.Unlock()
	if _, err := store.PopByID(ctx, "rec-expired", attest.ToolRequestNetworkAccess, "hash-4"); !errors.Is(err, attest.ErrNotFound) {
		t.Errorf("expired err = %v, want ErrNotFound", err)
	}

	// Cross-Pod identical hash collides closed: a different Pod cannot ride on
	// another Pod's attestation, and neither record is consumed by the check.
	s2 := attest.NewMemoryStore(15*time.Second, attest.WithClock(now))
	mu.Lock()
	cur = base // reset clock so fresh records are unexpired
	mu.Unlock()
	if err := s2.Put(ctx, newRec("rec-cross-a", "uid-a", attest.ToolRequestNetworkAccess, "hash-X", "sess-1")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s2.Put(ctx, newRec("rec-cross-b", "uid-b", attest.ToolRequestNetworkAccess, "hash-X", "sess-2")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := s2.PopByInputHash(ctx, attest.ToolRequestNetworkAccess, "hash-X"); !errors.Is(err, attest.ErrHashCollision) {
		t.Errorf("cross-pod err = %v, want ErrHashCollision", err)
	}
	cands, err := s2.InspectByInputHash(ctx, attest.ToolRequestNetworkAccess, "hash-X")
	if err != nil || len(cands) != 2 {
		t.Errorf("collision candidates = %d (err=%v), want 2 surviving records", len(cands), err)
	}
}

// TestSingleUseReplayAndTurnIsolation covers PLAN 3.1 items 7 and 11:
// single-use replay fails closed; prompt evidence for one turn is not reusable
// by a later turn or a concurrent call in the same session (hash-only
// resolution matches each turn's exact tool_input; exact-ID consumption is
// atomic with exactly one winner under concurrency).
func TestSingleUseReplayAndTurnIsolation(t *testing.T) {
	t.Parallel()

	attestor, _, post := newTrustTestAttestor(t, &bytes.Buffer{})

	turn1Body := fmt.Sprintf(`{"tool_name":"request_network_access","tool_input":%s,"session_id":"sess-turn","user_prompt":%q}`, trustToolInput, trustTurn1Prompt)
	turn2Input := strings.Replace(trustToolInput, "1.1.1.1/32", "2.2.2.2/32", 1)
	turn2Body := fmt.Sprintf(`{"tool_name":"request_network_access","tool_input":%s,"session_id":"sess-turn","user_prompt":%q}`, turn2Input, trustTurn2Prompt)

	if rec := post(turn1Body); rec.Code != http.StatusOK {
		t.Fatalf("turn1 attest status = %d", rec.Code)
	}
	if rec := post(turn2Body); rec.Code != http.StatusOK {
		t.Fatalf("turn2 attest status = %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)

	// Turn 2's call consumes ONLY turn 2's evidence (exact tool_input match).
	caller, err := attestor.ResolveMCPCall(t.Context(), req, "request_network_access", json.RawMessage(turn2Input))
	if err != nil {
		t.Fatalf("turn2 resolve: %v", err)
	}
	if caller.UserPrompt != trustTurn2Prompt || caller.SessionID != "sess-turn" {
		t.Errorf("turn2 caller = prompt %q session %q, want turn-2 evidence", caller.UserPrompt, caller.SessionID)
	}

	// Turn 1's call still consumes ONLY turn 1's evidence — no cross-turn reuse.
	caller, err = attestor.ResolveMCPCall(t.Context(), req, "request_network_access", json.RawMessage(trustToolInput))
	if err != nil {
		t.Fatalf("turn1 resolve: %v", err)
	}
	if caller.UserPrompt != trustTurn1Prompt {
		t.Errorf("turn1 caller prompt = %q, want turn-1 evidence", caller.UserPrompt)
	}

	// Replay of consumed turn evidence fails closed (single-use).
	if _, err := attestor.ResolveMCPCall(t.Context(), req, "request_network_access", json.RawMessage(trustToolInput)); !errors.Is(err, attest.ErrNotFound) {
		t.Errorf("turn1 replay err = %v, want ErrNotFound", err)
	}

	// Exact-ID concurrent consumption: exactly one of two racing calls wins.
	idRec := post(trustAttestBody(fmt.Sprintf(`"session_id":"sess-race","user_prompt":%q`, trustPromptMarker)))
	if idRec.Code != http.StatusOK {
		t.Fatalf("race attest status = %d", idRec.Code)
	}
	id := decodeAttestID(t, idRec)
	raceArgs := trustMCPArgs(id)
	results := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			_, err := attestor.ResolveMCPCall(t.Context(), req, "request_network_access", raceArgs)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Errorf("concurrent single-use consumption: %d successes, want exactly 1", successes)
	}
}

// TestCrossHarnessReplayFailsClosed covers PLAN 3.1 item 10: a prompt
// assertion from one harness integration cannot be replayed as another harness
// identity without explicit server authorization. The attestation record's
// identity fields (PodUID, PodName, SessionID) are server-derived at attest
// time and copied verbatim onto the resolved caller; client-supplied headers
// are never consulted, and a different harness/Pod presenting an identical
// tool input collides closed instead of hijacking another harness's evidence.
// Cross-harness replay would require an explicit server-side authorization
// binding (a witness record carrying harness identity); until then every
// mismatch fails closed.
func TestCrossHarnessReplayFailsClosed(t *testing.T) {
	t.Parallel()

	cfg := newIdentityTestConfig()
	podA := enrolledRunningPod("agents", "pod-harness-a", "uid-harness-a", validPodID)
	podB := enrolledRunningPod("agents", "pod-harness-b", "uid-harness-b", validPodID2)
	reader := newFakePodClient(t, podA, podB)
	tr := stubTokenReviewer{fn: func(_ context.Context, req *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
		switch req.Spec.Token {
		case "tok-harness-a":
			return validTokenReviewFor("agents", "agent-sa", "pod-harness-a", "uid-harness-a"), nil
		case "tok-harness-b":
			return validTokenReviewFor("agents", "agent-sa", "pod-harness-b", "uid-harness-b"), nil
		default:
			return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}, nil
		}
	}}
	cs := &captureStore{inner: attest.NewMemoryStore(cfg.AttestationTTL)}
	attestor, err := identity.NewOutOfBandHookAttestor(cfg, tr, reader, reader, cs)
	if err != nil {
		t.Fatalf("NewOutOfBandHookAttestor: %v", err)
	}

	post := func(token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/attest", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		attestor.HandleAttest(rec, req)
		return rec
	}

	// Both harnesses submit the SAME tool_input (identical canonical hash) under
	// their own Pod credentials and claimed sessions.
	bodyA := trustAttestBody(fmt.Sprintf(`"session_id":"sess-harness-a","user_prompt":%q`, trustHarnessAPrompt))
	bodyB := trustAttestBody(fmt.Sprintf(`"session_id":"sess-harness-b","user_prompt":%q`, trustHarnessBPrompt))
	if rec := post("tok-harness-a", bodyA); rec.Code != http.StatusOK {
		t.Fatalf("harness A attest = %d", rec.Code)
	}
	if rec := post("tok-harness-b", bodyB); rec.Code != http.StatusOK {
		t.Fatalf("harness B attest = %d", rec.Code)
	}

	// Hash-only resolution collides closed across the two harness identities:
	// neither can consume the other's evidence, and the server never guesses a
	// harness mapping without explicit authorization.
	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	// Spoofed identity headers must never influence resolution.
	mcpReq.Header.Set("X-Pod-Name", "pod-harness-b")
	mcpReq.Header.Set("X-Session-Id", "sess-harness-b")
	if _, err := attestor.ResolveMCPCall(t.Context(), mcpReq, "request_network_access", json.RawMessage(trustToolInput)); !errors.Is(err, attest.ErrHashCollision) {
		t.Errorf("cross-harness hash-only replay err = %v, want ErrHashCollision", err)
	}

	// Exact-ID consumption binds the record's server-derived identity: the
	// resolved caller carries harness A's session/pod fields verbatim regardless
	// of client-asserted identity, and only harness A's evidence is exposed.
	var idA string
	for _, r := range cs.snapshot() {
		if r.SessionID == "sess-harness-a" {
			idA = r.ID
		}
	}
	if idA == "" {
		t.Fatal("harness A attestation record not captured")
	}
	caller, err := attestor.ResolveMCPCall(t.Context(), mcpReq, "request_network_access", trustMCPArgs(idA))
	if err != nil {
		t.Fatalf("resolve harness A record: %v", err)
	}
	if caller.SessionID != "sess-harness-a" || caller.PodUID != "uid-harness-a" || caller.PodName != "pod-harness-a" {
		t.Errorf("resolved identity = %+v, want server-derived harness A binding", caller)
	}
	if caller.UserPrompt != trustHarnessAPrompt {
		t.Errorf("resolved prompt = %q, want harness A evidence only", caller.UserPrompt)
	}
}

// TestPromptBytesAndDigestAgreement covers PLAN 3.1 item 12: the bytes hashed
// at attest time and the bytes delivered to the reviewer must agree. The
// canonical input hash binds the TOOL INPUT (not the prompt); prompt integrity
// is exact byte equality between the submitted prompt, the stored record and
// the resolved caller — including multi-byte UTF-8, so no re-encoding can
// silently substitute a different prompt for the reviewer.
func TestPromptBytesAndDigestAgreement(t *testing.T) {
	t.Parallel()

	attestor, cs, post := newTrustTestAttestor(t, &bytes.Buffer{})
	multiByte := "SYNTHETIC_MULTIBYTE_PROMPT_ü完成_🔒"
	body := trustAttestBody(fmt.Sprintf(`"session_id":"sess-trust-1","user_prompt":%q`, multiByte))
	rec := post(body)
	if rec.Code != http.StatusOK {
		t.Fatalf("attest status = %d", rec.Code)
	}
	id := decodeAttestID(t, rec)

	// Stored bytes equal submitted bytes exactly.
	recs := cs.snapshot()
	if len(recs) != 1 || recs[0].UserPrompt != multiByte {
		t.Fatalf("stored prompt mismatch: %q", recs[0].UserPrompt)
	}

	// Resolved caller bytes equal stored bytes exactly (reviewer input integrity).
	caller, err := attestor.ResolveMCPCall(t.Context(), httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", trustMCPArgs(id))
	if err != nil {
		t.Fatalf("ResolveMCPCall: %v", err)
	}
	if caller.UserPrompt != multiByte {
		t.Errorf("resolved prompt = %q, want exact submitted bytes", caller.UserPrompt)
	}

	// The canonical input hash is deterministic and binds tool_input only: the
	// same tool input always yields the same hash, so the hash can never stand in
	// for prompt-byte agreement (hashing one representation while passing a
	// different prompt is impossible only because prompt equality is exact).
	_, _, hash1, err := attest.CanonicalizeAndHash(attest.ToolRequestNetworkAccess, json.RawMessage(trustToolInput))
	if err != nil {
		t.Fatalf("canonicalize 1: %v", err)
	}
	_, _, hash2, err := attest.CanonicalizeAndHash(attest.ToolRequestNetworkAccess, json.RawMessage(trustToolInput))
	if err != nil {
		t.Fatalf("canonicalize 2: %v", err)
	}
	if hash1 != hash2 || hash1 == "" {
		t.Errorf("canonical hash not deterministic: %q vs %q", hash1, hash2)
	}
}

// TestTrustStateNeverLeaksPromptToLogs extends PLAN 3.1 item 13 at the
// identity/attest level: with PromptTrust populated, Record, VerifiedCaller
// and AttestRequest formatters (slog LogValue, %v, %#v) keep redacting
// UserPrompt. CR/Event/Secret/ConfigMap/notifier/metrics-level assertions
// live in the mcpserver and attest hardening tests plus the existing logging
// scrubber tests.
func TestTrustStateNeverLeaksPromptToLogs(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := logging.NewLogger(&buf, slog.LevelDebug)

	rec := attest.Record{
		ID: "rec-1", ToolName: attest.ToolRequestNetworkAccess, CanonicalInputHash: "h",
		Namespace: "agents", PodName: "pod-trust", PodUID: "uid-trust-a", PodID: validPodID,
		ServiceAccount: "agent-sa", SessionID: "sess-trust-1",
		UserPrompt:  trustPromptMarker,
		PromptTrust: identity.PromptTrustUnverified,
		ExpiresAt:   time.Now().Add(time.Minute),
	}
	caller := identity.VerifiedCaller{
		Namespace:      "agents",
		PodName:        "pod-trust",
		PodUID:         "uid-trust-a",
		PodID:          validPodID,
		ServiceAccount: "agent-sa",
		SessionID:      "sess-trust-1",
		UserPrompt:     trustPromptMarker,
		PromptTrust:    identity.PromptTrustUnverified,
	}
	req := identity.AttestRequest{
		ToolName:   attest.ToolRequestNetworkAccess,
		SessionID:  "sess-trust-1",
		UserPrompt: trustPromptMarker,
	}

	logger.Info("trust audit", "record", rec, "record_val", rec, "caller", &caller, "caller_val", caller, "req", req)

	out := buf.String()
	for label, formatted := range map[string]string{
		"slog":       out,
		"record_v":   fmt.Sprintf("%v", rec),
		"record_go":  fmt.Sprintf("%#v", rec),
		"caller_v":   fmt.Sprintf("%v", caller),
		"caller_go":  fmt.Sprintf("%#v", caller),
		"req_v":      fmt.Sprintf("%v", req),
		"req_go":     fmt.Sprintf("%#v", req),
		"req_ptr_go": fmt.Sprintf("%#v", &req),
	} {
		if strings.Contains(formatted, trustPromptMarker) {
			t.Errorf("prompt marker leaked via %s: %s", label, formatted)
		}
	}
	if !strings.Contains(out, logging.RedactedValue) {
		t.Errorf("expected %s redaction placeholder in slog output: %s", logging.RedactedValue, out)
	}
}
