package identity_test

// PLAN.md Section 3.1 (Stage B) — attestation envelope strict-JSON security
// contract tests for POST /api/v1/attest. These tests compile against the
// CURRENT API. Cases marked [INTENDED-FAILURE] encode the required fail-closed
// behaviour that the current json.Decoder+DisallowUnknownFields boundary does
// NOT implement yet (duplicate exact top-level keys, case-folded keys); they
// MUST fail until the production boundary parser is hardened (Phase P2).
// Regression cases marked [REGRESSION] must pass today and keep passing.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authenticationv1 "k8s.io/api/authentication/v1"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
)

const (
	envelopePromptMarker = "SYNTHETIC_ENVELOPE_PROMPT_MARKER_777"
	envelopeBaseBody     = `{"tool_name":"request_network_access","tool_input":{},"session_id":"sess-env-1"}`
)

// newEnvelopeTestAttestor builds an attestor backed by one enrolled running pod
// and returns a helper that POSTs a raw body to HandleAttest with a valid
// bearer token.
func newEnvelopeTestAttestor(t *testing.T) (*identity.OutOfBandHookAttestor, func(string) *httptest.ResponseRecorder) {
	t.Helper()
	cfg := newIdentityTestConfig()
	pod := enrolledRunningPod("agents", "pod-env", "uid-env-a", validPodID)
	reader := newFakePodClient(t, pod)
	tr := stubTokenReviewer{fn: func(_ context.Context, _ *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
		return validTokenReviewFor("agents", "agent-sa", "pod-env", "uid-env-a"), nil
	}}
	attestor, err := identity.NewOutOfBandHookAttestor(cfg, tr, reader, reader,
		attest.NewMemoryStore(cfg.AttestationTTL),
		identity.WithLogger(logging.NewLogger(io.Discard, slog.LevelError)))
	if err != nil {
		t.Fatalf("NewOutOfBandHookAttestor: %v", err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/attest", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok-env-pod")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		attestor.HandleAttest(rec, req)
		return rec
	}
	return attestor, post
}

// TestAttestEnvelopeDuplicateExactKeysRejected covers PLAN 3.1 item 1:
// duplicate exact top-level keys (user_prompt, session_id, tool_name,
// tool_input) MUST be rejected; last-key-wins ambiguity is forbidden.
// [INTENDED-FAILURE] today: encoding/json accepts duplicates last-wins.
func TestAttestEnvelopeDuplicateExactKeysRejected(t *testing.T) {
	t.Parallel()
	_, post := newEnvelopeTestAttestor(t)

	cases := []struct{ name, body string }{
		{
			name: "duplicate user_prompt",
			body: fmt.Sprintf(`{"tool_name":"request_network_access","tool_input":{},"session_id":"sess-env-1","user_prompt":"%s","user_prompt":"SECOND_%s"}`, envelopePromptMarker, envelopePromptMarker),
		},
		{
			name: "duplicate session_id",
			body: `{"tool_name":"request_network_access","tool_input":{},"session_id":"sess-first","session_id":"sess-second"}`,
		},
		{
			name: "duplicate tool_name",
			body: `{"tool_name":"list_active_network_access","tool_name":"request_network_access","tool_input":{},"session_id":"sess-env-1"}`,
		},
		{
			name: "duplicate tool_input",
			body: `{"tool_name":"request_network_access","tool_input":{"justification":"first"},"tool_input":{"justification":"second"},"session_id":"sess-env-1"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := post(tc.body)
			if rec.Code < 400 {
				t.Errorf("[INTENDED-FAILURE] duplicate exact top-level keys accepted (last-key-wins): status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

// TestAttestEnvelopeCaseFoldedKeysRejected covers PLAN 3.1 item 2: the outer
// attestation envelope requires EXACT key names; case-folded variants that
// encoding/json silently folds onto struct fields ("User_Prompt", "TOOL_NAME")
// MUST be rejected. [INTENDED-FAILURE] today.
func TestAttestEnvelopeCaseFoldedKeysRejected(t *testing.T) {
	t.Parallel()
	_, post := newEnvelopeTestAttestor(t)

	cases := []struct{ name, body string }{
		{
			name: "fully case-folded envelope",
			body: `{"Tool_Name":"request_network_access","Tool_Input":{},"Session_Id":"sess-env-1"}`,
		},
		{
			name: "User_Prompt case fold smuggles prompt onto request tool",
			body: fmt.Sprintf(`{"tool_name":"request_network_access","tool_input":{},"session_id":"sess-env-1","User_Prompt":"%s"}`, envelopePromptMarker),
		},
		{
			name: "TOOL_NAME uppercase fold",
			body: `{"TOOL_NAME":"request_network_access","TOOL_INPUT":{},"SESSION_ID":"sess-env-1"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := post(tc.body)
			if rec.Code < 400 {
				t.Errorf("[INTENDED-FAILURE] case-folded envelope key accepted: status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}

	// Control: a genuinely unknown key is already rejected (regression).
	rec := post(`{"tool_name":"request_network_access","tool_input":{},"session_id":"sess-env-1","totally_unknown":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("[REGRESSION] unknown envelope key status = %d, want 400", rec.Code)
	}
}

// TestAttestEnvelopeMalformedTrailingAndOversizedRejected covers PLAN 3.1
// item 3. Most of these already hold (the boundary has a trailing-data check
// and a 256 KiB body cap); they are kept as regression coverage so the P2
// strict-parser rewrite cannot regress them. [REGRESSION]
func TestAttestEnvelopeMalformedTrailingAndOversizedRejected(t *testing.T) {
	t.Parallel()
	_, post := newEnvelopeTestAttestor(t)

	cases := []struct {
		name       string
		body       string
		wantStatus int
	}{
		{name: "empty body", body: "", wantStatus: http.StatusBadRequest},
		{name: "malformed JSON", body: `{"tool_name":`, wantStatus: http.StatusBadRequest},
		{name: "trailing garbage after object", body: envelopeBaseBody + ` trailing`, wantStatus: http.StatusBadRequest},
		{name: "multiple top-level objects", body: envelopeBaseBody + envelopeBaseBody, wantStatus: http.StatusBadRequest},
		{
			name:       "oversized body beyond 256 KiB",
			body:       fmt.Sprintf(`{"tool_name":"request_network_access","tool_input":{},"session_id":"sess-env-1","user_prompt":"%s"}`, strings.Repeat("a", 300*1024)),
			wantStatus: http.StatusRequestEntityTooLarge,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := post(tc.body)
			if rec.Code != tc.wantStatus {
				t.Errorf("[REGRESSION] status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

// TestAttestEnvelopeUserPromptRestrictedToRequestTool covers PLAN 3.1 item 4:
// user_prompt is accepted only for request_network_access; the list/revoke
// tools keep rejecting it. [REGRESSION] — existing behaviour must not change.
func TestAttestEnvelopeUserPromptRestrictedToRequestTool(t *testing.T) {
	t.Parallel()
	_, post := newEnvelopeTestAttestor(t)

	for _, tool := range []string{
		attest.ToolListActiveNetworkAccess,
		attest.ToolListDeniedNetworkAccess,
		attest.ToolListExpiredNetworkAccess,
		attest.ToolRevokeNetworkAccess,
	} {
		t.Run("user_prompt rejected on "+tool, func(t *testing.T) {
			body := fmt.Sprintf(`{"tool_name":"%s","tool_input":{},"session_id":"sess-env-1","user_prompt":"%s"}`, tool, envelopePromptMarker)
			if rec := post(body); rec.Code != http.StatusBadRequest {
				t.Errorf("[REGRESSION] user_prompt on %s status = %d, want 400", tool, rec.Code)
			}
		})
	}

	t.Run("user_prompt accepted for request_network_access", func(t *testing.T) {
		body := fmt.Sprintf(`{"tool_name":"request_network_access","tool_input":{},"session_id":"sess-env-1","user_prompt":"%s"}`, envelopePromptMarker)
		if rec := post(body); rec.Code != http.StatusOK {
			t.Errorf("[REGRESSION] request_network_access with user_prompt status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
	})
}
