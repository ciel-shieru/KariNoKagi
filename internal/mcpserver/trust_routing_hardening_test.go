package mcpserver

// =============================================================================
// CONTRACT: Human-escalation availability + prompt-trust routing (PLAN.md
// §3.6 items 5-7, §3.7 items 5-6, ADR 0016 §§3-5). Written against the
// proposed Stage E production API (PLAN §1.1) and LANDED by Stage E5b
// (Phase P10b): every symbol below now exists in production code —
// Dependencies.HumanEscalationAvailable guards runHumanReview before any NAR
// creation, and the mcpserver decision point derives the expected item set
// with llm.BuildExpectedItems and applies llm.AggregateDecision + server-side
// escalation mapping to every item-mode decision. Security assertions are the
// pinned contract; the only mechanical change is the evidence-based
// observation fix documented inline in TestTrustRoutingUnverified (a channel
// receive is destructive, so the original post-observation drain could never
// re-observe the single transition).
//
// Production API under test:
//
//   mcpserver.Dependencies gains:  HumanEscalationAvailable bool
//     Wired by WireManager (cmd/karinokagi/app.go) from whether the human
//     notifier was CONSTRUCTED successfully (not merely whether a config field
//     is non-empty). runHumanReview's entry checks it and denies with a
//     static, non-sensitive reason BEFORE any NAR creation: an ask-human that
//     cannot reach a human is never a PendingReview (no notification black
//     hole).
//
//   Trust routing (server-side, deterministic; the LLM decision is aggregated
//   with llm.BuildExpectedItems + llm.AggregateDecision against the resolved
//   caller's identity.PromptTrust — see internal/identity and
//   internal/review/llm hardening contract files):
//     Missing    -> NEVER allow; a would-be allow converts to ask-human; with
//                  no prompt evidence to retain the escalation layer denies
//                  with a static reason (never an evidence-less PendingReview).
//     Unverified -> explicit and necessary_inference are symmetric (ADR 0018);
//                  allows only when PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=unverified
//                  (default), otherwise escalates to ask-human with
//                  ReasonCodePromptTrustInsufficient (or static deny if
//                  escalation is unavailable).
//     Verified   -> full explicit/necessary_inference semantics (future; no
//                  current-topology code path produces it — see the
//                  architectural test in internal/identity).
//
//   PromptStore.Put failure (typed attest.ErrPromptStoreCapacity after
//   purge-then-fail): runHumanReview cleanly removes the untransitioned
//   empty-phase NAR and returns a static fail-closed deny. NO PendingReview,
//   no evidence-less human review, no prompt text in the tool result.
//
// NOTIFIER WIRING LIMITATION (documented per task instructions): the notifier
// dispatcher itself lives behind the leader-elected reconciler (it dispatches
// alerts for PendingReview NARs), so it is not reachable from mcpserver
// Dependencies. The mcpserver-level guarantee tested here is therefore:
//   (1) the HumanEscalationAvailable dependency was consulted (deny before
//       NAR creation when false), and
//   (2) a valid PendingReview with the prompt stored in RAM is created when it
//       is true.
// End-to-end alert delivery through the configured channels is covered by the
// controller/notifier test suites.
// =============================================================================

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/llm"
)

const (
	trustRoutingPromptMarker = "SYNTHETIC_TRUST_ROUTING_PROMPT_MARKER_52"
	trustRoutingItemID       = "item-1" // expected short item ID for the fixed fixture NAR
	trustRoutingOccupantUID  = types.UID("00000000-0000-4000-8000-0000000000ff")
)

var trustRoutingNow = time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

func trustRoutingCaller(trust identity.PromptTrust, prompt string) *identity.VerifiedCaller {
	return &identity.VerifiedCaller{
		Namespace:      "agents",
		PodName:        "agent-a",
		PodUID:         testPodAUID,
		PodID:          testPodAID,
		ServiceAccount: "agent-sa",
		SessionID:      "sess-trust-routing",
		UserPrompt:     prompt,
		PromptTrust:    trust,
	}
}

func trustRoutingLLMConfig(t *testing.T, mutate func(*config.Config)) *config.Config {
	t.Helper()
	return newTestConfig(t, func(c *config.Config) {
		c.ReviewMode = config.ReviewModeLLM
		c.LLMBaseURL = "https://127.0.0.1:8000/v1"
		c.LLMModel = "test-model"
		c.ReviewTimeout = 300 * time.Millisecond
		// Keep Validate stable across Phase P2 startup hardening; the RUNTIME
		// escalation availability is controlled via Dependencies.HumanEscalationAvailable.
		c.WebhookURL = "https://hooks.example.test/karinokagi"
		if mutate != nil {
			mutate(c)
		}
	})
}

func newTrustRoutingServer(t *testing.T, cfg *config.Config, caller *identity.VerifiedCaller, decision llm.Decision, escalation bool, k8sClient client.WithWatch, promptStore *attest.PromptStore) *Server {
	t.Helper()
	srv, err := NewServer(Dependencies{
		Config:                   cfg,
		K8sClient:                k8sClient,
		Resolver:                 &stubResolver{caller: caller},
		Validator:                newTestValidator(t, cfg, k8sClient),
		LLMReviewer:              &stubLLMReviewer{decision: decision},
		PromptStore:              promptStore,
		Revoker:                  &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return trustRoutingNow }},
		Clock:                    func() time.Time { return trustRoutingNow },
		WatchPollInterval:        10 * time.Millisecond,
		HumanEscalationAvailable: escalation,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func callTrustRoutingTool(t *testing.T, session *mcp.ClientSession, ctx context.Context) (*mcp.CallToolResult, error) {
	t.Helper()
	return session.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "synthetic trust-routing justification",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
}

func trustRoutingDecision(action llm.Action, supports ...string) llm.Decision {
	code := llm.ReasonCodeTaskCorroborated
	policyRisk := llm.PolicyRiskSafe
	switch action {
	case llm.ActionDeny:
		code = llm.ReasonCodePolicyViolation
		policyRisk = llm.PolicyRiskProhibited
	case llm.ActionAskHuman:
		code = llm.ReasonCodeAmbiguousTaskOrEvidence
		policyRisk = llm.PolicyRiskUncertain
	}
	items := make([]llm.ItemAssessment, 0, len(supports))
	for _, support := range supports {
		items = append(items, llm.ItemAssessment{
			ItemID:      trustRoutingItemID,
			TaskSupport: support,
			PolicyRisk:  policyRisk,
			Purpose:     "synthetic purpose",
			Evidence:    "",
			Risk:        "synthetic risk",
		})
	}
	return llm.Decision{Action: action, ReasonCode: code, Justification: "synthetic routing decision", Items: items}
}

// drainPendingAfter waits briefly for any late PendingReview transitions.
func drainPendingAfter(ch <-chan types.UID, d time.Duration) []types.UID {
	var out []types.UID
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if uids := drainPendingReviews(ch); len(uids) > 0 {
			out = append(out, uids...)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return append(out, drainPendingReviews(ch)...)
}

// listTrustRoutingNARs returns all NARs in the agents namespace.
func listTrustRoutingNARs(t *testing.T, k8sClient client.Client) []v1alpha1.NetworkAccessRequest {
	t.Helper()
	var list v1alpha1.NetworkAccessRequestList
	if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err != nil {
		t.Fatalf("list NARs: %v", err)
	}
	return list.Items
}

// assertNoApprovedNARs asserts no NAR reached PhaseApproved.
func assertNoApprovedNARs(t *testing.T, k8sClient client.Client) {
	t.Helper()
	for _, nar := range listTrustRoutingNARs(t, k8sClient) {
		if nar.Status.Phase == v1alpha1.PhaseApproved {
			t.Errorf("SECURITY VIOLATION: NAR %s reached PhaseApproved", nar.Name)
		}
	}
}

// TestHumanEscalationGuardDeniesBeforeNARCreation covers PLAN 3.6 item 7 +
// ADR 0016 §4: with HumanEscalationAvailable=false, runHumanReview denies with
// a static reason BEFORE any NAR creation — zero NARs, zero PendingReview,
// static deny result, no prompt leak in the result.
func TestHumanEscalationGuardDeniesBeforeNARCreation(t *testing.T) {
	t.Parallel()

	cfg := trustRoutingLLMConfig(t, nil)
	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	promptStore := attest.NewPromptStore()
	srv := newTrustRoutingServer(t, cfg,
		trustRoutingCaller(identity.PromptTrustUnverified, trustRoutingPromptMarker),
		trustRoutingDecision(llm.ActionAskHuman, llm.TaskSupportUncertain),
		false, k8sClient, promptStore)

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	callCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	res, callErr := callTrustRoutingTool(t, session, callCtx)
	if callErr != nil {
		t.Fatalf("CallTool: %v", callErr)
	}

	if uids := drainPendingAfter(pendingCh, 500*time.Millisecond); len(uids) != 0 {
		t.Errorf("PendingReview created without escalation availability: %v", uids)
	}
	if nars := listTrustRoutingNARs(t, k8sClient); len(nars) != 0 {
		t.Errorf("SECURITY VIOLATION: %d NAR(s) created despite unavailable human escalation (guard must deny before NAR creation)", len(nars))
	}
	if res == nil {
		t.Fatal("expected a tool result")
	}
	text := extractTextResult(t, res)
	if strings.Contains(text, trustRoutingPromptMarker) {
		t.Errorf("prompt marker leaked into tool result: %s", text)
	}
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(text), &out); err == nil && out.Action != "deny" {
		t.Errorf("action = %q, want static deny", out.Action)
	}
	assertNoApprovedNARs(t, k8sClient)
}

// TestAskHumanWithEscalationCreatesPendingReviewAndStoresPrompt covers
// PLAN 3.6 items 5-6 (normal successful ActionAskHuman path): with escalation
// available, ask-human creates exactly one valid human review — PendingReview
// with the verified prompt stored in RAM before the phase transition.
func TestAskHumanWithEscalationCreatesPendingReviewAndStoresPrompt(t *testing.T) {
	t.Parallel()

	cfg := trustRoutingLLMConfig(t, nil)
	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	promptStore := attest.NewPromptStore()
	srv := newTrustRoutingServer(t, cfg,
		trustRoutingCaller(identity.PromptTrustUnverified, trustRoutingPromptMarker),
		trustRoutingDecision(llm.ActionAskHuman, llm.TaskSupportUncertain),
		true, k8sClient, promptStore)

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	callCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	captured := make(chan string, 1)
	go func() {
		uid := <-pendingCh
		got, ok := promptStore.Get(uid)
		if !ok {
			got = "<prompt-missing-from-RAM>"
		}
		captured <- got
		cancel() // end the wait; server cleanup wipes the prompt afterwards
	}()

	_, _ = callTrustRoutingTool(t, session, callCtx)

	select {
	case got := <-captured:
		if got != trustRoutingPromptMarker {
			t.Errorf("pending prompt = %q, want the verified prompt stored in RAM", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PendingReview never created with escalation available")
	}
	// Exactly one valid human review.
	if late := drainPendingAfter(pendingCh, 200*time.Millisecond); len(late) != 0 {
		t.Errorf("expected exactly one PendingReview, got extra transitions: %v", late)
	}
	assertNoApprovedNARs(t, k8sClient)
}

// TestLLMErrorFallbackAskHumanWithNotifierCreatesOneReview covers PLAN 3.6
// item 5 end-to-end at the reviewer level: an LLM transport failure with
// LLM_ERROR_FALLBACK=ask-human and escalation available creates exactly one
// valid human review (PendingReview + prompt stored), never an allow.
func TestLLMErrorFallbackAskHumanWithNotifierCreatesOneReview(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}))
	defer upstream.Close()

	cfg := trustRoutingLLMConfig(t, func(c *config.Config) {
		c.LLMBaseURL = upstream.URL + "/v1"
		c.LLMAllowInsecureHTTP = true
		c.LLMErrorFallback = config.LLMErrorFallbackAskHuman
	})
	if got := cfg.EffectiveLLMErrorFallback(); got != config.LLMErrorFallbackAskHuman {
		t.Fatalf("test setup: EffectiveLLMErrorFallback = %q, want ask-human", got)
	}

	reviewer, err := llm.NewReviewer(cfg, llm.WithLogger(logging.NewLogger(io.Discard, slog.LevelError)))
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}

	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	promptStore := attest.NewPromptStore()
	srv, err := NewServer(Dependencies{
		Config:      cfg,
		K8sClient:   k8sClient,
		Resolver:    &stubResolver{caller: trustRoutingCaller(identity.PromptTrustUnverified, trustRoutingPromptMarker)},
		Validator:   newTestValidator(t, cfg, k8sClient),
		LLMReviewer: reviewer,
		PromptStore: promptStore,
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return trustRoutingNow }},
		Clock:       func() time.Time { return trustRoutingNow },

		HumanEscalationAvailable: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	callCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	captured := make(chan string, 1)
	go func() {
		uid := <-pendingCh
		got, ok := promptStore.Get(uid)
		if !ok {
			got = "<prompt-missing-from-RAM>"
		}
		captured <- got
		cancel()
	}()

	res, callErr := callTrustRoutingTool(t, session, callCtx)
	if callErr == nil && res != nil && !res.IsError {
		var out RequestNetworkAccessResult
		if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err == nil && out.Action == "allow" {
			t.Error("SECURITY VIOLATION: LLM failure fallback reported allow")
		}
	}

	select {
	case got := <-captured:
		if got != trustRoutingPromptMarker {
			t.Errorf("pending prompt = %q, want the verified prompt stored in RAM", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fallback ask-human never created a PendingReview with escalation available")
	}
	if late := drainPendingAfter(pendingCh, 200*time.Millisecond); len(late) != 0 {
		t.Errorf("expected exactly one fallback PendingReview, got extra: %v", late)
	}
	assertNoApprovedNARs(t, k8sClient)
}

// TestTrustRoutingMissingNeverAllows covers ADR 0016 §3 Missing provenance:
// a would-be allow is NEVER approved. With no prompt evidence to retain, the
// escalation layer must not create an evidence-less PendingReview either
// (ADR 0016 §5): the observable outcome is a static fail-closed deny with no
// Approved and no PendingReview NAR, regardless of notifier availability.
func TestTrustRoutingMissingNeverAllows(t *testing.T) {
	t.Parallel()

	for _, escalation := range []bool{true, false} {
		t.Run(fmtSprintEscalation(escalation), func(t *testing.T) {
			cfg := trustRoutingLLMConfig(t, nil)
			k8sClient, pendingCh := newPendingReviewSpyClient(t)
			promptStore := attest.NewPromptStore()
			// Missing trust: no prompt evidence at all.
			srv := newTrustRoutingServer(t, cfg,
				trustRoutingCaller(identity.PromptTrustMissing, ""),
				trustRoutingDecision(llm.ActionAllow, "necessary_inference"),
				escalation, k8sClient, promptStore)

			session, cleanup := connectTestMCPClient(t, srv)
			defer cleanup()

			callCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			res, callErr := callTrustRoutingTool(t, session, callCtx)

			if callErr == nil && res != nil && !res.IsError {
				var out RequestNetworkAccessResult
				if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err == nil {
					if out.Action == "allow" {
						t.Error("SECURITY VIOLATION: Missing-trust request reported allow")
					}
				}
			}
			if uids := drainPendingAfter(pendingCh, 500*time.Millisecond); len(uids) != 0 {
				t.Errorf("Missing trust created evidence-less PendingReview: %v", uids)
			}
			for _, nar := range listTrustRoutingNARs(t, k8sClient) {
				switch nar.Status.Phase {
				case v1alpha1.PhaseApproved:
					t.Error("SECURITY VIOLATION: Missing-trust NAR reached PhaseApproved")
				case v1alpha1.PhasePendingReview:
					t.Error("SECURITY VIOLATION: Missing-trust NAR reached PhasePendingReview")
				}
			}
		})
	}
}

// TestTrustRoutingZeroValueTrustNormalization pins the defense-in-depth
// normalization in routePromptTrustAllow (hardening-wave review finding):
// the Missing check goes through llm.EffectivePromptTrust — the SAME
// normalization the item-mode aggregation uses — so an UNSTAMPED (zero-value)
// trust level presents as Unverified when prompt evidence was delivered and
// as Missing otherwise. Production resolvers always stamp trust, so stamped
// callers are unaffected; this covers the hypothetical unstamped caller.
func TestTrustRoutingZeroValueTrustNormalization(t *testing.T) {
	t.Parallel()

	cfg := trustRoutingLLMConfig(t, nil)
	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	promptStore := attest.NewPromptStore()
	srv := newTrustRoutingServer(t, cfg,
		trustRoutingCaller("", ""),
		llm.Decision{Action: llm.ActionAllow, Justification: "synthetic legacy allow"},
		false, k8sClient, promptStore)

	t.Run("zero-value trust with prompt evidence routes as Unverified", func(t *testing.T) {
		nar := &v1alpha1.NetworkAccessRequest{ObjectMeta: metav1.ObjectMeta{
			Name:      "nar-zero-trust-evidence",
			Namespace: "agents",
		}}
		if res := srv.routePromptTrustAllow(t.Context(), &mcp.CallToolRequest{}, nar,
			trustRoutingCaller("", trustRoutingPromptMarker)); res != nil {
			t.Errorf("zero-value trust + delivered prompt evidence must pass the Missing check as Unverified, got a converted result")
		}
	})

	t.Run("zero-value trust without prompt evidence fails closed as Missing", func(t *testing.T) {
		nar := &v1alpha1.NetworkAccessRequest{ObjectMeta: metav1.ObjectMeta{
			Name:      "nar-zero-trust-no-evidence",
			Namespace: "agents",
		}}
		res := srv.routePromptTrustAllow(t.Context(), &mcp.CallToolRequest{}, nar,
			trustRoutingCaller("", ""))
		if res == nil {
			t.Fatal("SECURITY VIOLATION: zero-value trust without prompt evidence passed the Missing check (would-be allow stood)")
		}
		// Escalation unavailable in this fixture: the conversion is a static deny.
		var out RequestNetworkAccessResult
		if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out.Action != "deny" {
			t.Errorf("action = %q, want static deny", out.Action)
		}
		if out.Justification != missingPromptProvenanceDenyMessage {
			t.Errorf("justification = %q, want the static missing-provenance deny reason", out.Justification)
		}
		if uids := drainPendingAfter(pendingCh, 200*time.Millisecond); len(uids) != 0 {
			t.Errorf("zero-value no-evidence trust created PendingReview: %v", uids)
		}
		assertNoApprovedNARs(t, k8sClient)
	})
}

func fmtSprintEscalation(escalation bool) string {
	if escalation {
		return "escalation available"
	}
	return "escalation unavailable"
}

// TestTrustRoutingUnverified covers ADR 0018 Unverified provenance:
// explicit and necessary_inference are treated symmetrically. Under
// PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=unverified (default), both allow; under
// PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=verified, both escalate to ask-human
// (escalation available) or static deny (escalation unavailable) with
// ReasonCodePromptTrustInsufficient; any unsupported item still denies.
func TestTrustRoutingUnverified(t *testing.T) {
	t.Parallel()

	t.Run("default min=unverified allows both necessary_inference and explicit symmetrically", func(t *testing.T) {
		for _, support := range []string{"necessary_inference", "explicit"} {
			t.Run(support, func(t *testing.T) {
				now := trustRoutingNow
				cfg := trustRoutingLLMConfig(t, func(c *config.Config) {
					c.ValidityMode = config.ValidityModeTTL
					c.PromptTrustMinForAutoAllow = config.PromptTrustMinUnverified
				})
				k8sClient, pendingCh := newPendingReviewSpyClient(t)
				watcher := NewClientNARWatcher(k8sClient, WithPollInterval(10*time.Millisecond))
				promptStore := attest.NewPromptStore()
				srv, err := NewServer(Dependencies{
					Config:                   cfg,
					K8sClient:                k8sClient,
					Resolver:                 &stubResolver{caller: trustRoutingCaller(identity.PromptTrustUnverified, trustRoutingPromptMarker)},
					Validator:                newTestValidator(t, cfg, k8sClient),
					LLMReviewer:              &stubLLMReviewer{decision: trustRoutingDecision(llm.ActionAllow, support)},
					PromptStore:              promptStore,
					Revoker:                  &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
					Watcher:                  watcher,
					Clock:                    func() time.Time { return now },
					PolicyApplyTimeout:       2 * time.Second,
					HumanEscalationAvailable: true,
				})
				if err != nil {
					t.Fatalf("NewServer: %v", err)
				}
				session, cleanup := connectTestMCPClient(t, srv)
				defer cleanup()

				doneReconcile := make(chan struct{})
				go func() {
					defer close(doneReconcile)
					deadline := time.Now().Add(2 * time.Second)
					for time.Now().Before(deadline) {
						var list v1alpha1.NetworkAccessRequestList
						if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err == nil {
							for i := range list.Items {
								nar := &list.Items[i]
								if nar.Status.Phase == v1alpha1.PhaseApproved && !nar.Status.PolicyApplied {
									nar.Status.PolicyApplied = true
									_ = k8sClient.Status().Update(t.Context(), nar)
									watcher.Notify(client.ObjectKeyFromObject(nar))
									return
								}
							}
						}
						time.Sleep(10 * time.Millisecond)
					}
				}()

				res, callErr := callTrustRoutingTool(t, session, t.Context())
				<-doneReconcile
				if callErr != nil {
					t.Fatalf("CallTool: %v", callErr)
				}
				var out RequestNetworkAccessResult
				if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
					t.Fatalf("unmarshal: %v", err)
				}
				if out.Action != "allow" {
					t.Errorf("action = %q, want allow (support=%s under min=unverified)", out.Action, support)
				}
				if uids := drainPendingReviews(pendingCh); len(uids) != 0 {
					t.Errorf("unexpected PendingReview on allow path: %v", uids)
				}
			})
		}
	})

	t.Run("min=verified escalates or denies both explicit and necessary_inference", func(t *testing.T) {
		for _, support := range []string{"explicit", "necessary_inference"} {
			for _, escalation := range []bool{true, false} {
				cfg := trustRoutingLLMConfig(t, func(c *config.Config) {
					c.PromptTrustMinForAutoAllow = config.PromptTrustMinVerified
				})
				k8sClient, pendingCh := newPendingReviewSpyClient(t)
				promptStore := attest.NewPromptStore()
				srv := newTrustRoutingServer(t, cfg,
					trustRoutingCaller(identity.PromptTrustUnverified, trustRoutingPromptMarker),
					trustRoutingDecision(llm.ActionAllow, support),
					escalation, k8sClient, promptStore)

				session, cleanup := connectTestMCPClient(t, srv)
				defer cleanup()

				callCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				observedUID := make(chan types.UID, 1)
				if escalation {
					go func() {
						uid := <-pendingCh
						observedUID <- uid
						cancel()
					}()
				}
				defer cancel()

				res, _ := callTrustRoutingTool(t, session, callCtx)

				if escalation {
					select {
					case uid := <-observedUID:
						if uid == "" {
							t.Errorf("support=%s did not escalate to PendingReview with min=verified", support)
						}
						if _, trust, ok := promptStore.GetWithTrust(uid); ok && trust != attest.PromptTrustUnverified {
							t.Errorf("promptStore trust = %q, want unverified", trust)
						}
						nars := listTrustRoutingNARs(t, k8sClient)
						if len(nars) != 1 || nars[0].Status.LLMEscalationReason != llm.StaticReasonForCode(llm.ReasonCodePromptTrustInsufficient) {
							t.Errorf("unexpected NAR escalation state: %+v", nars)
						}
					case <-time.After(500 * time.Millisecond):
						t.Errorf("support=%s did not escalate to PendingReview with min=verified", support)
					}
				} else {
					if uids := drainPendingAfter(pendingCh, 500*time.Millisecond); len(uids) != 0 {
						t.Errorf("support=%s escalated without notifier availability: %v", support, uids)
					}
					if nars := listTrustRoutingNARs(t, k8sClient); len(nars) != 0 {
						t.Errorf("expected static deny without NAR creation, got %d NAR(s)", len(nars))
					}
				}
				if res != nil && !res.IsError {
					if text := extractTextResult(t, res); strings.Contains(text, trustRoutingPromptMarker) {
						t.Errorf("prompt marker leaked into tool result: %s", text)
					}
				}
				assertNoApprovedNARs(t, k8sClient)
			}
		}
	})

	t.Run("unsupported item denies", func(t *testing.T) {
		cfg := trustRoutingLLMConfig(t, nil)
		k8sClient, pendingCh := newPendingReviewSpyClient(t)
		promptStore := attest.NewPromptStore()
		srv := newTrustRoutingServer(t, cfg,
			trustRoutingCaller(identity.PromptTrustUnverified, trustRoutingPromptMarker),
			trustRoutingDecision(llm.ActionAllow, "unsupported"),
			true, k8sClient, promptStore)

		session, cleanup := connectTestMCPClient(t, srv)
		defer cleanup()

		callCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		res, callErr := callTrustRoutingTool(t, session, callCtx)
		if callErr != nil {
			t.Fatalf("CallTool: %v", callErr)
		}
		var out RequestNetworkAccessResult
		if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out.Action != "deny" {
			t.Errorf("action = %q, want deny (unsupported item dominates)", out.Action)
		}
		if uids := drainPendingAfter(pendingCh, 200*time.Millisecond); len(uids) != 0 {
			t.Errorf("unsupported item escalated instead of denying: %v", uids)
		}
		assertNoApprovedNARs(t, k8sClient)
	})
}

// TestTrustRoutingVerifiedFullSemantics pins the FUTURE Verified-trust
// aggregation semantics: with Verified provenance, explicit (prompt-citation)
// support is first-class and a global allow with all items supported approves.
// NOTE: no current-topology code path produces Verified (see the architectural
// test in internal/identity); this test exists so Stage E implements the full
// semantics the moment a trusted witness lands.
func TestTrustRoutingVerifiedFullSemantics(t *testing.T) {
	t.Parallel()

	now := trustRoutingNow
	cfg := trustRoutingLLMConfig(t, func(c *config.Config) { c.ValidityMode = config.ValidityModeTTL })
	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	watcher := NewClientNARWatcher(k8sClient, WithPollInterval(10*time.Millisecond))
	promptStore := attest.NewPromptStore()
	srv, err := NewServer(Dependencies{
		Config:                   cfg,
		K8sClient:                k8sClient,
		Resolver:                 &stubResolver{caller: trustRoutingCaller(identity.PromptTrustVerified, trustRoutingPromptMarker)},
		Validator:                newTestValidator(t, cfg, k8sClient),
		LLMReviewer:              &stubLLMReviewer{decision: trustRoutingDecision(llm.ActionAllow, "explicit")},
		PromptStore:              promptStore,
		Revoker:                  &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Watcher:                  watcher,
		Clock:                    func() time.Time { return now },
		PolicyApplyTimeout:       2 * time.Second,
		HumanEscalationAvailable: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	doneReconcile := make(chan struct{})
	go func() {
		defer close(doneReconcile)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			var list v1alpha1.NetworkAccessRequestList
			if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err == nil {
				for i := range list.Items {
					nar := &list.Items[i]
					if nar.Status.Phase == v1alpha1.PhaseApproved && !nar.Status.PolicyApplied {
						nar.Status.PolicyApplied = true
						_ = k8sClient.Status().Update(t.Context(), nar)
						watcher.Notify(client.ObjectKeyFromObject(nar))
						return
					}
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	res, callErr := callTrustRoutingTool(t, session, t.Context())
	<-doneReconcile
	if callErr != nil {
		t.Fatalf("CallTool: %v", callErr)
	}
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Action != "allow" {
		t.Errorf("action = %q, want allow (Verified full semantics: explicit support)", out.Action)
	}
	if uids := drainPendingReviews(pendingCh); len(uids) != 0 {
		t.Errorf("unexpected PendingReview on Verified allow path: %v", uids)
	}
}

// TestPromptStorePutFailureNoPendingReview covers PLAN 3.7 items 5-6 +
// ADR 0016 §5: when PromptStore.Put fails at capacity (typed capacity error,
// purge-then-fail, never evicting live evidence), runHumanReview cleanly
// removes the untransitioned empty-phase NAR and returns a static fail-closed
// deny. NO PendingReview, no evidence-less human review, no prompt leak.
func TestPromptStorePutFailureNoPendingReview(t *testing.T) {
	t.Parallel()

	cfg := trustRoutingLLMConfig(t, nil)
	k8sClient, pendingCh := newPendingReviewSpyClient(t)

	// Store at capacity with a live occupant entry; the review's Put MUST fail
	// with the typed capacity error instead of evicting the occupant.
	promptStore := attest.NewPromptStore(attest.WithPromptMaxEntries(1))
	if err := promptStore.Put(trustRoutingOccupantUID, "SYNTHETIC_OCCUPANT_PROMPT", time.Hour); err != nil {
		t.Fatalf("occupant Put: %v", err)
	}

	srv := newTrustRoutingServer(t, cfg,
		trustRoutingCaller(identity.PromptTrustUnverified, trustRoutingPromptMarker),
		trustRoutingDecision(llm.ActionAskHuman, llm.TaskSupportUncertain),
		true, k8sClient, promptStore)

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	callCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	res, callErr := callTrustRoutingTool(t, session, callCtx)
	if callErr != nil {
		t.Fatalf("CallTool: %v", callErr)
	}

	if uids := drainPendingAfter(pendingCh, 500*time.Millisecond); len(uids) != 0 {
		t.Errorf("SECURITY VIOLATION: evidence-less PendingReview created on Put failure: %v", uids)
	}
	// Planner choice (ADR 0016 §5): the untransitioned empty-phase NAR is cleanly
	// removed; a static fail-closed deny result is returned instead.
	if nars := listTrustRoutingNARs(t, k8sClient); len(nars) != 0 {
		t.Errorf("untransitioned NAR not removed after Put failure: %d NAR(s) remain", len(nars))
	}
	text := extractTextResult(t, res)
	if strings.Contains(text, trustRoutingPromptMarker) {
		t.Errorf("prompt marker leaked into tool result: %s", text)
	}
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(text), &out); err == nil && out.Action != "deny" {
		t.Errorf("action = %q, want static fail-closed deny", out.Action)
	}
	// The occupant's live evidence was NOT evicted (purge-then-fail contract).
	if got, ok := promptStore.Get(trustRoutingOccupantUID); !ok || got != "SYNTHETIC_OCCUPANT_PROMPT" {
		t.Errorf("occupant prompt evicted or lost on capacity: Get=(%q,%v)", got, ok)
	}
	assertNoApprovedNARs(t, k8sClient)
}

// TestADR0017_MCPServerRejectsNilItemsBypass pins C1 defense-in-depth at the
// mcpserver boundary: any non-fallback decision with Items == nil is denied
// statically with ReasonCodeInvalidDecision, never allowed, and never echoes
// model Justification.
func TestADR0017_MCPServerRejectsNilItemsBypass(t *testing.T) {
	t.Parallel()

	cfg := trustRoutingLLMConfig(t, nil)
	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	promptStore := attest.NewPromptStore()
	srv := newTrustRoutingServer(t, cfg,
		trustRoutingCaller(identity.PromptTrustUnverified, trustRoutingPromptMarker),
		llm.Decision{Action: llm.ActionAllow, ReasonCode: llm.ReasonCodeTaskCorroborated, Justification: "LEAKY_MODEL_PROSE", Items: nil},
		true, k8sClient, promptStore)

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	res, err := callTrustRoutingTool(t, session, t.Context())
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	text := extractTextResult(t, res)
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Action != "deny" {
		t.Fatalf("SECURITY VIOLATION: nil items bypassed allow gate: %+v", out)
	}
	if want := llm.StaticReasonForCode(llm.ReasonCodeInvalidDecision); out.Justification != want {
		t.Errorf("justification = %q, want static %q", out.Justification, want)
	}
	if strings.Contains(text, "LEAKY_MODEL_PROSE") {
		t.Errorf("SECURITY VIOLATION: model prose leaked into tool result: %s", text)
	}
	if uids := drainPendingAfter(pendingCh, 100*time.Millisecond); len(uids) != 0 {
		t.Errorf("unexpected PendingReview: %v", uids)
	}
	assertNoApprovedNARs(t, k8sClient)
}
