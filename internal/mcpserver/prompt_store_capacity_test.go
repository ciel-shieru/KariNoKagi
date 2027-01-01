package mcpserver

// PromptStore capacity fail-closed coordination (PLAN.md 3.7 items 5-6,
// ADR 0014 §5): runHumanReview treats a PromptStore.Put failure as fail-
// closed — it cleanly removes the untransitioned empty-phase NAR and
// returns a static deny. NO PendingReview is created without its prompt
// evidence stored in RAM, and an evidence-less human review is denied
// before any NAR creation. Untagged so the behavior stays CI-visible.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/identity"
)

const (
	capacityTestPromptMarker = "SYNTHETIC_CAPACITY_PROMPT_MARKER_77"
	capacityTestOccupantUID  = types.UID("00000000-0000-4000-8000-0000000000fe")
	capacityTestOccupantText = "SYNTHETIC_OCCUPANT_PROMPT"
)

// TestRunHumanReviewPutFailureFailsClosed covers the mcpserver-side Put-
// failure contract: at capacity the review's Put fails with the typed
// capacity error, the untransitioned empty-phase NAR is cleanly removed,
// a static deny result is returned, no PendingReview transition occurs,
// and the occupant's live evidence is NOT evicted.
func TestRunHumanReviewPutFailureFailsClosed(t *testing.T) {
	t.Parallel()

	cfg := newTestConfig(t, nil) // ReviewModeAlert -> runHumanReview directly
	k8sClient, pendingCh := newPendingReviewSpyClient(t)

	// Store at capacity with a live occupant entry; the review's Put MUST
	// fail with the typed capacity error instead of evicting the occupant.
	promptStore := attest.NewPromptStore(attest.WithPromptMaxEntries(1))
	if err := promptStore.Put(capacityTestOccupantUID, capacityTestOccupantText, time.Hour); err != nil {
		t.Fatalf("occupant Put: %v", err)
	}

	srv, err := NewServer(Dependencies{
		Config:    cfg,
		K8sClient: k8sClient,
		Resolver: &stubResolver{caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID,
			ServiceAccount: "agent-sa", SessionID: "s1", UserPrompt: capacityTestPromptMarker,
		}},
		Validator:   newTestValidator(t, cfg, k8sClient),
		PromptStore: promptStore,
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: time.Now},
		// Escalation is available so the review reaches the PromptStore.Put
		// capacity failure this test targets (WireManager guarantees a notifier
		// in production for both review modes at startup).
		HumanEscalationAvailable: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	callCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	res, callErr := session.CallTool(callCtx, &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "synthetic capacity justification",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	if callErr != nil {
		t.Fatalf("CallTool: %v", callErr)
	}

	// No evidence-less PendingReview transition.
	if uids := drainPendingReviews(pendingCh); len(uids) != 0 {
		t.Errorf("SECURITY VIOLATION: evidence-less PendingReview created on Put failure: %v", uids)
	}
	// The untransitioned empty-phase NAR is cleanly removed.
	var list v1alpha1.NetworkAccessRequestList
	if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err != nil {
		t.Fatalf("list NARs: %v", err)
	}
	if len(list.Items) != 0 {
		t.Errorf("untransitioned NAR not removed after Put failure: %d NAR(s) remain", len(list.Items))
	}
	// Static deny result; no prompt leak.
	if res == nil {
		t.Fatal("expected a tool result")
	}
	text := extractTextResult(t, res)
	if strings.Contains(text, capacityTestPromptMarker) {
		t.Errorf("prompt marker leaked into tool result: %s", text)
	}
	if !res.IsError || text != humanReviewPromptStageFailedMessage {
		t.Errorf("result = (IsError=%v, %q), want static deny %q", res.IsError, text, humanReviewPromptStageFailedMessage)
	}
	// The occupant's live evidence was NOT evicted (purge-then-fail contract).
	if got, ok := promptStore.Get(capacityTestOccupantUID); !ok || got != capacityTestOccupantText {
		t.Errorf("occupant prompt evicted or lost on capacity: Get=(%q,%v)", got, ok)
	}
}

// TestRunHumanReviewWithoutPromptEvidenceDeniesBeforeNARCreation covers the
// evidence-less-PendingReview ban: with no prompt evidence to retain, the
// escalation layer denies statically BEFORE any NAR creation.
func TestRunHumanReviewWithoutPromptEvidenceDeniesBeforeNARCreation(t *testing.T) {
	t.Parallel()

	cfg := newTestConfig(t, nil) // ReviewModeAlert -> runHumanReview directly
	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	promptStore := attest.NewPromptStore()

	srv, err := NewServer(Dependencies{
		Config:    cfg,
		K8sClient: k8sClient,
		Resolver: &stubResolver{caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID,
			ServiceAccount: "agent-sa", SessionID: "s1",
		}},
		Validator:   newTestValidator(t, cfg, k8sClient),
		PromptStore: promptStore,
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: time.Now},
		// Escalation is available so this test isolates the missing-prompt-evidence
		// deny path rather than the escalation-unavailable guard (WireManager
		// guarantees a notifier in production for both review modes at startup).
		HumanEscalationAvailable: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	callCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	res, callErr := session.CallTool(callCtx, &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "synthetic no-evidence justification",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	if callErr != nil {
		t.Fatalf("CallTool: %v", callErr)
	}

	if uids := drainPendingReviews(pendingCh); len(uids) != 0 {
		t.Errorf("evidence-less PendingReview created: %v", uids)
	}
	var list v1alpha1.NetworkAccessRequestList
	if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err != nil {
		t.Fatalf("list NARs: %v", err)
	}
	if len(list.Items) != 0 {
		t.Errorf("NAR created despite no prompt evidence: %d NAR(s) exist", len(list.Items))
	}
	if res == nil {
		t.Fatal("expected a tool result")
	}
	text := extractTextResult(t, res)
	if !res.IsError || text != humanReviewPromptEvidenceRequiredMessage {
		t.Errorf("result = (IsError=%v, %q), want static deny %q", res.IsError, text, humanReviewPromptEvidenceRequiredMessage)
	}
}
