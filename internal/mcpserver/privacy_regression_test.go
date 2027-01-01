package mcpserver

// =============================================================================
// PRIVACY REGRESSION SUITE (PLAN.md §5.8 WP8; watch-out 18; ADR 0014).
//
// Synthetic markers only (watch-out 25): every marker below is fabricated
// test data and must NEVER appear in any production sink. Each scenario runs
// the REAL reviewer pipeline (httptest LLM endpoint -> llm.Reviewer ->
// mcpserver decision point -> fake Kubernetes client) with a captured slog
// logger, then audits every sink the privacy invariants name:
//
//   - structured slog output (server logger + reviewer logger),
//   - NetworkAccessRequest CR fields (full JSON marshal + explicit
//     labels/annotations/spec/status scan),
//   - Kubernetes Secrets, ConfigMaps, and Events (none may be created by the
//     review path; the codebase has no Event recorder at all),
//   - MCP tool result text,
//   - in-RAM PromptStore (the ONLY sink allowed to hold the captured prompt,
//     and only for a live PendingReview).
//
// Item-mode decisions carry synthetic purpose/risk/evidence excerpts; the
// evidence excerpt is an exact substring of the delivered prompt so the
// Review integrity check passes and the FULL item path is exercised.
// The decision justification marker pins the one designed model-output
// channel (Status.DecisionReason / Status.LLMEscalationReason / allow tool
// result): it may appear ONLY there, never in logs.
// =============================================================================

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"log/slog"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	corev1 "k8s.io/api/core/v1"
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
	privacyPromptMarker   = "SYNTHETIC_PRIVACY_PROMPT_MARKER_12"
	privacyEvidenceMarker = "SYNTHETIC_PRIVACY_EVIDENCE_MARKER_34"
	privacyPurposeMarker  = "SYNTHETIC_PRIVACY_PURPOSE_MARKER_56"
	privacyRiskMarker     = "SYNTHETIC_PRIVACY_RISK_MARKER_78"
	privacyJustifMarker   = "SYNTHETIC_PRIVACY_JUSTIFICATION_MARKER_90"
	privacyItemID         = "cidr:1.1.1.1/32|443|TCP"
)

// privacyDeliveredPrompt is the captured-prompt evidence delivered to the
// reviewer. It embeds the evidence marker verbatim so the item evidence
// excerpt used below is a legitimate exact excerpt (integrity check passes).
func privacyDeliveredPrompt() string {
	return privacyPromptMarker + ". Task: fetch the build dataset; " + privacyEvidenceMarker + " is required for the artifact fetch."
}

// privacyItemDecision builds an item-mode LLM decision JSON string.
func privacyItemDecision(action, support, evidence string) string {
	return `{"action":"` + action + `","justification":"` + privacyJustifMarker + ` synthetic justification","items":[{"item_id":"` + privacyItemID + `","support":"` + support + `","purpose":"` + privacyPurposeMarker + `","evidence":"` + evidence + `","risk":"` + privacyRiskMarker + `"}]}`
}

// privacyLLMServer serves a fixed chat-completions decision envelope.
func privacyLLMServer(t *testing.T, decisionJSON string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{
					"message":       map[string]any{"role": "assistant", "content": decisionJSON},
					"finish_reason": "stop",
				},
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// privacyCaller builds the verified caller exactly as the identity layer
// resolves it: the prompt marker exists ONLY here (caller RAM), never in any
// Kubernetes object.
func privacyCaller() *identity.VerifiedCaller {
	return &identity.VerifiedCaller{
		Namespace:      "agents",
		PodName:        "agent-a",
		PodUID:         testPodAUID,
		PodID:          testPodAID,
		ServiceAccount: "agent-sa",
		SessionID:      "sess-privacy",
		UserPrompt:     privacyDeliveredPrompt(),
		PromptTrust:    identity.PromptTrustUnverified,
	}
}

// privacyStack bundles one scenario's full production-shaped stack.
type privacyStack struct {
	session     *mcp.ClientSession
	k8sClient   client.WithWatch
	promptStore *attest.PromptStore
	logBuf      *syncBuffer
}

func newPrivacyStack(t *testing.T, decisionJSON string, escalation bool, promptStore *attest.PromptStore) *privacyStack {
	t.Helper()
	if promptStore == nil {
		promptStore = attest.NewPromptStore()
	}
	srvLLM := privacyLLMServer(t, decisionJSON)

	cfg := newTestConfig(t, func(c *config.Config) {
		c.ReviewMode = config.ReviewModeLLM
		c.LLMBaseURL = srvLLM.URL + "/v1"
		c.LLMModel = "privacy-test-model"
		c.ReviewTimeout = 300 * time.Millisecond
		c.WebhookURL = "https://hooks.example.test/karinokagi"
	})

	k8sClient, _ := newPendingReviewSpyClient(t)
	logBuf := &syncBuffer{}
	logger := logging.NewLogger(logBuf, slog.LevelDebug)

	reviewer, err := llm.NewReviewer(cfg, llm.WithHTTPClient(srvLLM.Client()), llm.WithLogger(logger))
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}

	srv, err := NewServer(Dependencies{
		Config:                   cfg,
		K8sClient:                k8sClient,
		Resolver:                 &stubResolver{caller: privacyCaller()},
		Validator:                newTestValidator(t, cfg, k8sClient),
		LLMReviewer:              reviewer,
		PromptStore:              promptStore,
		Revoker:                  &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return trustRoutingNow }},
		Clock:                    func() time.Time { return trustRoutingNow },
		WatchPollInterval:        10 * time.Millisecond,
		PolicyApplyTimeout:       2 * time.Second,
		Logger:                   logger,
		HumanEscalationAvailable: escalation,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	session, cleanup := connectTestMCPClient(t, srv)
	t.Cleanup(cleanup)
	return &privacyStack{session: session, k8sClient: k8sClient, promptStore: promptStore, logBuf: logBuf}
}

// privacyCallTool invokes request_network_access with the fixed CIDR fixture.
func privacyCallTool(t *testing.T, st *privacyStack, ctx context.Context) (*mcp.CallToolResult, error) {
	t.Helper()
	return st.session.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "synthetic privacy justification",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
}

// auditPrivacySinks audits every sink for marker leakage. forbiddenEverywhere
// must appear in NO sink; justificationMarker may appear only in the NAR
// status fields DecisionReason/LLMEscalationReason (when
// justificationInNARStatus) and in the tool result (when
// justificationInResult). Logs must stay clean of ALL markers, including the
// justification: model output is never logged on success paths.
func auditPrivacySinks(t *testing.T, st *privacyStack, toolResult string, justificationInNARStatus, justificationInResult bool) {
	t.Helper()

	// 1. Structured slog output: clean of every marker.
	logs := st.logBuf.String()
	for _, marker := range []string{privacyPromptMarker, privacyEvidenceMarker, privacyPurposeMarker, privacyRiskMarker, privacyJustifMarker} {
		if strings.Contains(logs, marker) {
			t.Errorf("SECURITY VIOLATION: marker %q leaked into structured logs: %s", marker, logs)
		}
	}

	// 2. NetworkAccessRequest CRs: full JSON + explicit field scan.
	var nars v1alpha1.NetworkAccessRequestList
	if err := st.k8sClient.List(context.Background(), &nars); err != nil {
		t.Fatalf("list NARs for privacy audit: %v", err)
	}
	narJSON, err := json.Marshal(nars)
	if err != nil {
		t.Fatalf("marshal NARs for privacy audit: %v", err)
	}
	for _, marker := range []string{privacyPromptMarker, privacyEvidenceMarker, privacyPurposeMarker, privacyRiskMarker} {
		if strings.Contains(string(narJSON), marker) {
			t.Errorf("SECURITY VIOLATION: marker %q leaked into NetworkAccessRequest CR JSON", marker)
		}
	}
	for i := range nars.Items {
		nar := &nars.Items[i]
		// Labels and annotations must never carry review artifacts.
		for key, val := range nar.Labels {
			if strings.Contains(key+val, privacyPromptMarker) || strings.Contains(key+val, privacyEvidenceMarker) || strings.Contains(key+val, privacyPurposeMarker) || strings.Contains(key+val, privacyRiskMarker) {
				t.Errorf("SECURITY VIOLATION: review artifact leaked into NAR label %q", key)
			}
		}
		for key, val := range nar.Annotations {
			if strings.Contains(key+val, privacyPromptMarker) || strings.Contains(key+val, privacyEvidenceMarker) || strings.Contains(key+val, privacyPurposeMarker) || strings.Contains(key+val, privacyRiskMarker) {
				t.Errorf("SECURITY VIOLATION: review artifact leaked into NAR annotation %q", key)
			}
		}
		// The justification marker may appear ONLY in DecisionReason or
		// LLMEscalationReason; everything else on the CR must stay clean.
		copyNAR := nar.DeepCopy()
		copyNAR.Status.DecisionReason = ""
		copyNAR.Status.LLMEscalationReason = ""
		restJSON, err := json.Marshal(copyNAR)
		if err != nil {
			t.Fatalf("marshal NAR copy for privacy audit: %v", err)
		}
		if strings.Contains(string(restJSON), privacyJustifMarker) {
			t.Errorf("SECURITY VIOLATION: justification marker leaked outside DecisionReason/LLMEscalationReason (NAR %s)", nar.Name)
		}
		if !justificationInNARStatus && (strings.Contains(nar.Status.DecisionReason, privacyJustifMarker) || strings.Contains(nar.Status.LLMEscalationReason, privacyJustifMarker)) {
			t.Errorf("SECURITY VIOLATION: unexpected justification marker in NAR %s status", nar.Name)
		}
	}

	// 3. Secrets, ConfigMaps, and Events: the review path creates NONE.
	var secrets corev1.SecretList
	if err := st.k8sClient.List(context.Background(), &secrets); err != nil {
		t.Fatalf("list secrets for privacy audit: %v", err)
	}
	for i := range secrets.Items {
		t.Errorf("SECURITY VIOLATION: Secret %s/%s created by the review path", secrets.Items[i].Namespace, secrets.Items[i].Name)
	}
	var configMaps corev1.ConfigMapList
	if err := st.k8sClient.List(context.Background(), &configMaps); err != nil {
		t.Fatalf("list configmaps for privacy audit: %v", err)
	}
	for i := range configMaps.Items {
		t.Errorf("SECURITY VIOLATION: ConfigMap %s/%s created by the review path", configMaps.Items[i].Namespace, configMaps.Items[i].Name)
	}
	var events corev1.EventList
	if err := st.k8sClient.List(context.Background(), &events); err != nil {
		t.Fatalf("list events for privacy audit: %v", err)
	}
	for i := range events.Items {
		t.Errorf("SECURITY VIOLATION: Event %s/%s created by the review path", events.Items[i].Namespace, events.Items[i].Name)
	}

	// 4. MCP tool result text.
	for _, marker := range []string{privacyPromptMarker, privacyEvidenceMarker, privacyPurposeMarker, privacyRiskMarker} {
		if strings.Contains(toolResult, marker) {
			t.Errorf("SECURITY VIOLATION: marker %q leaked into MCP tool result: %s", marker, toolResult)
		}
	}
	if !justificationInResult && strings.Contains(toolResult, privacyJustifMarker) {
		t.Errorf("SECURITY VIOLATION: unexpected justification marker in MCP tool result: %s", toolResult)
	}
}

// TestPrivacyRegression_AllowPathNeverPersistsPromptOrItemArtifacts covers
// the automatic-allow outcome: the prompt and item purpose/risk/evidence
// excerpts stay out of logs, CRs, Events, Secrets, ConfigMaps, and tool
// results; only the designed justification channel (Status.DecisionReason +
// allow tool result) carries the model's explanation.
func TestPrivacyRegression_AllowPathNeverPersistsPromptOrItemArtifacts(t *testing.T) {
	t.Parallel()

	st := newPrivacyStack(t, privacyItemDecision("allow", "necessary_inference", privacyEvidenceMarker), true, nil)

	// Reconcile-style PolicyApplied flip so the allow path completes.
	doneReconcile := make(chan struct{})
	go func() {
		defer close(doneReconcile)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			var list v1alpha1.NetworkAccessRequestList
			if err := st.k8sClient.List(context.Background(), &list, client.InNamespace("agents")); err == nil {
				for i := range list.Items {
					nar := &list.Items[i]
					if nar.Status.Phase == v1alpha1.PhaseApproved && !nar.Status.PolicyApplied {
						nar.Status.PolicyApplied = true
						_ = st.k8sClient.Status().Update(context.Background(), nar)
						return
					}
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	res, callErr := privacyCallTool(t, st, ctx)
	<-doneReconcile
	if callErr != nil {
		t.Fatalf("CallTool: %v", callErr)
	}
	text := extractTextResult(t, res)
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("unmarshal tool result: %v (text: %s)", err, text)
	}
	if out.Action != "allow" {
		t.Fatalf("action = %q, want allow", out.Action)
	}
	if out.Justification == "" || !strings.Contains(out.Justification, privacyJustifMarker) {
		t.Errorf("allow tool result should carry the reviewer justification channel, got %q", out.Justification)
	}
	auditPrivacySinks(t, st, text, true, true)
}

// TestPrivacyRegression_DenyPathNeverPersistsPromptOrItemArtifacts covers the
// item-unsupported deny: the aggregated static deny reason replaces any model
// justification, so NO marker may appear anywhere (CR included).
func TestPrivacyRegression_DenyPathNeverPersistsPromptOrItemArtifacts(t *testing.T) {
	t.Parallel()

	st := newPrivacyStack(t, privacyItemDecision("allow", "unsupported", privacyEvidenceMarker), true, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, callErr := privacyCallTool(t, st, ctx)
	if callErr != nil {
		t.Fatalf("CallTool: %v", callErr)
	}
	text := extractTextResult(t, res)
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("unmarshal tool result: %v (text: %s)", err, text)
	}
	if out.Action != "deny" {
		t.Fatalf("action = %q, want deny (unsupported item dominates)", out.Action)
	}
	auditPrivacySinks(t, st, text, false, false)

	// The denied CR exists with the static aggregation reason only.
	var nars v1alpha1.NetworkAccessRequestList
	if err := st.k8sClient.List(context.Background(), &nars); err != nil {
		t.Fatalf("list NARs: %v", err)
	}
	if len(nars.Items) != 1 || nars.Items[0].Status.Phase != v1alpha1.PhaseDenied {
		t.Fatalf("expected exactly one Denied NAR, got %d", len(nars.Items))
	}
}

// TestPrivacyRegression_AskHumanEscalationKeepsPromptRAMOnly covers the
// PendingReview path: the captured prompt is stored ONLY in the RAM
// PromptStore keyed by nar.UID (evidence retention), the item
// purpose/risk/evidence excerpts appear nowhere, and the escalation reason
// (designed model-output channel) is the only marker on the CR.
func TestPrivacyRegression_AskHumanEscalationKeepsPromptRAMOnly(t *testing.T) {
	t.Parallel()

	st := newPrivacyStack(t, privacyItemDecision("ask-human", "necessary_inference", privacyEvidenceMarker), true, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// Observer goroutine (deterministic signal pattern, mirrors the
	// trust-routing suite): it observes the PendingReview transition, reads
	// the RAM evidence IMMEDIATELY (Put precedes the transition, so the
	// evidence is present), then cancels the wait so the server-side cleanup
	// cannot wipe the evidence before the read. A post-call read would race
	// cleanupPromptOnce and is deliberately avoided.
	type privacyEvidenceRead struct {
		uid    types.UID
		prompt string
		ok     bool
	}
	observed := make(chan privacyEvidenceRead, 1)
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var list v1alpha1.NetworkAccessRequestList
			if err := st.k8sClient.List(context.Background(), &list, client.InNamespace("agents")); err == nil {
				for i := range list.Items {
					if list.Items[i].Status.Phase == v1alpha1.PhasePendingReview {
						got, ok := st.promptStore.Get(list.Items[i].UID)
						observed <- privacyEvidenceRead{uid: list.Items[i].UID, prompt: got, ok: ok}
						cancel()
						return
					}
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
		close(observed)
	}()

	res, _ := privacyCallTool(t, st, ctx)

	select {
	case read := <-observed:
		if read.uid == "" {
			t.Error("PendingReview observed without a UID")
			break
		}
		// The prompt evidence is retained in RAM under the NAR UID (the only
		// allowed sink).
		if !read.ok || read.prompt != privacyDeliveredPrompt() {
			t.Errorf("prompt evidence not retained in RAM PromptStore: got=(%q,ok=%v)", read.prompt, read.ok)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PendingReview never created on the ask-human path")
	}

	text := ""
	if res != nil {
		text = extractTextResult(t, res)
	}
	auditPrivacySinks(t, st, text, true, false)

	// The escalation reason channel must carry the model justification, and
	// the CR must stay PendingReview (no evidence-less transition happened).
	var nars v1alpha1.NetworkAccessRequestList
	if err := st.k8sClient.List(context.Background(), &nars); err != nil {
		t.Fatalf("list NARs: %v", err)
	}
	if len(nars.Items) != 1 || nars.Items[0].Status.Phase != v1alpha1.PhasePendingReview {
		t.Fatalf("expected exactly one PendingReview NAR, got %d", len(nars.Items))
	}
	if !strings.Contains(nars.Items[0].Status.LLMEscalationReason, privacyJustifMarker) {
		t.Errorf("expected escalation reason channel to carry the reviewer justification, got %q", nars.Items[0].Status.LLMEscalationReason)
	}
}

// TestPrivacyRegression_EscalationUnavailableDeniesStaticallyAndCleanly
// covers the runHumanReview guard: no NAR, no PendingReview, static deny
// result, and no marker anywhere.
func TestPrivacyRegression_EscalationUnavailableDeniesStaticallyAndCleanly(t *testing.T) {
	t.Parallel()

	st := newPrivacyStack(t, privacyItemDecision("ask-human", "necessary_inference", privacyEvidenceMarker), false, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, callErr := privacyCallTool(t, st, ctx)
	if callErr != nil {
		t.Fatalf("CallTool: %v", callErr)
	}
	text := extractTextResult(t, res)
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(text), &out); err == nil && out.Action != "deny" {
		t.Errorf("action = %q, want static deny", out.Action)
	}
	auditPrivacySinks(t, st, text, false, false)

	var nars v1alpha1.NetworkAccessRequestList
	if err := st.k8sClient.List(context.Background(), &nars); err != nil {
		t.Fatalf("list NARs: %v", err)
	}
	if len(nars.Items) != 0 {
		t.Errorf("SECURITY VIOLATION: %d NAR(s) created despite unavailable escalation", len(nars.Items))
	}
}

// TestPrivacyRegression_PromptStoreCapacityDeniesStaticallyAndCleanly covers
// the capacity failure path: static deny, untransitioned NAR removed, live
// occupant evidence preserved, and no marker in any sink.
func TestPrivacyRegression_PromptStoreCapacityDeniesStaticallyAndCleanly(t *testing.T) {
	t.Parallel()

	promptStore := attest.NewPromptStore(attest.WithPromptMaxEntries(1))
	if err := promptStore.Put(types.UID("00000000-0000-4000-8000-0000000000ff"), "SYNTHETIC_OCCUPANT_PROMPT", time.Hour); err != nil {
		t.Fatalf("occupant Put: %v", err)
	}

	st := newPrivacyStack(t, privacyItemDecision("ask-human", "necessary_inference", privacyEvidenceMarker), true, promptStore)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, callErr := privacyCallTool(t, st, ctx)
	if callErr != nil {
		t.Fatalf("CallTool: %v", callErr)
	}
	text := extractTextResult(t, res)
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(text), &out); err == nil && out.Action != "deny" {
		t.Errorf("action = %q, want static fail-closed deny", out.Action)
	}
	auditPrivacySinks(t, st, text, false, false)

	var nars v1alpha1.NetworkAccessRequestList
	if err := st.k8sClient.List(context.Background(), &nars); err != nil {
		t.Fatalf("list NARs: %v", err)
	}
	if len(nars.Items) != 0 {
		t.Errorf("untransitioned NAR not removed after Put failure: %d NAR(s) remain", len(nars.Items))
	}
	if got, ok := promptStore.Get(types.UID("00000000-0000-4000-8000-0000000000ff")); !ok || got != "SYNTHETIC_OCCUPANT_PROMPT" {
		t.Errorf("occupant prompt evicted or lost on capacity: Get=(%q,%v)", got, ok)
	}
}

// TestPrivacyRegression_NoRequestDerivedMetricsLabels pins PLAN §5.8
// ("metrics labels") at the source level: no KariNoKagi code under internal/
// or cmd/ registers a Prometheus collector or emits custom metrics, so no
// request-derived value (prompt, item excerpts, names, session IDs) can ever
// reach a metrics label. The only metrics surface is the controller-runtime
// metrics SERVER wiring in cmd/karinokagi (listen-address option, default
// registry), which carries no request-scoped labels.
func TestPrivacyRegression_NoRequestDerivedMetricsLabels(t *testing.T) {
	t.Parallel()

	root := privacyModuleRoot(t)
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			src := string(raw)
			for _, banned := range []string{
				"github.com/prometheus/client_golang/prometheus",
				"github.com/prometheus/client_golang/prometheus/promauto",
				"github.com/prometheus/client_golang/prometheus/promhttp",
			} {
				if strings.Contains(src, banned) {
					t.Errorf("SECURITY VIOLATION (metrics privacy): %s imports %s; custom metrics in request paths can carry prompt-derived labels (PLAN §5.8)", path, banned)
				}
			}
			if strings.Contains(src, "MustRegister") || strings.Contains(src, "promauto.NewCounter") || strings.Contains(src, "promauto.NewGauge") || strings.Contains(src, "promauto.NewHistogram") {
				t.Errorf("SECURITY VIOLATION (metrics privacy): %s registers a custom Prometheus metric; review it for request-derived labels (PLAN §5.8)", path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
}

// privacyModuleRoot walks up from the test working directory to go.mod.
func privacyModuleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found walking up from %s", dir)
		}
		dir = parent
	}
}
