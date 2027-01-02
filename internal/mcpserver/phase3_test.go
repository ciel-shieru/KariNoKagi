package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/review/llm"
)

func callCustomRequestTool(t *testing.T, session *mcp.ClientSession, ctx context.Context, args map[string]any) (*mcp.CallToolResult, error) {
	t.Helper()
	return session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "request_network_access",
		Arguments: args,
	})
}

func TestPhase3RequireHumanDeterministicGates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		mutateCfg      func(*config.Config)
		args           map[string]any
		seedPodTarget  bool
		llmAction      llm.Action
		llmReasonCode  llm.ReasonCode
		llmTaskSupport string
		llmPolicyRisk  string
		wantEscalate   bool
		wantAction     string
	}{
		{
			name: "FQDN exact match escalates allow",
			mutateCfg: func(c *config.Config) {
				c.NetworkPolicyKind = config.PolicyKindCilium
				c.RequireHumanFQDNPatterns = []string{"payments.example.com"}
			},
			args: map[string]any{
				"justification": "pay",
				"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"payments.example.com"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
			llmAction: llm.ActionAllow, llmReasonCode: llm.ReasonCodeTaskCorroborated, llmTaskSupport: llm.TaskSupportExplicit, llmPolicyRisk: llm.PolicyRiskSafe,
			wantEscalate: true,
		},
		{
			name: "FQDN bare wildcard escalates all FQDNs",
			mutateCfg: func(c *config.Config) {
				c.NetworkPolicyKind = config.PolicyKindCilium
				c.RequireHumanFQDNPatterns = []string{"*"}
			},
			args: map[string]any{
				"justification": "docs",
				"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"docs.example.com"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
			llmAction: llm.ActionAllow, llmReasonCode: llm.ReasonCodeTaskCorroborated, llmTaskSupport: llm.TaskSupportExplicit, llmPolicyRisk: llm.PolicyRiskSafe,
			wantEscalate: true,
		},
		{
			name: "FQDN non-matching auto-allows",
			mutateCfg: func(c *config.Config) {
				c.NetworkPolicyKind = config.PolicyKindCilium
				c.RequireHumanFQDNPatterns = []string{"*.payments.example.com"}
			},
			args: map[string]any{
				"justification": "docs",
				"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"docs.example.com"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
			llmAction: llm.ActionAllow, llmReasonCode: llm.ReasonCodeTaskCorroborated, llmTaskSupport: llm.TaskSupportExplicit, llmPolicyRisk: llm.PolicyRiskSafe,
			wantAction: "allow",
		},
		{
			name: "FQDN matching deny stays deny (never escalates)",
			mutateCfg: func(c *config.Config) {
				c.NetworkPolicyKind = config.PolicyKindCilium
				c.RequireHumanFQDNPatterns = []string{"*"}
			},
			args: map[string]any{
				"justification": "bad",
				"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"evil.example.com"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
			llmAction: llm.ActionDeny, llmReasonCode: llm.ReasonCodeExfiltrationOrSecretRisk, llmTaskSupport: llm.TaskSupportUnsupported, llmPolicyRisk: llm.PolicyRiskProhibited,
			wantAction: "deny",
		},
		{
			name:      "port gate escalates allow",
			mutateCfg: func(c *config.Config) { c.RequireHumanPorts = []int32{22, 5432} },
			args: map[string]any{
				"justification": "db",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 5432, "protocol": "TCP"}},
			},
			llmAction: llm.ActionAllow, llmReasonCode: llm.ReasonCodeTaskCorroborated, llmTaskSupport: llm.TaskSupportExplicit, llmPolicyRisk: llm.PolicyRiskSafe,
			wantEscalate: true,
		},
		{
			name:      "port gate non-matching auto-allows",
			mutateCfg: func(c *config.Config) { c.RequireHumanPorts = []int32{22, 5432} },
			args: map[string]any{
				"justification": "https",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
			llmAction: llm.ActionAllow, llmReasonCode: llm.ReasonCodeTaskCorroborated, llmTaskSupport: llm.TaskSupportExplicit, llmPolicyRisk: llm.PolicyRiskSafe,
			wantAction: "allow",
		},
		{
			name:      "port gate deny stays deny",
			mutateCfg: func(c *config.Config) { c.RequireHumanPorts = []int32{22} },
			args: map[string]any{
				"justification": "ssh",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 22, "protocol": "TCP"}},
			},
			llmAction: llm.ActionDeny, llmReasonCode: llm.ReasonCodePolicyViolation, llmTaskSupport: llm.TaskSupportUnsupported, llmPolicyRisk: llm.PolicyRiskProhibited,
			wantAction: "deny",
		},
		{
			name:          "pod destination gate escalates allow",
			mutateCfg:     func(c *config.Config) { c.RequireHumanPodDestinations = true },
			seedPodTarget: true,
			args: map[string]any{
				"justification": "talk to svc",
				"destination": map[string]any{"pod": map[string]any{"targets": []map[string]any{{
					"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": "target-ns"}},
					"podSelector":       map[string]any{"matchLabels": map[string]string{"app": "api"}},
				}}}},
				"ports": []map[string]any{{"port": 8080, "protocol": "TCP"}},
			},
			llmAction: llm.ActionAllow, llmReasonCode: llm.ReasonCodeTaskCorroborated, llmTaskSupport: llm.TaskSupportExplicit, llmPolicyRisk: llm.PolicyRiskSafe,
			wantEscalate: true,
		},
		{
			name:          "pod destination gate deny stays deny",
			mutateCfg:     func(c *config.Config) { c.RequireHumanPodDestinations = true },
			seedPodTarget: true,
			args: map[string]any{
				"justification": "bad pod",
				"destination": map[string]any{"pod": map[string]any{"targets": []map[string]any{{
					"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": "target-ns"}},
					"podSelector":       map[string]any{"matchLabels": map[string]string{"app": "api"}},
				}}}},
				"ports": []map[string]any{{"port": 8080, "protocol": "TCP"}},
			},
			llmAction: llm.ActionDeny, llmReasonCode: llm.ReasonCodePolicyViolation, llmTaskSupport: llm.TaskSupportUnsupported, llmPolicyRisk: llm.PolicyRiskProhibited,
			wantAction: "deny",
		},
		{
			name:      "pod destination gate does not affect CIDR allow",
			mutateCfg: func(c *config.Config) { c.RequireHumanPodDestinations = true },
			args: map[string]any{
				"justification": "cidr",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
			llmAction: llm.ActionAllow, llmReasonCode: llm.ReasonCodeTaskCorroborated, llmTaskSupport: llm.TaskSupportExplicit, llmPolicyRisk: llm.PolicyRiskSafe,
			wantAction: "allow",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now := trustRoutingNow
			cfg := trustRoutingLLMConfig(t, tc.mutateCfg)
			k8sClient, pendingCh := newPendingReviewSpyClient(t)
			if tc.seedPodTarget {
				_ = k8sClient.Create(t.Context(), &corev1.Namespace{
					ObjectMeta: metav1.ObjectMeta{Name: "target-ns", Labels: map[string]string{"kubernetes.io/metadata.name": "target-ns"}},
				})
				_ = k8sClient.Create(t.Context(), &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{Name: "api-pod", Namespace: "target-ns", Labels: map[string]string{"app": "api"}},
					Status:     corev1.PodStatus{Phase: corev1.PodRunning},
				})
			}
			watcher := NewClientNARWatcher(k8sClient, WithPollInterval(10*time.Millisecond))
			promptStore := attest.NewPromptStore()
			dec := llm.Decision{
				Action:        tc.llmAction,
				ReasonCode:    tc.llmReasonCode,
				Justification: "synthetic",
				Items: []llm.ItemAssessment{{
					ItemID:      "item-1",
					TaskSupport: tc.llmTaskSupport,
					PolicyRisk:  tc.llmPolicyRisk,
					Purpose:     "p",
					Risk:        "r",
				}},
			}
			srv, err := NewServer(Dependencies{
				Config:                   cfg,
				K8sClient:                k8sClient,
				Resolver:                 &stubResolver{caller: trustRoutingCaller(identity.PromptTrustUnverified, trustRoutingPromptMarker)},
				Validator:                newTestValidator(t, cfg, k8sClient),
				LLMReviewer:              &stubLLMReviewer{decision: dec},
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

			callCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()

			observedUID := make(chan types.UID, 1)
			doneReconcile := make(chan struct{})
			if tc.wantEscalate {
				close(doneReconcile)
				go func() {
					uid := <-pendingCh
					observedUID <- uid
					cancel()
				}()
			} else if tc.wantAction == "allow" {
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
			} else {
				close(doneReconcile)
			}

			res, callErr := callCustomRequestTool(t, session, callCtx, tc.args)
			<-doneReconcile

			if tc.wantEscalate {
				select {
				case uid := <-observedUID:
					if uid == "" {
						t.Fatal("expected PendingReview escalation")
					}
					nars := listTrustRoutingNARs(t, k8sClient)
					if len(nars) != 1 || nars[0].Status.LLMEscalationReason != llm.StaticReasonForCode(llm.ReasonCodeOperatorPolicyRequiresHuman) {
						t.Errorf("unexpected NAR escalation state: %+v", nars)
					}
				case <-time.After(500 * time.Millisecond):
					t.Fatal("timed out waiting for PendingReview escalation")
				}
				assertNoApprovedNARs(t, k8sClient)
				return
			}

			if callErr != nil {
				t.Fatalf("CallTool: %v", callErr)
			}
			var out RequestNetworkAccessResult
			if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if out.Action != tc.wantAction {
				t.Errorf("action = %q, want %q", out.Action, tc.wantAction)
			}
			if uids := drainPendingReviews(pendingCh); len(uids) != 0 {
				t.Errorf("unexpected PendingReview: %v", uids)
			}
		})
	}
}

func TestPhase3InvisiblePromptRejectedBeforeNARCreation(t *testing.T) {
	t.Parallel()

	cfg := trustRoutingLLMConfig(t, nil)
	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	promptStore := attest.NewPromptStore()
	srv := newTrustRoutingServer(t, cfg,
		trustRoutingCaller(identity.PromptTrustUnverified, "\u200B \u202E"),
		trustRoutingDecision(llm.ActionAllow, llm.TaskSupportExplicit),
		true, k8sClient, promptStore)

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	res, _ := callTrustRoutingTool(t, session, t.Context())
	if res == nil || !res.IsError || !strings.Contains(extractTextResult(t, res), humanReviewPromptEvidenceRequiredMessage) {
		t.Errorf("expected static prompt evidence required error, got %+v", res)
	}
	if nars := listTrustRoutingNARs(t, k8sClient); len(nars) != 0 {
		t.Errorf("expected 0 NARs created for invisible-only prompt, got %d", len(nars))
	}
	if uids := drainPendingReviews(pendingCh); len(uids) != 0 {
		t.Errorf("unexpected PendingReview: %v", uids)
	}
}
