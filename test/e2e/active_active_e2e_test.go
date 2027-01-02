//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	k8sadmission "k8s.io/apiserver/pkg/admission"
	"sigs.k8s.io/controller-runtime/pkg/client"
	cnpv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/mcpserver"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/review/llm"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
	"karinokagi.jjgadgets.tech/internal/validation"
)

// TestE2E_AdmissionVAPAndCrossReplicaHumanAlertFlow_Cilium proves Scenario 1:
// 4-Layer Admission (/mutate-pod over TLS 1.3) + real ValidatingAdmissionPolicy
// CEL rules + cross-replica attestation/prompt lookup over TLS 1.3 :8444 +
// signed Webhook & ntfy alerts + cross-replica HTML review card + CiliumNetworkPolicy
// with ToFQDNs + companion kube-dns port 53 rules.dns + zero prompt/secret leakage
// + strict cross-pod isolation.
func TestE2E_AdmissionVAPAndCrossReplicaHumanAlertFlow_Cilium(t *testing.T) {
	const (
		webhookSecret = "whsec-e2e-hmac-secret-7741"
		ntfyToken     = "tk-e2e-ntfy-bearer-secret-8842"
		userPrompt    = "Fetch latest release metadata from api.github.com for incident-secret-9942"
	)

	mockWebhook := newE2EMockWebhook(t, webhookSecret)
	mockNtfy := newE2EMockNtfy(t, ntfyToken)

	cluster := newE2ECluster(t, e2eClusterOptions{
		configureCfg: func(cfg *config.Config) {
			cfg.NetworkPolicyKind = config.PolicyKindCilium
			cfg.CiliumDNSRuleMode = config.CiliumDNSRuleStrict
			cfg.ReviewMode = config.ReviewModeAlert
			cfg.ValidityMode = config.ValidityModeTTL
			cfg.WebhookURL = mockWebhook.server.URL
			cfg.WebhookSecret = logging.NewSecret(webhookSecret)
			cfg.NtfyURL = mockNtfy.server.URL
			cfg.NtfyTopic = "karinokagi-alerts"
			cfg.NtfyToken = logging.NewSecret(ntfyToken)
		},
	})

	// 1. Send forged-pod-id Pod to Replica A's real HTTPS /mutate-pod webhook.
	rawPodA := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "agent-pod-a",
			Namespace: e2eAgentNS,
			Labels: map[string]string{
				"karinokagi.jjgadgets.tech/enrolled": "true",
				"karinokagi.jjgadgets.tech/pod-id":   "forged-attacker-pod-id",
			},
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: e2eAgentSA,
			Containers:         []corev1.Container{{Name: "agent", Image: "ghcr.io/example/agent:v1"}},
		},
	}
	mutatedPodA := cluster.invokeMutatePodHTTPS(cluster.replicaA, rawPodA)

	podAID := mutatedPodA.Labels["karinokagi.jjgadgets.tech/pod-id"]
	if podAID == "forged-attacker-pod-id" || !identity.IsValidUUIDv4(podAID) {
		t.Fatalf("expected fresh RFC 4122 UUIDv4 pod-id overwrite, got %q", podAID)
	}

	// Verify Layer 4 projected ServiceAccount token volume & mount injection.
	var foundVol, foundMount bool
	for _, v := range mutatedPodA.Spec.Volumes {
		if v.Name == config.TokenVolumeName && v.Projected != nil && len(v.Projected.Sources) == 1 {
			sat := v.Projected.Sources[0].ServiceAccountToken
			if sat != nil && sat.Audience == config.DefaultDomainPrefix && sat.Path == config.TokenFileName {
				foundVol = true
			}
		}
	}
	for _, vm := range mutatedPodA.Spec.Containers[0].VolumeMounts {
		if vm.Name == config.TokenVolumeName && vm.MountPath == config.TokenMountPath && vm.ReadOnly {
			foundMount = true
		}
	}
	if !foundVol || !foundMount {
		t.Fatalf("expected projected karinokagi-token volume & read-only mount, got foundVol=%v foundMount=%v", foundVol, foundMount)
	}

	// Verify mutated Pod passes real deploy/base/validatingadmissionpolicy.yaml CEL rules.
	vapEval := compileRepoVAPEvaluator(t)
	enabledNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   e2eAgentNS,
			Labels: map[string]string{"karinokagi.jjgadgets.tech/enabled": "true"},
		},
	}
	plainNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "untrusted"}}

	if allowed, failures := evalVAPRules(t, vapEval, k8sadmission.Create, "", mutatedPodA, nil, enabledNS); !allowed {
		t.Fatalf("mutated Pod failed real VAP CEL in enabled namespace: %v", failures)
	}
	if allowed, _ := evalVAPRules(t, vapEval, k8sadmission.Create, "", mutatedPodA, nil, plainNS); allowed {
		t.Fatal("mutated enrolled Pod MUST be denied by VAP CEL in non-enabled namespace")
	}
	tamperedPod := mutatedPodA.DeepCopy()
	tamperedPod.Labels["karinokagi.jjgadgets.tech/pod-id"] = mustUUIDv4()
	if allowed, _ := evalVAPRules(t, vapEval, k8sadmission.Update, "", tamperedPod, mutatedPodA, enabledNS); allowed {
		t.Fatal("VAP CEL MUST deny pod-id mutation on UPDATE")
	}
	if allowed, _ := evalVAPRules(t, vapEval, k8sadmission.Update, "status", tamperedPod, mutatedPodA, enabledNS); allowed {
		t.Fatal("VAP CEL MUST deny pod-id mutation on pods/status UPDATE")
	}

	// Persist mutated Pod A and an isolated Pod B into the shared cluster store.
	mutatedPodA.UID = types.UID(mustUUIDv4())
	mutatedPodA.Status.Phase = corev1.PodRunning
	if err := cluster.k8s.Create(context.Background(), mutatedPodA); err != nil {
		t.Fatalf("create mutatedPodA: %v", err)
	}
	cluster.tokens.Register(e2ePodAToken, e2eTokenIdentity{
		Namespace:      e2eAgentNS,
		ServiceAccount: e2eAgentSA,
		PodName:        mutatedPodA.Name,
		PodUID:         mutatedPodA.UID,
		Audiences:      []string{config.DefaultDomainPrefix},
	})
	_ = cluster.RegisterEnrolledPod("agent-pod-b", e2ePodBToken, "")

	// 2. Pod A attests on Replica A, then invokes MCP request_network_access on Replica B.
	reqArgs := map[string]any{
		"justification": "Need GitHub REST API to inspect release notes",
		"duration":      "10m",
		"destination": map[string]any{
			"fqdn": map[string]any{"hostnames": []string{"api.github.com"}},
		},
		"ports": []map[string]any{{"port": 443, "protocol": "TCP"}},
	}
	attestID := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-alert-1", attest.ToolRequestNetworkAccess, reqArgs, userPrompt)

	mcpSessionB := cluster.ConnectMCP(cluster.replicaB)
	mcpDone := callMCPToolAsync(cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, reqArgs, attestID))

	// 3. Leader reconciler commits CallbackTokenHash and dispatches Webhook + ntfy alerts.
	whAlert := mockWebhook.WaitForAlert(t, 10*time.Second)
	ntfyAlert := mockNtfy.WaitForAlert(t, 10*time.Second)

	mockWebhook.AssertAllValidAndNoPrompt(t, userPrompt)
	if ntfyAlert.AuthHeader != "Bearer "+ntfyToken {
		t.Fatalf("unexpected ntfy Authorization header: %q", ntfyAlert.AuthHeader)
	}
	if strings.Contains(ntfyAlert.Body, userPrompt) || strings.Contains(ntfyAlert.ActionsHeader, userPrompt) {
		t.Fatal("ntfy alert leaked user_prompt")
	}
	var ntfyActions []map[string]any
	if err := json.Unmarshal([]byte(ntfyAlert.ActionsHeader), &ntfyActions); err != nil || len(ntfyActions) != 3 {
		t.Fatalf("expected 3 ntfy native actions, got %q (err=%v)", ntfyAlert.ActionsHeader, err)
	}
	if whAlert.ReviewCardURL == "" || whAlert.CallbackToken == "" {
		t.Fatalf("webhook alert missing review_card_url or callback_token: %+v", whAlert)
	}
	if !strings.HasPrefix(whAlert.ReviewCardURL, cluster.replicaA.appServer.URL+"/review/") {
		t.Fatalf("expected review_card_url to point to Replica A (%s), got %q", cluster.replicaA.appServer.URL, whAlert.ReviewCardURL)
	}

	// Capture the created NAR UID to verify prompt RAM lifecycle across BOTH replicas.
	var narBefore v1alpha1.NetworkAccessRequest
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: whAlert.Namespace, Name: whAlert.Name}, &narBefore); err != nil {
		t.Fatalf("get NAR before review: %v", err)
	}
	// Verify prompt lives in Replica B's RAM (NOT Replica A's RAM).
	if _, inA := cluster.replicaA.promptStore.Get(narBefore.UID); inA {
		t.Fatal("expected user_prompt to live in Replica B RAM, not Replica A RAM")
	}
	if gotPrompt, inB := cluster.replicaB.promptStore.Get(narBefore.UID); !inB || gotPrompt != userPrompt {
		t.Fatalf("expected user_prompt in Replica B RAM, got (%q, %v)", gotPrompt, inB)
	}

	// 4. Human opens GET /review/{ns}/{nar}?token=... on Replica A (fetching prompt from Replica B over TLS 1.3 :8444!).
	cardReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, whAlert.ReviewCardURL, nil)
	if err != nil {
		t.Fatalf("build review card request: %v", err)
	}
	cardResp, err := cluster.httpClient.Do(cardReq)
	if err != nil {
		t.Fatalf("GET review card on Replica A: %v", err)
	}
	defer func() { _ = cardResp.Body.Close() }()
	cardHTMLBytes, _ := io.ReadAll(cardResp.Body)
	cardHTML := string(cardHTMLBytes)

	if cardResp.StatusCode != http.StatusOK {
		t.Fatalf("GET review card returned HTTP %d: %s", cardResp.StatusCode, cardHTML)
	}
	wantCSP := "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	if got := cardResp.Header.Get("Content-Security-Policy"); got != wantCSP {
		t.Errorf("Content-Security-Policy = %q, want %q", got, wantCSP)
	}
	if got := cardResp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
	if got := cardResp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := cardResp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := cardResp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if !strings.Contains(cardHTML, "Captured User Prompt (Unverified — In-Pod Hook)") || !strings.Contains(cardHTML, userPrompt) {
		t.Errorf("expected HTML review card on Replica A to render cross-replica unverified captured user_prompt")
	}

	// 5. Human submits POST /api/v1/reviews/{ns}/{nar}/decide on Replica A (action=allow).
	form := url.Values{
		"token":    {whAlert.CallbackToken},
		"reviewer": {"web"},
		"action":   {"allow"},
	}
	decideReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, whAlert.DecideAPIURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build decide request: %v", err)
	}
	decideReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	decideResp, err := cluster.httpClient.Do(decideReq)
	if err != nil {
		t.Fatalf("POST decide on Replica A: %v", err)
	}
	defer func() { _ = decideResp.Body.Close() }()
	if decideResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(decideResp.Body)
		t.Fatalf("POST decide returned HTTP %d: %s", decideResp.StatusCode, string(body))
	}

	// 6. Replica B's blocked /mcp call wakes up immediately (purely via ClientNARWatcher.Notify,
	// since poll interval is 1h) and returns action: "allow".
	var mcpOutcome mcpCallOutcome
	select {
	case mcpOutcome = <-mcpDone:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Replica B /mcp call to wake after human approval")
	}
	if mcpOutcome.err != nil {
		t.Fatalf("Replica B /mcp CallTool error: %v", mcpOutcome.err)
	}
	allowOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, mcpOutcome.res)
	if allowOut.Action != "allow" || allowOut.RequestID != whAlert.Name || allowOut.ExpiresAt == nil {
		t.Fatalf("unexpected allow result: %+v", allowOut)
	}

	// Verify single-use callback token enforcement: CallbackTokenHash is cleared on the CR,
	// and replaying POST /decide or GET /review with the consumed token fails closed.
	var narAfter v1alpha1.NetworkAccessRequest
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: whAlert.Namespace, Name: whAlert.Name}, &narAfter); err != nil {
		t.Fatalf("get NAR after approval: %v", err)
	}
	if narAfter.Status.CallbackTokenHash != "" {
		t.Fatalf("SECURITY VIOLATION: expected CallbackTokenHash cleared after decision, got %q", narAfter.Status.CallbackTokenHash)
	}
	replayDecideReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, whAlert.DecideAPIURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build replay decide request: %v", err)
	}
	replayDecideReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayDecideResp, err := cluster.httpClient.Do(replayDecideReq)
	if err != nil {
		t.Fatalf("replay POST decide: %v", err)
	}
	_ = replayDecideResp.Body.Close()
	if replayDecideResp.StatusCode != http.StatusConflict && replayDecideResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: expected HTTP 409/403 on replayed callback token POST /decide, got %d", replayDecideResp.StatusCode)
	}
	replayCardReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, whAlert.ReviewCardURL, nil)
	if err != nil {
		t.Fatalf("build replay review card request: %v", err)
	}
	replayCardResp, err := cluster.httpClient.Do(replayCardReq)
	if err != nil {
		t.Fatalf("replay GET review card: %v", err)
	}
	_ = replayCardResp.Body.Close()
	if replayCardResp.StatusCode != http.StatusConflict && replayCardResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: expected HTTP 409/403 on replayed callback token GET /review, got %d", replayCardResp.StatusCode)
	}

	// Verify real CiliumNetworkPolicy created with ToFQDNs + strict companion kube-dns port 53 rules.dns.
	var cnp ciliumv2.CiliumNetworkPolicy
	wantPolicyName := policy.PolicyName(&narBefore)
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: wantPolicyName}, &cnp); err != nil {
		t.Fatalf("expected CiliumNetworkPolicy %s/%s: %v", e2eAgentNS, wantPolicyName, err)
	}
	if cnp.Spec == nil || len(cnp.Spec.Egress) != 2 {
		t.Fatalf("expected 2 Cilium egress rules (ToFQDNs + companion kube-dns), got %+v", cnp.Spec)
	}
	if cnp.Spec.EndpointSelector.MatchLabels["k8s:karinokagi.jjgadgets.tech/pod-id"] != podAID {
		t.Errorf("CiliumNetworkPolicy EndpointSelector missing Pod A pod-id %q: %+v", podAID, cnp.Spec.EndpointSelector.MatchLabels)
	}
	if len(cnp.Spec.Egress[0].ToFQDNs) != 1 || cnp.Spec.Egress[0].ToFQDNs[0].MatchName != "api.github.com" {
		t.Errorf("expected ToFQDNs api.github.com, got %+v", cnp.Spec.Egress[0].ToFQDNs)
	}
	dnsRule := cnp.Spec.Egress[1]
	if len(dnsRule.ToPorts) != 1 || len(dnsRule.ToPorts[0].Ports) != 1 || dnsRule.ToPorts[0].Ports[0].Port != "53" ||
		dnsRule.ToPorts[0].Rules == nil || len(dnsRule.ToPorts[0].Rules.DNS) != 1 ||
		dnsRule.ToPorts[0].Rules.DNS[0].MatchName != "api.github.com" ||
		dnsRule.ToPorts[0].Rules.DNS[0].MatchPattern != "" {
		t.Errorf("expected strict companion kube-dns port 53 rules.dns matching api.github.com (not wildcard), got %+v", dnsRule)
	}

	// 7. Verify user_prompt is wiped from BOTH replicas' RAM and absent from CR + slog.
	waitForCondition(t, 5*time.Second, "user_prompt wiped from both replicas", func() bool {
		_, inA := cluster.replicaA.promptStore.Get(narBefore.UID)
		_, inB := cluster.replicaB.promptStore.Get(narBefore.UID)
		return !inA && !inB
	})
	cluster.AssertNoSecretOrPromptLeakage(userPrompt, webhookSecret, ntfyToken, whAlert.CallbackToken)

	// 8. Verify single-use attestation replay fails closed AND DeepSeek-style hash-only
	// cross-replica attestation (without _attestation_id) resolves via PathInspectHash +
	// PopAttestationFromPeer over TLS 1.3 :8444.
	replayAttRes := callMCPToolRaw(
		t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, reqArgs, attestID),
	)
	if !replayAttRes.IsError {
		t.Fatalf("SECURITY VIOLATION: replaying consumed _attestation_id succeeded: %s", extractMCPText(t, replayAttRes))
	}

	listArgs := map[string]any{}
	// Attest on Replica A, invoke on Replica B WITHOUT _attestation_id (hash-only correlation).
	_ = cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-alert-1", attest.ToolListActiveNetworkAccess, listArgs, "")
	activeA := decodeToolResultJSON[mcpserver.ListActiveResult](t, callMCPToolRaw(
		t, cluster.ctx, mcpSessionB, attest.ToolListActiveNetworkAccess, marshalArgsWithAttestID(t, listArgs, ""),
	))
	if len(activeA.Grants) != 1 || activeA.Grants[0].RequestID != allowOut.RequestID {
		t.Fatalf("expected Pod A hash-only cross-replica list_active to return 1 active grant %q, got %+v", allowOut.RequestID, activeA.Grants)
	}

	// 9. Verify strict cross-pod isolation (list_active empty + revoke fail-closed for Pod B).
	attListB := cluster.Attest(cluster.replicaB, e2ePodBToken, "sess-pod-b", attest.ToolListActiveNetworkAccess, listArgs, "")
	activeB := decodeToolResultJSON[mcpserver.ListActiveResult](t, callMCPToolRaw(
		t, cluster.ctx, mcpSessionB, attest.ToolListActiveNetworkAccess, marshalArgsWithAttestID(t, listArgs, attListB),
	))
	if len(activeB.Grants) != 0 {
		t.Fatalf("SECURITY VIOLATION: Pod B saw Pod A's grants: %+v", activeB.Grants)
	}

	revokeArgs := map[string]any{"request_id": allowOut.RequestID}
	attRevokeB := cluster.Attest(cluster.replicaA, e2ePodBToken, "sess-pod-b", attest.ToolRevokeNetworkAccess, revokeArgs, "")
	revResB := callMCPToolRaw(t, cluster.ctx, mcpSessionB, attest.ToolRevokeNetworkAccess, marshalArgsWithAttestID(t, revokeArgs, attRevokeB))
	if !revResB.IsError {
		t.Fatalf("SECURITY VIOLATION: Pod B revoked Pod A's grant: %s", extractMCPText(t, revResB))
	}
	// Confirm Pod A's CiliumNetworkPolicy is untouched after Pod B's failed revoke.
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: wantPolicyName}, &cnp); err != nil {
		t.Fatalf("Pod A's CiliumNetworkPolicy must survive Pod B's failed revoke: %v", err)
	}
}

// TestE2E_LLMAutoReviewerAndDiscordEscalation_CNP proves Scenario 2:
// OpenAI Chat Completions AND Responses API auto-reviewers (allow, deny,
// ask-human) + kube-network-policies v1beta1 ClusterNetworkPolicy binding BOTH
// namespace AND pod-id + Discord Gateway WebSocket RBAC & Custom Deny Modal +
// immediate cluster-scoped CNP deletion on source Pod termination.
func TestE2E_LLMAutoReviewerAndDiscordEscalation_CNP(t *testing.T) {
	t.Run("chat_completions_allow_deny_and_pod_termination", func(t *testing.T) {
		const (
			llmAPIKey     = "sk-e2e-chat-completions-secret-4410"
			webhookSecret = "whsec-e2e-chat-completions-secret-4411"
			userPrompt    = "Pull package index from pypi.org (chat-secret-prompt-112)"
		)
		mockLLM := newE2EMockLLM(t, llmAPIKey)
		mockWebhook := newE2EMockWebhook(t, webhookSecret)

		cluster := newE2ECluster(t, e2eClusterOptions{
			configureCfg: func(cfg *config.Config) {
				cfg.NetworkPolicyKind = config.PolicyKindKubeNetworkPolicies
				cfg.CNPAPIVersion = config.CNPAPIVersionV1Beta1
				cfg.ReviewMode = config.ReviewModeLLM
				cfg.LLMAPIMode = config.LLMAPIModeChatCompletions
				cfg.LLMBaseURL = mockLLM.BaseURL()
				cfg.LLMAllowInsecureHTTP = true
				cfg.LLMAPIKey = logging.NewSecret(llmAPIKey)
				cfg.LLMModel = "e2e-reviewer-v1"
				cfg.ValidityMode = config.ValidityModeTTL
				cfg.WebhookURL = mockWebhook.server.URL
				cfg.WebhookSecret = logging.NewSecret(webhookSecret)
			},
		})
		podA := cluster.RegisterEnrolledPod("agent-cnp-a", e2ePodAToken, "")
		podAID := podA.Labels["karinokagi.jjgadgets.tech/pod-id"]
		mcpSessionB := cluster.ConnectMCP(cluster.replicaB)

		// 1. LLM allow -> v1beta1 ClusterNetworkPolicy binding namespace + pod-id.
		mockLLM.SetNext(llm.ActionAllow, "Matches verified user prompt for PyPI package metadata.")
		allowArgs := map[string]any{
			"justification": "Query PyPI metadata for requested dependency",
			"duration":      "10m",
			"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"pypi.org"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		}
		attAllow := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-llm-1", attest.ToolRequestNetworkAccess, allowArgs, userPrompt)
		allowRes := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, allowArgs, attAllow),
		))
		if allowRes.Action != "allow" {
			t.Fatalf("expected LLM allow, got %+v", allowRes)
		}
		if want := llm.StaticReasonForCode(llm.ReasonCodeTaskCorroborated); allowRes.Justification != want {
			t.Errorf("allow justification = %q, want static %q", allowRes.Justification, want)
		}
		pathSeen, promptSeen := mockLLM.LastRequest()
		if pathSeen != "/v1/chat/completions" {
			t.Errorf("expected /v1/chat/completions call, got %q", pathSeen)
		}
		if !strings.Contains(promptSeen, "<captured_user_prompt>") || !strings.Contains(promptSeen, userPrompt) {
			t.Errorf("expected LLM input to carry delimiter-isolated <captured_user_prompt>")
		}
		if strings.Contains(promptSeen, "Query PyPI metadata for requested dependency") || strings.Contains(promptSeen, "untrusted_agent_justification") {
			t.Errorf("SECURITY VIOLATION: LLM input must quarantine Spec.Justification (ADR 0017)")
		}

		var nar v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: allowRes.RequestID}, &nar); err != nil {
			t.Fatalf("get approved NAR: %v", err)
		}
		cnpName := policy.PolicyName(&nar)
		var cnp cnpv1beta1.ClusterNetworkPolicy
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Name: cnpName}, &cnp); err != nil {
			t.Fatalf("expected ClusterNetworkPolicy %q: %v", cnpName, err)
		}
		if cnp.Spec.Subject.Pods == nil ||
			cnp.Spec.Subject.Pods.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != e2eAgentNS ||
			cnp.Spec.Subject.Pods.PodSelector.MatchLabels["karinokagi.jjgadgets.tech/pod-id"] != podAID {
			t.Fatalf("ClusterNetworkPolicy subject must bind BOTH namespace and pod-id: %+v", cnp.Spec.Subject)
		}

		// 2. LLM deny -> Denied CR visible in list_denied_network_access with reviewer_source="llm".
		mockLLM.SetNext(llm.ActionDeny, "Exfiltration host evil.example.com is not corroborated by user prompt.")
		denyArgs := map[string]any{
			"justification": "Upload diagnostics to external endpoint",
			"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"evil.example.com"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		}
		attDeny := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-llm-1", attest.ToolRequestNetworkAccess, denyArgs, userPrompt)
		denyRes := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, denyArgs, attDeny),
		))
		if denyRes.Action != "deny" {
			t.Fatalf("expected LLM deny, got %+v", denyRes)
		}
		if want := llm.StaticReasonForCode(llm.ReasonCodePolicyViolation); denyRes.Justification != want {
			t.Errorf("deny justification = %q, want static %q", denyRes.Justification, want)
		}

		listDeniedArgs := map[string]any{"limit": 10}
		attListDenied := cluster.Attest(cluster.replicaB, e2ePodAToken, "sess-llm-1", attest.ToolListDeniedNetworkAccess, listDeniedArgs, "")
		deniedList := decodeToolResultJSON[mcpserver.ListDeniedResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSessionB, attest.ToolListDeniedNetworkAccess, marshalArgsWithAttestID(t, listDeniedArgs, attListDenied),
		))
		if len(deniedList.Denied) != 1 || deniedList.Denied[0].ReviewerSource != "llm" || deniedList.Denied[0].RequestID != denyRes.RequestID {
			t.Fatalf("expected denied list to include LLM denial %q, got %+v", denyRes.RequestID, deniedList.Denied)
		}

		// Pre-attest list_expired_network_access right before Pod A terminates so we
		// can verify BOTH list_expired visibility of pod_terminated AND post-termination
		// fail-closed HTTP 403 on new /api/v1/attest attempts.
		listExpiredArgs := map[string]any{"limit": 10}
		attListExpired := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-llm-1", attest.ToolListExpiredNetworkAccess, listExpiredArgs, "")

		// 3. Source Pod termination immediately deletes cluster-scoped ClusterNetworkPolicy
		// and transitions grant to Revoked (pod_terminated).
		if err := cluster.k8s.Delete(context.Background(), podA); err != nil {
			t.Fatalf("delete podA: %v", err)
		}
		waitForCondition(t, 5*time.Second, "ClusterNetworkPolicy deleted and NAR Revoked (pod_terminated)", func() bool {
			var checkCNP cnpv1beta1.ClusterNetworkPolicy
			cnpErr := cluster.k8s.Get(context.Background(), client.ObjectKey{Name: cnpName}, &checkCNP)
			if !apierrors.IsNotFound(cnpErr) {
				return false
			}
			var checkNAR v1alpha1.NetworkAccessRequest
			if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: allowRes.RequestID}, &checkNAR); err != nil {
				return false
			}
			return checkNAR.Status.Phase == v1alpha1.PhaseRevoked &&
				checkNAR.Status.TerminationReason == v1alpha1.TerminationReasonPodTerminated &&
				!checkNAR.Status.PolicyApplied
		})

		expiredList := decodeToolResultJSON[mcpserver.ListExpiredResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSessionB, attest.ToolListExpiredNetworkAccess, marshalArgsWithAttestID(t, listExpiredArgs, attListExpired),
		))
		if len(expiredList.Expired) != 1 ||
			expiredList.Expired[0].RequestID != allowRes.RequestID ||
			expiredList.Expired[0].TerminationReason != v1alpha1.TerminationReasonPodTerminated {
			t.Fatalf("expected pod_terminated grant in list_expired_network_access, got %+v", expiredList.Expired)
		}

		// Confirm terminated Pod A cannot obtain any new attestations (Layer 3 fail-closed).
		reqBody, _ := json.Marshal(identity.AttestRequest{
			ToolName:  attest.ToolListActiveNetworkAccess,
			ToolInput: json.RawMessage(`{}`),
			SessionID: "sess-llm-1",
		})
		httpReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, cluster.replicaA.appServer.URL+"/api/v1/attest", bytes.NewReader(reqBody))
		httpReq.Header.Set("Authorization", "Bearer "+e2ePodAToken)
		httpReq.Header.Set("Content-Type", "application/json")
		httpResp, err := cluster.httpClient.Do(httpReq)
		if err != nil {
			t.Fatalf("post-termination attest request: %v", err)
		}
		_ = httpResp.Body.Close()
		if httpResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 for terminated Pod attestation, got %d", httpResp.StatusCode)
		}

		if got := mockWebhook.AlertCount(); got != 0 {
			t.Fatalf("expected 0 webhook alerts for non-escalating LLM flow, got %d", got)
		}
		cluster.AssertNoSecretOrPromptLeakage(userPrompt, llmAPIKey, webhookSecret)
	})

	t.Run("responses_api_and_ask_human_discord_gateway_modal", func(t *testing.T) {
		const (
			llmAPIKey       = "sk-e2e-responses-secret-5520"
			discordBotToken = "discord-e2e-bot-secret-6630"
			discordChanID   = "chan-secops-1"
			authorizedUID   = "user-ops-42"
			unauthorizedUID = "user-evil-999"
			userPrompt      = "Check external webhook docs (responses-secret-prompt-334)"
			customDenyMsg   = "Use the internal mirror proxy instead of direct egress."
		)

		mockLLM := newE2EMockLLM(t, llmAPIKey)
		mockDiscord := newE2EMockDiscord(t, discordBotToken, discordChanID)
		// Ensure cluster cleanup shuts down Discord consumer BEFORE closing mockDiscord server.
		t.Cleanup(mockDiscord.Close)

		cluster := newE2ECluster(t, e2eClusterOptions{
			configureCfg: func(cfg *config.Config) {
				cfg.NetworkPolicyKind = config.PolicyKindKubeNetworkPolicies
				cfg.CNPAPIVersion = config.CNPAPIVersionV1Beta1
				cfg.ReviewMode = config.ReviewModeLLM
				cfg.LLMAPIMode = config.LLMAPIModeResponses
				cfg.LLMBaseURL = mockLLM.BaseURL()
				cfg.LLMAllowInsecureHTTP = true
				cfg.LLMAPIKey = logging.NewSecret(llmAPIKey)
				cfg.LLMModel = "e2e-responses-v1"
				cfg.ValidityMode = config.ValidityModeTTL
				cfg.DiscordBotToken = logging.NewSecret(discordBotToken)
				cfg.DiscordChannelID = discordChanID
				cfg.DiscordAllowedUserIDs = []string{authorizedUID}
			},
			notifierOpts: []notifier.Option{
				notifier.WithDiscordAPIBaseURL(mockDiscord.APIBaseURL()),
				notifier.WithDiscordGatewayURL(mockDiscord.GatewayURL()),
				notifier.WithDiscordReconnectBackoff(20 * time.Millisecond),
			},
		})
		_ = cluster.RegisterEnrolledPod("agent-resp-a", e2ePodAToken, "")
		mcpSessionB := cluster.ConnectMCP(cluster.replicaB)

		// Wait until leader Discord Gateway WebSocket completes Hello -> Identify -> READY.
		mockDiscord.WaitReady(t, 10*time.Second)

		// 1. Verify Responses API allow path end-to-end.
		mockLLM.SetNext(llm.ActionAllow, "Corroborated via Responses API.")
		respAllowArgs := map[string]any{
			"justification": "Fetch OpenAPI spec",
			"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"docs.example.com"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		}
		attRespAllow := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-resp-1", attest.ToolRequestNetworkAccess, respAllowArgs, userPrompt)
		respAllowOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, respAllowArgs, attRespAllow),
		))
		if respAllowOut.Action != "allow" {
			t.Fatalf("expected Responses API allow, got %+v", respAllowOut)
		}
		if pathSeen, _ := mockLLM.LastRequest(); pathSeen != "/v1/responses" {
			t.Fatalf("expected /v1/responses endpoint, got %q", pathSeen)
		}

		// 2. LLM ask-human -> escalates to Discord Gateway WebSocket -> RBAC reject -> Custom Modal deny.
		mockLLM.SetNext(llm.ActionAskHuman, "Ambiguous third-party destination; requires operator sign-off.")
		escArgs := map[string]any{
			"justification": "Need external mirror endpoint",
			"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"mirror.example.org"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		}
		attEsc := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-resp-1", attest.ToolRequestNetworkAccess, escArgs, userPrompt)
		escDone := callMCPToolAsync(cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, escArgs, attEsc))

		postedMsg := mockDiscord.WaitPostedMessage(t, 10*time.Second)
		postedJSON, _ := json.Marshal(postedMsg)
		if strings.Contains(string(postedJSON), userPrompt) {
			t.Fatal("SECURITY VIOLATION: Discord alert payload leaked user_prompt")
		}
		if !strings.Contains(string(postedJSON), "Need external mirror endpoint") {
			t.Errorf("expected Discord alert to still display Spec.Justification for human operator review: %s", string(postedJSON))
		}
		if strings.Contains(string(postedJSON), "Ambiguous third-party destination; requires operator sign-off.") {
			t.Errorf("SECURITY VIOLATION: Discord alert echoed raw model justification instead of static reason_code text")
		}
		if want := llm.StaticReasonForCode(llm.ReasonCodeAmbiguousTaskOrEvidence); !strings.Contains(string(postedJSON), want) {
			t.Errorf("expected Discord alert to carry static escalation reason %q, got %s", want, string(postedJSON))
		}

		// Find the PendingReview NAR UID from the cluster store.
		var pendingNAR v1alpha1.NetworkAccessRequest
		waitForCondition(t, 5*time.Second, "PendingReview NAR present", func() bool {
			var list v1alpha1.NetworkAccessRequestList
			if err := cluster.k8s.List(context.Background(), &list, client.InNamespace(e2eAgentNS)); err != nil {
				return false
			}
			for i := range list.Items {
				if list.Items[i].Status.Phase == v1alpha1.PhasePendingReview {
					pendingNAR = list.Items[i]
					return true
				}
			}
			return false
		})
		if want := llm.StaticReasonForCode(llm.ReasonCodeAmbiguousTaskOrEvidence); pendingNAR.Status.LLMEscalationReason != want {
			t.Errorf("pendingNAR.Status.LLMEscalationReason = %q, want static %q", pendingNAR.Status.LLMEscalationReason, want)
		}

		// 2a. Unauthorized Discord user clicks Approve -> rejected with ephemeral error.
		mockDiscord.SendInteraction(2, map[string]any{
			"id":         "int-unauth-1",
			"token":      "tok-unauth-1",
			"type":       3,
			"channel_id": discordChanID,
			"member": map[string]any{
				"user":  map[string]any{"id": unauthorizedUID},
				"roles": []string{},
			},
			"data": map[string]any{
				"custom_id": "knk:allow:" + string(pendingNAR.UID),
			},
		})
		unauthCB := mockDiscord.WaitCallback(t, "int-unauth-1", 5*time.Second)
		if cbType, _ := unauthCB["type"].(float64); int(cbType) != 4 {
			t.Fatalf("expected ephemeral channel message (type 4) for unauthorized user, got %+v", unauthCB)
		}
		dataMap, ok := unauthCB["data"].(map[string]any)
		if !ok {
			t.Fatalf("expected map data in unauthorized Discord callback, got %+v", unauthCB)
		}
		content, ok := dataMap["content"].(string)
		if !ok || !strings.Contains(strings.ToLower(content), "unauthorized") {
			t.Fatalf("expected Unauthorized string message, got %+v", unauthCB)
		}

		// 2b. Authorized Discord user selects "custom" from deny select menu -> Modal (type 9).
		mockDiscord.SendInteraction(3, map[string]any{
			"id":         "int-select-custom",
			"token":      "tok-select-custom",
			"type":       3,
			"channel_id": discordChanID,
			"member": map[string]any{
				"user":  map[string]any{"id": authorizedUID},
				"roles": []string{},
			},
			"data": map[string]any{
				"custom_id": "knk:deny_select:" + string(pendingNAR.UID),
				"values":    []string{"custom"},
			},
		})
		modalCB := mockDiscord.WaitCallback(t, "int-select-custom", 5*time.Second)
		if cbType, _ := modalCB["type"].(float64); int(cbType) != 9 {
			t.Fatalf("expected Modal callback (type 9) for custom deny selection, got %+v", modalCB)
		}

		// 2c. Authorized Discord user submits Modal with custom deny justification.
		mockDiscord.SendInteraction(4, map[string]any{
			"id":         "int-modal-submit",
			"token":      "tok-modal-submit",
			"type":       5,
			"channel_id": discordChanID,
			"member": map[string]any{
				"user":  map[string]any{"id": authorizedUID},
				"roles": []string{},
			},
			"data": map[string]any{
				"custom_id": "knk:deny_modal:" + string(pendingNAR.UID),
				"components": []map[string]any{
					{
						"components": []map[string]any{
							{
								"custom_id": "custom_reason",
								"value":     customDenyMsg,
							},
						},
					},
				},
			},
		})

		// Verify original Discord message components were cleared via PATCH.
		patched := mockDiscord.WaitPatchedMessage(t, 5*time.Second)
		comps, ok := patched["components"].([]any)
		if !ok || len(comps) != 0 {
			t.Fatalf("expected Discord message PATCH to clear components:[], got %+v", patched)
		}

		// Verify Replica B's /mcp returns action="deny" with operator's exact custom justification.
		var escOutcome mcpCallOutcome
		select {
		case escOutcome = <-escDone:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for escalated /mcp call to return after Discord modal deny")
		}
		if escOutcome.err != nil {
			t.Fatalf("escalated /mcp CallTool error: %v", escOutcome.err)
		}
		escOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, escOutcome.res)
		if escOut.Action != "deny" || escOut.Justification != customDenyMsg {
			t.Fatalf("expected deny with custom justification %q, got %+v", customDenyMsg, escOut)
		}

		cluster.AssertNoSecretOrPromptLeakage(userPrompt, llmAPIKey, discordBotToken)
	})
}

// TestE2E_DeterministicValidationGuardrailsAndCGNAT_Kubernetes proves Scenario 3:
// Stage 1 FQDN verbatim denial on kubernetes backend (zero LLM calls), Stage 3
// RFC1918/metadata/default-route/IPv4-mapped-metadata denials (zero LLM calls),
// and CGNAT 100.64.0.1/32 exception passing all 5 stages (including DryRunAll)
// and rendering a real networking.k8s.io/v1 NetworkPolicy.
func TestE2E_DeterministicValidationGuardrailsAndCGNAT_Kubernetes(t *testing.T) {
	const (
		llmAPIKey     = "sk-e2e-k8s-guardrail-secret-1234"
		webhookSecret = "whsec-e2e-k8s-guardrail-secret-1235"
		userPrompt    = "Connect to Tailscale CGNAT peer 100.64.0.1 (guardrail-secret-556)"
	)
	mockLLM := newE2EMockLLM(t, llmAPIKey)
	mockLLM.SetNext(llm.ActionAllow, "Approved CGNAT egress.")
	mockWebhook := newE2EMockWebhook(t, webhookSecret)

	cluster := newE2ECluster(t, e2eClusterOptions{
		configureCfg: func(cfg *config.Config) {
			cfg.NetworkPolicyKind = config.PolicyKindKubernetes
			cfg.ReviewMode = config.ReviewModeLLM
			cfg.LLMAPIMode = config.LLMAPIModeChatCompletions
			cfg.LLMBaseURL = mockLLM.BaseURL()
			cfg.LLMAllowInsecureHTTP = true
			cfg.LLMAPIKey = logging.NewSecret(llmAPIKey)
			cfg.LLMModel = "e2e-guardrail-v1"
			cfg.ValidityMode = config.ValidityModeTTL
			cfg.WebhookURL = mockWebhook.server.URL
			cfg.WebhookSecret = logging.NewSecret(webhookSecret)
		},
	})
	_ = cluster.RegisterEnrolledPod("agent-k8s-a", e2ePodAToken, "")
	mcpSessionB := cluster.ConnectMCP(cluster.replicaB)

	// 1. FQDN on kubernetes backend -> verbatim Stage 1 denial, zero LLM calls.
	fqdnArgs := map[string]any{
		"justification": "Try FQDN on native Kubernetes backend",
		"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"api.github.com"}}},
		"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
	}
	attFQDN := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-guard-1", attest.ToolRequestNetworkAccess, fqdnArgs, userPrompt)
	fqdnOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, callMCPToolRaw(
		t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, fqdnArgs, attFQDN),
	))
	if fqdnOut.Action != "deny" || fqdnOut.Justification != validation.ErrFQDNNotSupportedMessage {
		t.Fatalf("expected verbatim Stage 1 FQDN denial %q, got %+v", validation.ErrFQDNNotSupportedMessage, fqdnOut)
	}
	if mockLLM.CallCount() != 0 {
		t.Fatalf("expected 0 LLM calls on Stage 1 FQDN denial, got %d", mockLLM.CallCount())
	}

	// 2. Blocked CIDRs (RFC1918, metadata, default half-route, IPv4-mapped metadata) -> zero LLM calls.
	blockedCIDRs := []string{
		"10.0.0.1/32",
		"169.254.169.254/32",
		"0.0.0.0/1",
		"::ffff:169.254.169.254/128",
	}
	for _, cidr := range blockedCIDRs {
		args := map[string]any{
			"justification": "Probe blocked CIDR " + cidr,
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{cidr}}},
			"ports":         []map[string]any{{"port": 80, "protocol": "TCP"}},
		}
		attID := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-guard-1", attest.ToolRequestNetworkAccess, args, userPrompt)
		out := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, args, attID),
		))
		if out.Action != "deny" {
			t.Fatalf("expected blocked CIDR %s to be denied, got %+v", cidr, out)
		}
	}
	if mockLLM.CallCount() != 0 {
		t.Fatalf("expected 0 LLM calls across all blocked CIDRs, got %d", mockLLM.CallCount())
	}

	// Verify all 5 deterministic denials are recorded in list_denied_network_access (code-validator).
	listDeniedArgs := map[string]any{"limit": 20}
	attListDenied := cluster.Attest(cluster.replicaB, e2ePodAToken, "sess-guard-1", attest.ToolListDeniedNetworkAccess, listDeniedArgs, "")
	denied := decodeToolResultJSON[mcpserver.ListDeniedResult](t, callMCPToolRaw(
		t, cluster.ctx, mcpSessionB, attest.ToolListDeniedNetworkAccess, marshalArgsWithAttestID(t, listDeniedArgs, attListDenied),
	))
	if len(denied.Denied) != 5 {
		t.Fatalf("expected 5 deterministic denials, got %d: %+v", len(denied.Denied), denied.Denied)
	}
	for _, item := range denied.Denied {
		if item.ReviewerSource != "code-validator" {
			t.Errorf("expected reviewer_source=code-validator for %s, got %q", item.RequestID, item.ReviewerSource)
		}
	}

	// 3. CGNAT 100.64.0.1/32 passes all 5 deterministic stages (including DryRunAll) -> granted as NetworkPolicy!
	dryRunsBefore := cluster.k8s.DryRunCount()
	cgnatArgs := map[string]any{
		"justification": "Reach Tailscale CGNAT peer 100.64.0.1",
		"duration":      "10m",
		"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"100.64.0.1/32"}}},
		"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
	}
	attCGNAT := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-guard-1", attest.ToolRequestNetworkAccess, cgnatArgs, userPrompt)
	cgnatOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, callMCPToolRaw(
		t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, cgnatArgs, attCGNAT),
	))
	if cgnatOut.Action != "allow" {
		t.Fatalf("expected CGNAT 100.64.0.1/32 to be allowed, got %+v", cgnatOut)
	}
	if mockLLM.CallCount() != 1 {
		t.Fatalf("expected exactly 1 LLM call (only for CGNAT), got %d", mockLLM.CallCount())
	}
	if cluster.k8s.DryRunCount() <= dryRunsBefore {
		t.Fatal("expected Stage 5 DryRunAll Create to execute before LLM review")
	}

	var nar v1alpha1.NetworkAccessRequest
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: cgnatOut.RequestID}, &nar); err != nil {
		t.Fatalf("get CGNAT NAR: %v", err)
	}
	var np networkingv1.NetworkPolicy
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: policy.PolicyName(&nar)}, &np); err != nil {
		t.Fatalf("expected networking.k8s.io/v1 NetworkPolicy for CGNAT grant: %v", err)
	}
	if len(np.Spec.Egress) != 1 || len(np.Spec.Egress[0].To) != 1 || np.Spec.Egress[0].To[0].IPBlock == nil ||
		np.Spec.Egress[0].To[0].IPBlock.CIDR != "100.64.0.1/32" {
		t.Fatalf("unexpected CGNAT NetworkPolicy egress spec: %+v", np.Spec.Egress)
	}

	if got := mockWebhook.AlertCount(); got != 0 {
		t.Fatalf("expected 0 webhook alerts for non-escalating guardrail/CGNAT LLM flow, got %d", got)
	}
	cluster.AssertNoSecretOrPromptLeakage(userPrompt, llmAPIKey, webhookSecret)
}

// TestE2E_ValidityModesSiblingIsolationRevokeTimeoutAndAuditGC proves Scenario 4:
// turn mode sibling-session isolation, session mode revocation, ttl mode expiry +
// AUDIT_RETENTION GC, manual revoke_network_access, and REVIEW_TIMEOUT auto-deny
// with RAM prompt wipe.
func TestE2E_ValidityModesSiblingIsolationRevokeTimeoutAndAuditGC(t *testing.T) {
	postLifecycle := func(t *testing.T, cli *http.Client, urlStr, token, sessionID string) mcpserver.LifecycleEndResponse {
		t.Helper()
		rawBody, _ := json.Marshal(map[string]string{"session_id": sessionID})
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, urlStr, bytes.NewReader(rawBody))
		if err != nil {
			t.Fatalf("build lifecycle request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", urlStr, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s returned HTTP %d: %s", urlStr, resp.StatusCode, string(body))
		}
		var out mcpserver.LifecycleEndResponse
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode lifecycle response: %v", err)
		}
		return out
	}

	grantCIDR := func(t *testing.T, cluster *e2eCluster, sess *mcp.ClientSession, sessionID, cidr, dur string) (string, string) {
		t.Helper()
		args := map[string]any{
			"justification": "Grant " + cidr + " for " + sessionID,
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{cidr}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		}
		if dur != "" {
			args["duration"] = dur
		}
		attID := cluster.Attest(cluster.replicaA, e2ePodAToken, sessionID, attest.ToolRequestNetworkAccess, args, "Allow "+cidr)
		out := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, callMCPToolRaw(
			t, cluster.ctx, sess, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, args, attID),
		))
		if out.Action != "allow" {
			t.Fatalf("expected allow for %s, got %+v", cidr, out)
		}
		var nar v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: out.RequestID}, &nar); err != nil {
			t.Fatalf("get NAR %s: %v", out.RequestID, err)
		}
		return out.RequestID, policy.PolicyName(&nar)
	}

	t.Run("turn_mode_sibling_session_isolation", func(t *testing.T) {
		const webhookSecret = "whsec-e2e-turn-secret-9201"
		mockLLM := newE2EMockLLM(t, "sk-turn-secret")
		mockWebhook := newE2EMockWebhook(t, webhookSecret)
		cluster := newE2ECluster(t, e2eClusterOptions{
			configureCfg: func(cfg *config.Config) {
				cfg.NetworkPolicyKind = config.PolicyKindKubernetes
				cfg.ReviewMode = config.ReviewModeLLM
				cfg.LLMBaseURL = mockLLM.BaseURL()
				cfg.LLMAllowInsecureHTTP = true
				cfg.LLMAPIKey = logging.NewSecret("sk-turn-secret")
				cfg.LLMModel = "e2e-turn"
				cfg.ValidityMode = config.ValidityModeTurn
				cfg.WebhookURL = mockWebhook.server.URL
				cfg.WebhookSecret = logging.NewSecret(webhookSecret)
			},
		})
		_ = cluster.RegisterEnrolledPod("agent-turn", e2ePodAToken, "")
		mcpSess := cluster.ConnectMCP(cluster.replicaB)

		nar1, np1 := grantCIDR(t, cluster, mcpSess, "session-1", "1.1.1.1/32", "")
		nar2, np2 := grantCIDR(t, cluster, mcpSess, "session-2", "1.0.0.1/32", "")

		lcResp := postLifecycle(t, cluster.httpClient, cluster.replicaA.appServer.URL+mcpserver.PathLifecycleTurnEnd, e2ePodAToken, "session-1")
		if lcResp.RevokedCount != 1 || lcResp.Mode != v1alpha1.ValidityModeTurn {
			t.Fatalf("expected 1 turn-mode grant revoked, got %+v", lcResp)
		}

		// Session 1 NetworkPolicy immediately deleted and NAR Revoked (turn_ended).
		var checkNP networkingv1.NetworkPolicy
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: np1}, &checkNP); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Session 1 NetworkPolicy %s deleted, got err=%v", np1, err)
		}
		var checkNAR1 v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: nar1}, &checkNAR1); err != nil {
			t.Fatalf("get NAR1: %v", err)
		}
		if checkNAR1.Status.Phase != v1alpha1.PhaseRevoked || checkNAR1.Status.TerminationReason != v1alpha1.TerminationReasonTurnEnded {
			t.Fatalf("expected NAR1 Revoked(turn_ended), got phase=%s reason=%s", checkNAR1.Status.Phase, checkNAR1.Status.TerminationReason)
		}

		// Sibling Session 2 remains Approved and its NetworkPolicy remains intact!
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: np2}, &checkNP); err != nil {
			t.Fatalf("sibling Session 2 NetworkPolicy %s must remain active: %v", np2, err)
		}
		var checkNAR2 v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: nar2}, &checkNAR2); err != nil {
			t.Fatalf("get NAR2: %v", err)
		}
		if checkNAR2.Status.Phase != v1alpha1.PhaseApproved || !checkNAR2.Status.PolicyApplied {
			t.Fatalf("expected sibling Session 2 to remain Approved & applied, got %+v", checkNAR2.Status)
		}
		if got := mockWebhook.AlertCount(); got != 0 {
			t.Fatalf("expected 0 webhook alerts for non-escalating turn-mode LLM flow, got %d", got)
		}
		cluster.AssertNoSecretOrPromptLeakage("sk-turn-secret", webhookSecret, "Allow 1.1.1.1/32", "Allow 1.0.0.1/32")
	})

	t.Run("session_mode_revocation", func(t *testing.T) {
		const webhookSecret = "whsec-e2e-sess-secret-9701"
		mockLLM := newE2EMockLLM(t, "sk-sess-secret")
		mockWebhook := newE2EMockWebhook(t, webhookSecret)
		cluster := newE2ECluster(t, e2eClusterOptions{
			configureCfg: func(cfg *config.Config) {
				cfg.NetworkPolicyKind = config.PolicyKindKubernetes
				cfg.ReviewMode = config.ReviewModeLLM
				cfg.LLMBaseURL = mockLLM.BaseURL()
				cfg.LLMAllowInsecureHTTP = true
				cfg.LLMAPIKey = logging.NewSecret("sk-sess-secret")
				cfg.LLMModel = "e2e-session"
				cfg.ValidityMode = config.ValidityModeSession
				cfg.WebhookURL = mockWebhook.server.URL
				cfg.WebhookSecret = logging.NewSecret(webhookSecret)
			},
		})
		_ = cluster.RegisterEnrolledPod("agent-sess", e2ePodAToken, "")
		mcpSess := cluster.ConnectMCP(cluster.replicaB)

		nar2, np2 := grantCIDR(t, cluster, mcpSess, "session-2", "8.8.8.8/32", "")
		_, np3 := grantCIDR(t, cluster, mcpSess, "session-3", "8.8.4.4/32", "")

		lcResp := postLifecycle(t, cluster.httpClient, cluster.replicaB.appServer.URL+mcpserver.PathLifecycleSessEnd, e2ePodAToken, "session-2")
		if lcResp.RevokedCount != 1 || lcResp.Mode != v1alpha1.ValidityModeSession {
			t.Fatalf("expected 1 session-mode grant revoked, got %+v", lcResp)
		}

		var checkNP networkingv1.NetworkPolicy
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: np2}, &checkNP); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Session 2 NetworkPolicy deleted, got err=%v", err)
		}
		var checkNAR v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: nar2}, &checkNAR); err != nil {
			t.Fatalf("get NAR2: %v", err)
		}
		if checkNAR.Status.Phase != v1alpha1.PhaseRevoked || checkNAR.Status.TerminationReason != v1alpha1.TerminationReasonSessionEnded {
			t.Fatalf("expected Revoked(session_ended), got phase=%s reason=%s", checkNAR.Status.Phase, checkNAR.Status.TerminationReason)
		}
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: np3}, &checkNP); err != nil {
			t.Fatalf("sibling Session 3 NetworkPolicy must remain active: %v", err)
		}
		if got := mockWebhook.AlertCount(); got != 0 {
			t.Fatalf("expected 0 webhook alerts for non-escalating session-mode LLM flow, got %d", got)
		}
		cluster.AssertNoSecretOrPromptLeakage("sk-sess-secret", webhookSecret, "Allow 8.8.8.8/32", "Allow 8.8.4.4/32")
	})

	t.Run("ttl_expiry_manual_revoke_and_audit_retention_gc", func(t *testing.T) {
		const webhookSecret = "whsec-e2e-ttl-secret-1011"
		mockLLM := newE2EMockLLM(t, "sk-ttl-secret")
		mockWebhook := newE2EMockWebhook(t, webhookSecret)
		cluster := newE2ECluster(t, e2eClusterOptions{
			configureCfg: func(cfg *config.Config) {
				cfg.NetworkPolicyKind = config.PolicyKindKubernetes
				cfg.ReviewMode = config.ReviewModeLLM
				cfg.LLMBaseURL = mockLLM.BaseURL()
				cfg.LLMAllowInsecureHTTP = true
				cfg.LLMAPIKey = logging.NewSecret("sk-ttl-secret")
				cfg.LLMModel = "e2e-ttl"
				cfg.ValidityMode = config.ValidityModeTTL
				cfg.DefaultGrantTTL = 5 * time.Minute
				cfg.MaxGrantTTL = 15 * time.Minute
				cfg.AuditRetention = 2 * time.Hour
				cfg.WebhookURL = mockWebhook.server.URL
				cfg.WebhookSecret = logging.NewSecret(webhookSecret)
			},
		})
		_ = cluster.RegisterEnrolledPod("agent-ttl", e2ePodAToken, "")
		mcpSess := cluster.ConnectMCP(cluster.replicaB)

		// Grant 1: expires via TTL + retained until AUDIT_RETENTION + GC'd after AUDIT_RETENTION.
		narTTL, npTTL := grantCIDR(t, cluster, mcpSess, "sess-ttl-1", "9.9.9.9/32", "5m")
		// Grant 2: revoked manually via revoke_network_access.
		narRev, npRev := grantCIDR(t, cluster, mcpSess, "sess-ttl-1", "149.112.112.112/32", "10m")

		revArgs := map[string]any{"request_id": narRev}
		attRev := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-ttl-1", attest.ToolRevokeNetworkAccess, revArgs, "")
		revOut := decodeToolResultJSON[mcpserver.RevokeNetworkAccessResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSess, attest.ToolRevokeNetworkAccess, marshalArgsWithAttestID(t, revArgs, attRev),
		))
		if !revOut.Revoked || revOut.RequestID != narRev {
			t.Fatalf("expected manual revoke success, got %+v", revOut)
		}
		var checkNP networkingv1.NetworkPolicy
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: npRev}, &checkNP); !apierrors.IsNotFound(err) {
			t.Fatalf("expected manually revoked NetworkPolicy %s deleted, got err=%v", npRev, err)
		}

		// Advance clock past 5m TTL -> Sweeper expires narTTL and deletes child NetworkPolicy.
		cluster.AdvanceAndSweep(6 * time.Minute)
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: npTTL}, &checkNP); !apierrors.IsNotFound(err) {
			t.Fatalf("expected TTL-expired NetworkPolicy %s deleted, got err=%v", npTTL, err)
		}
		var expiredNAR v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: narTTL}, &expiredNAR); err != nil {
			t.Fatalf("terminal CR must be retained before AUDIT_RETENTION: %v", err)
		}
		if expiredNAR.Status.Phase != v1alpha1.PhaseExpired || expiredNAR.Status.TerminationReason != v1alpha1.TerminationReasonTTLExpired {
			t.Fatalf("expected Expired(ttl_expired), got phase=%s reason=%s", expiredNAR.Status.Phase, expiredNAR.Status.TerminationReason)
		}

		// Both agent_revoked and ttl_expired are visible in list_expired_network_access before AUDIT_RETENTION.
		listExpArgs := map[string]any{"limit": 10}
		attListExp := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-ttl-1", attest.ToolListExpiredNetworkAccess, listExpArgs, "")
		expList := decodeToolResultJSON[mcpserver.ListExpiredResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSess, attest.ToolListExpiredNetworkAccess, marshalArgsWithAttestID(t, listExpArgs, attListExp),
		))
		if len(expList.Expired) != 2 {
			t.Fatalf("expected 2 expired/revoked grants before AUDIT_RETENTION, got %+v", expList.Expired)
		}

		// Advance clock past AUDIT_RETENTION (2h) -> Sweeper garbage-collects terminal CRs.
		cluster.AdvanceAndSweep(2*time.Hour + time.Minute)
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: narTTL}, &expiredNAR); !apierrors.IsNotFound(err) {
			t.Fatalf("expected narTTL GC'd after AUDIT_RETENTION, got err=%v", err)
		}
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: narRev}, &expiredNAR); !apierrors.IsNotFound(err) {
			t.Fatalf("expected narRev GC'd after AUDIT_RETENTION, got err=%v", err)
		}
		if got := mockWebhook.AlertCount(); got != 0 {
			t.Fatalf("expected 0 webhook alerts for non-escalating TTL LLM flow, got %d", got)
		}
		cluster.AssertNoSecretOrPromptLeakage("sk-ttl-secret", webhookSecret, "Allow 9.9.9.9/32", "Allow 149.112.112.112/32")
	})

	t.Run("review_timeout_auto_denies_and_wipes_ram_prompt", func(t *testing.T) {
		const timeoutPrompt = "Temporary review prompt that MUST vanish on REVIEW_TIMEOUT (secret-to-778)"
		mockWebhook := newE2EMockWebhook(t, "whsec-timeout-secret")
		cluster := newE2ECluster(t, e2eClusterOptions{
			configureCfg: func(cfg *config.Config) {
				cfg.NetworkPolicyKind = config.PolicyKindKubernetes
				cfg.ReviewMode = config.ReviewModeAlert
				cfg.ReviewTimeout = 3 * time.Minute
				cfg.ValidityMode = config.ValidityModeTTL
				cfg.WebhookURL = mockWebhook.server.URL
				cfg.WebhookSecret = logging.NewSecret("whsec-timeout-secret")
			},
		})
		_ = cluster.RegisterEnrolledPod("agent-timeout", e2ePodAToken, "")
		mcpSess := cluster.ConnectMCP(cluster.replicaB)

		args := map[string]any{
			"justification": "Unanswered human review request",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		}
		attID := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-to-1", attest.ToolRequestNetworkAccess, args, timeoutPrompt)
		done := callMCPToolAsync(cluster.ctx, mcpSess, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, args, attID))

		alert := mockWebhook.WaitForAlert(t, 10*time.Second)
		var pending v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: alert.Namespace, Name: alert.Name}, &pending); err != nil {
			t.Fatalf("get pending NAR: %v", err)
		}
		if _, ok := cluster.replicaB.promptStore.Get(pending.UID); !ok {
			t.Fatal("expected prompt to be held in Replica B RAM while PendingReview")
		}

		// Advance clock past REVIEW_TIMEOUT -> Sweeper auto-denies with reviewer="timeout" and wipes RAM.
		cluster.AdvanceAndSweep(4 * time.Minute)

		var outcome mcpCallOutcome
		select {
		case outcome = <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for /mcp to unblock after REVIEW_TIMEOUT")
		}
		if outcome.err != nil {
			t.Fatalf("review timeout /mcp CallTool error: %v", outcome.err)
		}
		out := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, outcome.res)
		if out.Action != "deny" || out.RequestID != alert.Name {
			t.Fatalf("expected timeout deny for %s, got %+v", alert.Name, out)
		}

		var timedOut v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: alert.Namespace, Name: alert.Name}, &timedOut); err != nil {
			t.Fatalf("get timed-out NAR: %v", err)
		}
		if timedOut.Status.Phase != v1alpha1.PhaseDenied || timedOut.Status.Reviewer != "timeout" {
			t.Fatalf("expected Denied by reviewer=timeout, got phase=%s reviewer=%s", timedOut.Status.Phase, timedOut.Status.Reviewer)
		}
		waitForCondition(t, 5*time.Second, "RAM prompt wiped after timeout", func() bool {
			_, inA := cluster.replicaA.promptStore.Get(pending.UID)
			_, inB := cluster.replicaB.promptStore.Get(pending.UID)
			return !inA && !inB
		})
		cluster.AssertNoSecretOrPromptLeakage(timeoutPrompt, "whsec-timeout-secret", alert.CallbackToken)
	})
}

// TestE2E_HarnessHookScriptCrossReplicaIntegration proves Scenario 5:
// executes the real deploy/hooks/karinokagi-hook.sh (prompt-submit ->
// pre-tool-use -> turn-end) against live Replica A, feeds the hook's injected
// _attestation_id into a real MCP client call against Replica B, and verifies
// cross-replica attestation pop, LLM prompt receipt, and turn-end cleanup.
func TestE2E_HarnessHookScriptCrossReplicaIntegration(t *testing.T) {
	const (
		llmAPIKey     = "sk-e2e-hook-secret-8890"
		webhookSecret = "whsec-e2e-hook-secret-8891"
		userPrompt    = "Inspect Go 1.27 release notes on api.github.com (hook-secret-prompt-442)"
		sessionID     = "hook-sess-e2e-1"
	)

	hookScript, err := filepath.Abs(filepath.Join("..", "..", "deploy", "hooks", "karinokagi-hook.sh"))
	if err != nil {
		t.Fatalf("resolve hook script path: %v", err)
	}
	if _, err := os.Stat(hookScript); err != nil {
		t.Fatalf("hook script missing at %s: %v", hookScript, err)
	}

	mockLLM := newE2EMockLLM(t, llmAPIKey)
	mockLLM.SetNext(llm.ActionAllow, "Hook-attested user prompt explicitly authorizes api.github.com.")
	mockWebhook := newE2EMockWebhook(t, webhookSecret)

	cluster := newE2ECluster(t, e2eClusterOptions{
		configureCfg: func(cfg *config.Config) {
			cfg.NetworkPolicyKind = config.PolicyKindCilium
			cfg.ReviewMode = config.ReviewModeLLM
			cfg.LLMBaseURL = mockLLM.BaseURL()
			cfg.LLMAllowInsecureHTTP = true
			cfg.LLMAPIKey = logging.NewSecret(llmAPIKey)
			cfg.LLMModel = "e2e-hook-v1"
			cfg.ValidityMode = config.ValidityModeTurn
			cfg.WebhookURL = mockWebhook.server.URL
			cfg.WebhookSecret = logging.NewSecret(webhookSecret)
		},
	})
	_ = cluster.RegisterEnrolledPod("agent-hook-a", e2ePodAToken, "")

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(e2ePodAToken), 0o600); err != nil {
		t.Fatalf("write pod token file: %v", err)
	}
	promptDir := filepath.Join(t.TempDir(), "prompts")

	runHook := func(stdinPayload string, args ...string) string {
		t.Helper()
		cmdArgs := append([]string{hookScript}, args...)
		cmd := exec.CommandContext(context.Background(), "bash", cmdArgs...) //nolint:gosec // repo-owned hook script
		cmd.Env = append(os.Environ(),
			"KARINOKAGI_URL="+cluster.replicaA.appServer.URL,
			"KARINOKAGI_TOKEN_FILE="+tokenFile,
			"KARINOKAGI_PROMPT_DIR="+promptDir,
		)
		cmd.Stdin = strings.NewReader(stdinPayload)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("karinokagi-hook.sh %v failed: %v\nstdout: %s\nstderr: %s", args, err, stdout.String(), stderr.String())
		}
		return stdout.String()
	}

	// 1. prompt-submit stages the user prompt locally (0600, zero network).
	submitJSON, _ := json.Marshal(map[string]string{
		"session_id": sessionID,
		"prompt":     userPrompt,
	})
	runHook(string(submitJSON), "prompt-submit")

	stagedPromptFile := filepath.Join(promptDir, sessionID+".prompt")
	fi, err := os.Stat(stagedPromptFile)
	if err != nil {
		t.Fatalf("expected staged prompt file %s: %v", stagedPromptFile, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected staged prompt file mode 0600, got %o", fi.Mode().Perm())
	}

	// 2. pre-tool-use calls live Replica A POST /api/v1/attest and injects _attestation_id.
	preToolPayload, _ := json.Marshal(map[string]any{
		"session_id": sessionID,
		"tool_name":  "mcp__karinokagi__request_network_access",
		"tool_input": map[string]any{
			"justification": "Fetch Go release info from GitHub API",
			"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"api.github.com"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	hookStdout := runHook(string(preToolPayload), "pre-tool-use", "--format=claude")

	var hookOut struct {
		HookSpecificOutput struct {
			PermissionDecision string          `json:"permissionDecision"`
			UpdatedInput       json.RawMessage `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(hookStdout), &hookOut); err != nil {
		t.Fatalf("parse pre-tool-use hook output %q: %v", hookStdout, err)
	}
	if hookOut.HookSpecificOutput.PermissionDecision != "allow" || len(hookOut.HookSpecificOutput.UpdatedInput) == 0 {
		t.Fatalf("unexpected pre-tool-use output: %s", hookStdout)
	}
	var updatedMap map[string]any
	if err := json.Unmarshal(hookOut.HookSpecificOutput.UpdatedInput, &updatedMap); err != nil {
		t.Fatalf("parse updatedInput: %v", err)
	}
	if attID, _ := updatedMap[attest.AttestationIDField].(string); attID == "" {
		t.Fatalf("hook did not inject _attestation_id into updatedInput: %s", string(hookOut.HookSpecificOutput.UpdatedInput))
	}

	// 3. Feed hook's exact updatedInput into a real MCP client call against Replica B!
	mcpSessionB := cluster.ConnectMCP(cluster.replicaB)
	mcpRes := callMCPToolRaw(t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, hookOut.HookSpecificOutput.UpdatedInput)
	grantOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, mcpRes)
	if grantOut.Action != "allow" {
		t.Fatalf("expected cross-replica hook-attested MCP call to succeed, got %+v", grantOut)
	}
	// Verify the Reviewer LLM received the hook-staged user prompt across replicas.
	if _, llmPrompt := mockLLM.LastRequest(); !strings.Contains(llmPrompt, userPrompt) {
		t.Fatalf("expected LLM reviewer to receive hook-staged user_prompt across replicas")
	}

	var nar v1alpha1.NetworkAccessRequest
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: grantOut.RequestID}, &nar); err != nil {
		t.Fatalf("get granted NAR: %v", err)
	}
	cnpName := policy.PolicyName(&nar)
	var cnp ciliumv2.CiliumNetworkPolicy
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: cnpName}, &cnp); err != nil {
		t.Fatalf("expected CiliumNetworkPolicy %s created: %v", cnpName, err)
	}

	// 4. turn-end shreds the staged prompt file AND revokes the active turn-mode grant via Replica A!
	turnEndJSON, _ := json.Marshal(map[string]string{"session_id": sessionID})
	runHook(string(turnEndJSON), "turn-end")

	if _, err := os.Stat(stagedPromptFile); !os.IsNotExist(err) {
		t.Fatalf("expected turn-end hook to shred/delete staged prompt file %s, got err=%v", stagedPromptFile, err)
	}
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: cnpName}, &cnp); !apierrors.IsNotFound(err) {
		t.Fatalf("expected turn-end hook to immediately delete CiliumNetworkPolicy %s, got err=%v", cnpName, err)
	}
	if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: grantOut.RequestID}, &nar); err != nil {
		t.Fatalf("get revoked NAR: %v", err)
	}
	if nar.Status.Phase != v1alpha1.PhaseRevoked || nar.Status.TerminationReason != v1alpha1.TerminationReasonTurnEnded {
		t.Fatalf("expected Revoked(turn_ended), got phase=%s reason=%s", nar.Status.Phase, nar.Status.TerminationReason)
	}

	if got := mockWebhook.AlertCount(); got != 0 {
		t.Fatalf("expected 0 webhook alerts for non-escalating hook LLM flow, got %d", got)
	}
	// Verify no hook/prompt/secret leakage in structured slog or CRs.
	cluster.AssertNoSecretOrPromptLeakage(userPrompt, llmAPIKey, webhookSecret)
}

// TestE2E_DeterministicHumanGatesAndPromptTrustPolicy_Cilium proves ADR 0018
// end-to-end across 2 Active-Active replicas, TLS 1.3 :8444 peer mesh, signed
// webhooks, and honest-provenance HTML review cards:
//  1. REQUIRE_HUMAN_FQDN_PATTERNS escalates matching LLM ActionAllow to human
//     review (operator_policy_requires_human), preserves terminal LLM denials,
//     and allows non-matching requests automatically.
//  2. PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=verified escalates in-pod hook LLM
//     ActionAllow (PromptTrustUnverified) to human review
//     (prompt_trust_insufficient), completing cleanly on human approval across
//     replicas with zero prompt/secret leakage.
func TestE2E_DeterministicHumanGatesAndPromptTrustPolicy_Cilium(t *testing.T) {
	t.Run("require_human_fqdn_patterns_escalates_allow_and_preserves_deny", func(t *testing.T) {
		const (
			llmAPIKey     = "sk-e2e-adr0018-gates-secret-5101"
			webhookSecret = "whsec-e2e-adr0018-gates-secret-5102"
			userPrompt    = "Query quarterly report from ledger.finance.example (gates-secret-prompt-5103)"
		)
		mockLLM := newE2EMockLLM(t, llmAPIKey)
		mockWebhook := newE2EMockWebhook(t, webhookSecret)

		cluster := newE2ECluster(t, e2eClusterOptions{
			configureCfg: func(cfg *config.Config) {
				cfg.NetworkPolicyKind = config.PolicyKindCilium
				cfg.ReviewMode = config.ReviewModeLLM
				cfg.LLMAPIMode = config.LLMAPIModeChatCompletions
				cfg.LLMBaseURL = mockLLM.BaseURL()
				cfg.LLMAllowInsecureHTTP = true
				cfg.LLMAPIKey = logging.NewSecret(llmAPIKey)
				cfg.LLMModel = "e2e-adr0018-gates"
				cfg.ValidityMode = config.ValidityModeTTL
				cfg.PromptTrustMinForAutoAllow = config.PromptTrustMinUnverified
				cfg.RequireHumanFQDNPatterns = []string{"*.finance.example"}
				cfg.RequireHumanPorts = []int32{22}
				cfg.WebhookURL = mockWebhook.server.URL
				cfg.WebhookSecret = logging.NewSecret(webhookSecret)
			},
		})
		_ = cluster.RegisterEnrolledPod("agent-adr0018-gates", e2ePodAToken, "")
		mcpSessionB := cluster.ConnectMCP(cluster.replicaB)

		// 1. Matching FQDN ledger.finance.example:443 with LLM ActionAllow ->
		//    deterministic escalation (operator_policy_requires_human), signed
		//    webhook fires, human views honest card on Replica A over :8444
		//    and approves -> Replica B returns allow + CiliumNetworkPolicy applied.
		mockLLM.SetNext(llm.ActionAllow, "Matches captured user prompt for finance ledger.")
		financeArgs := map[string]any{
			"justification": "Query finance ledger over HTTPS",
			"duration":      "10m",
			"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"ledger.finance.example"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		}
		attFinance := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-gates-1", attest.ToolRequestNetworkAccess, financeArgs, userPrompt)
		financeDone := callMCPToolAsync(cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, financeArgs, attFinance))

		whAlert := mockWebhook.WaitForAlert(t, 10*time.Second)
		mockWebhook.AssertAllValidAndNoPrompt(t, userPrompt)

		var pendingNAR v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: whAlert.Namespace, Name: whAlert.Name}, &pendingNAR); err != nil {
			t.Fatalf("get pending finance NAR: %v", err)
		}
		if pendingNAR.Status.Phase != v1alpha1.PhasePendingReview {
			t.Fatalf("expected PhasePendingReview, got %q", pendingNAR.Status.Phase)
		}
		if want := llm.StaticReasonForCode(llm.ReasonCodeOperatorPolicyRequiresHuman); pendingNAR.Status.LLMEscalationReason != want {
			t.Fatalf("LLMEscalationReason = %q, want %q", pendingNAR.Status.LLMEscalationReason, want)
		}

		// Human fetches GET /review/{ns}/{name} on Replica A (fetches prompt + trust from Replica B over :8444).
		cardReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, whAlert.ReviewCardURL, nil)
		if err != nil {
			t.Fatalf("build review card request: %v", err)
		}
		cardResp, err := cluster.httpClient.Do(cardReq)
		if err != nil {
			t.Fatalf("GET review card on Replica A: %v", err)
		}
		cardHTMLBytes, _ := io.ReadAll(cardResp.Body)
		_ = cardResp.Body.Close()
		cardHTML := string(cardHTMLBytes)
		if cardResp.StatusCode != http.StatusOK {
			t.Fatalf("GET review card returned HTTP %d: %s", cardResp.StatusCode, cardHTML)
		}
		if !strings.Contains(cardHTML, "Captured User Prompt (Unverified — In-Pod Hook)") || !strings.Contains(cardHTML, userPrompt) {
			t.Fatalf("expected honest unverified provenance heading and prompt on review card")
		}
		if strings.Contains(cardHTML, "Verified User Prompt") {
			t.Fatalf("SECURITY VIOLATION: review card must never display 'Verified User Prompt'")
		}

		// Human submits POST /decide action=allow on Replica A.
		form := url.Values{
			"token":    {whAlert.CallbackToken},
			"reviewer": {"web"},
			"action":   {"allow"},
		}
		decideReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, whAlert.DecideAPIURL, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatalf("build decide request: %v", err)
		}
		decideReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		decideResp, err := cluster.httpClient.Do(decideReq)
		if err != nil {
			t.Fatalf("POST decide on Replica A: %v", err)
		}
		decideBody, _ := io.ReadAll(decideResp.Body)
		_ = decideResp.Body.Close()
		if decideResp.StatusCode != http.StatusOK {
			t.Fatalf("POST decide returned HTTP %d: %s", decideResp.StatusCode, string(decideBody))
		}

		var financeOutcome mcpCallOutcome
		select {
		case financeOutcome = <-financeDone:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for Replica B /mcp after human approval")
		}
		if financeOutcome.err != nil {
			t.Fatalf("Replica B /mcp error: %v", financeOutcome.err)
		}
		financeOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, financeOutcome.res)
		if financeOut.Action != "allow" || financeOut.RequestID != whAlert.Name {
			t.Fatalf("expected allow for %s, got %+v", whAlert.Name, financeOut)
		}
		var financeCNP ciliumv2.CiliumNetworkPolicy
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: policy.PolicyName(&pendingNAR)}, &financeCNP); err != nil {
			t.Fatalf("expected CiliumNetworkPolicy applied after human approval: %v", err)
		}

		// 2. Matching FQDN ledger.finance.example:443 with LLM ActionDeny ->
		//    stays terminal deny (must NOT escalate or send a second alert).
		mockLLM.SetNext(llm.ActionDeny, "Policy violation on finance ledger.")
		attDeny := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-gates-1", attest.ToolRequestNetworkAccess, financeArgs, userPrompt)
		denyOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, financeArgs, attDeny),
		))
		if denyOut.Action != "deny" {
			t.Fatalf("expected terminal deny when LLM denies matching REQUIRE_HUMAN FQDN, got %+v", denyOut)
		}
		if got := mockWebhook.AlertCount(); got != 1 {
			t.Fatalf("expected webhook alert count to remain 1 after terminal LLM deny, got %d", got)
		}

		// 3. Non-matching FQDN docs.example:443 with LLM ActionAllow ->
		//    auto-allowed immediately without human escalation.
		mockLLM.SetNext(llm.ActionAllow, "Corroborated docs lookup.")
		docsArgs := map[string]any{
			"justification": "Fetch docs from docs.example",
			"duration":      "10m",
			"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"docs.example"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		}
		attDocs := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-gates-1", attest.ToolRequestNetworkAccess, docsArgs, userPrompt)
		docsOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, callMCPToolRaw(
			t, cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, docsArgs, attDocs),
		))
		if docsOut.Action != "allow" {
			t.Fatalf("expected non-matching docs.example to auto-allow, got %+v", docsOut)
		}
		if got := mockWebhook.AlertCount(); got != 1 {
			t.Fatalf("expected webhook alert count to remain 1 after auto-allowed docs.example, got %d", got)
		}

		waitForCondition(t, 5*time.Second, "RAM prompt wiped across both replicas", func() bool {
			_, inA := cluster.replicaA.promptStore.Get(pendingNAR.UID)
			_, inB := cluster.replicaB.promptStore.Get(pendingNAR.UID)
			return !inA && !inB
		})
		cluster.AssertNoSecretOrPromptLeakage(userPrompt, llmAPIKey, webhookSecret, whAlert.CallbackToken)
	})

	t.Run("prompt_trust_min_verified_escalates_in_pod_hook_allow", func(t *testing.T) {
		const (
			llmAPIKey     = "sk-e2e-adr0018-trust-secret-5201"
			webhookSecret = "whsec-e2e-adr0018-trust-secret-5202"
			userPrompt    = "Fetch release metadata from docs.example (trust-secret-prompt-5203)"
		)
		mockLLM := newE2EMockLLM(t, llmAPIKey)
		mockWebhook := newE2EMockWebhook(t, webhookSecret)

		cluster := newE2ECluster(t, e2eClusterOptions{
			configureCfg: func(cfg *config.Config) {
				cfg.NetworkPolicyKind = config.PolicyKindCilium
				cfg.ReviewMode = config.ReviewModeLLM
				cfg.LLMAPIMode = config.LLMAPIModeChatCompletions
				cfg.LLMBaseURL = mockLLM.BaseURL()
				cfg.LLMAllowInsecureHTTP = true
				cfg.LLMAPIKey = logging.NewSecret(llmAPIKey)
				cfg.LLMModel = "e2e-adr0018-trust"
				cfg.ValidityMode = config.ValidityModeTTL
				cfg.PromptTrustMinForAutoAllow = config.PromptTrustMinVerified
				cfg.WebhookURL = mockWebhook.server.URL
				cfg.WebhookSecret = logging.NewSecret(webhookSecret)
			},
		})
		_ = cluster.RegisterEnrolledPod("agent-adr0018-trust", e2ePodAToken, "")
		mcpSessionB := cluster.ConnectMCP(cluster.replicaB)

		// In-pod hook attests on Replica A (stamps PromptTrustUnverified), calls
		// /mcp on Replica B while mockLLM returns ActionAllow. Under
		// PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=verified, ActionAllow MUST escalate to
		// PendingReview with ReasonCodePromptTrustInsufficient.
		mockLLM.SetNext(llm.ActionAllow, "Corroborated docs request.")
		reqArgs := map[string]any{
			"justification": "Fetch docs from docs.example",
			"duration":      "10m",
			"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"docs.example"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		}
		attID := cluster.Attest(cluster.replicaA, e2ePodAToken, "sess-trust-1", attest.ToolRequestNetworkAccess, reqArgs, userPrompt)
		mcpDone := callMCPToolAsync(cluster.ctx, mcpSessionB, attest.ToolRequestNetworkAccess, marshalArgsWithAttestID(t, reqArgs, attID))

		whAlert := mockWebhook.WaitForAlert(t, 10*time.Second)
		mockWebhook.AssertAllValidAndNoPrompt(t, userPrompt)

		var pendingNAR v1alpha1.NetworkAccessRequest
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: whAlert.Namespace, Name: whAlert.Name}, &pendingNAR); err != nil {
			t.Fatalf("get pending trust NAR: %v", err)
		}
		if pendingNAR.Status.Phase != v1alpha1.PhasePendingReview {
			t.Fatalf("expected PhasePendingReview, got %q", pendingNAR.Status.Phase)
		}
		if want := llm.StaticReasonForCode(llm.ReasonCodePromptTrustInsufficient); pendingNAR.Status.LLMEscalationReason != want {
			t.Fatalf("LLMEscalationReason = %q, want %q", pendingNAR.Status.LLMEscalationReason, want)
		}

		// Human inspects card on Replica A and approves.
		cardReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, whAlert.ReviewCardURL, nil)
		if err != nil {
			t.Fatalf("build review card request: %v", err)
		}
		cardResp, err := cluster.httpClient.Do(cardReq)
		if err != nil {
			t.Fatalf("GET review card on Replica A: %v", err)
		}
		cardHTMLBytes, _ := io.ReadAll(cardResp.Body)
		_ = cardResp.Body.Close()
		cardHTML := string(cardHTMLBytes)
		if cardResp.StatusCode != http.StatusOK {
			t.Fatalf("GET review card returned HTTP %d: %s", cardResp.StatusCode, cardHTML)
		}
		if !strings.Contains(cardHTML, "Captured User Prompt (Unverified — In-Pod Hook)") || !strings.Contains(cardHTML, userPrompt) {
			t.Fatalf("expected honest unverified provenance heading and prompt on review card")
		}
		if strings.Contains(cardHTML, "Verified User Prompt") {
			t.Fatalf("SECURITY VIOLATION: review card must never display 'Verified User Prompt'")
		}

		form := url.Values{
			"token":    {whAlert.CallbackToken},
			"reviewer": {"web"},
			"action":   {"allow"},
		}
		decideReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, whAlert.DecideAPIURL, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatalf("build decide request: %v", err)
		}
		decideReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		decideResp, err := cluster.httpClient.Do(decideReq)
		if err != nil {
			t.Fatalf("POST decide on Replica A: %v", err)
		}
		decideBody, _ := io.ReadAll(decideResp.Body)
		_ = decideResp.Body.Close()
		if decideResp.StatusCode != http.StatusOK {
			t.Fatalf("POST decide returned HTTP %d: %s", decideResp.StatusCode, string(decideBody))
		}

		var mcpOutcome mcpCallOutcome
		select {
		case mcpOutcome = <-mcpDone:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for Replica B /mcp after human approval")
		}
		if mcpOutcome.err != nil {
			t.Fatalf("Replica B /mcp error: %v", mcpOutcome.err)
		}
		allowOut := decodeToolResultJSON[mcpserver.RequestNetworkAccessResult](t, mcpOutcome.res)
		if allowOut.Action != "allow" || allowOut.RequestID != whAlert.Name {
			t.Fatalf("expected allow for %s, got %+v", whAlert.Name, allowOut)
		}
		var cnp ciliumv2.CiliumNetworkPolicy
		if err := cluster.k8s.Get(context.Background(), client.ObjectKey{Namespace: e2eAgentNS, Name: policy.PolicyName(&pendingNAR)}, &cnp); err != nil {
			t.Fatalf("expected CiliumNetworkPolicy applied after human approval: %v", err)
		}

		waitForCondition(t, 5*time.Second, "RAM prompt wiped across both replicas", func() bool {
			_, inA := cluster.replicaA.promptStore.Get(pendingNAR.UID)
			_, inB := cluster.replicaB.promptStore.Get(pendingNAR.UID)
			return !inA && !inB
		})
		cluster.AssertNoSecretOrPromptLeakage(userPrompt, llmAPIKey, webhookSecret, whAlert.CallbackToken)
	})
}
