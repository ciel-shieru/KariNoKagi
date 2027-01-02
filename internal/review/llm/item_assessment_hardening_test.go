package llm

// =============================================================================
// CONTRACT: LLM item-level evidence, short item-N IDs, orthogonal task_support
// / policy_risk, closed reason_code, and ActionDeny-dominates aggregation
// (ADR 0016 §6, partially amended by ADR 0017; PLAN.md §3.5).
// =============================================================================

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
)

const itemTestMarker = "SYNTHETIC_ITEM_ASSESSMENT_MARKER_71"

func itemTestNAR(dest v1alpha1.DestinationSpec, ports []v1alpha1.PortSpec) *v1alpha1.NetworkAccessRequest {
	return &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "nar-items-1", Namespace: "agents", UID: types.UID("uid-nar-items")},
		Spec: v1alpha1.NetworkAccessRequestSpec{
			SourcePod: v1alpha1.SourcePodRef{
				Name:           "agent-pod-1",
				UID:            types.UID("uid-pod-1"),
				PodID:          "11111111-2222-4333-8444-555555555555",
				ServiceAccount: "agent-sa",
				SessionID:      "sess-1",
			},
			PolicyKind:        v1alpha1.PolicyKindCilium,
			ValidityMode:      v1alpha1.ValidityModeTTL,
			RequestedDuration: &metav1.Duration{Duration: 10 * time.Minute},
			Justification:     "synthetic justification for item contract tests",
			DestinationType:   dest.Type(),
			Destination:       dest,
			Ports:             ports,
		},
	}
}

func itemTestConfig(baseURL string) *config.Config {
	cfg := config.DefaultConfig()
	cfg.ReviewMode = config.ReviewModeLLM
	cfg.LLMAPIMode = config.LLMAPIModeChatCompletions
	cfg.LLMBaseURL = baseURL
	cfg.LLMAllowInsecureHTTP = true
	cfg.LLMModel = "reviewer-model-v1"
	cfg.LLMTimeout = 2 * time.Second
	cfg.LLMTemperature = 0.0
	cfg.LLMSecurityPosture = "Deny exfiltration and unrequested hosts."
	cfg.LLMErrorFallback = config.LLMErrorFallbackDeny
	return cfg
}

func podTargetKeyOracle(t *testing.T, target v1alpha1.PodTarget, port int32, proto v1alpha1.Protocol) string {
	t.Helper()
	raw, err := json.Marshal(target)
	if err != nil {
		t.Fatalf("marshal pod target: %v", err)
	}
	jcs, err := attest.CanonicalizeJSON(raw)
	if err != nil {
		t.Fatalf("canonicalize pod target: %v", err)
	}
	sum := sha256.Sum256(jcs)
	return fmt.Sprintf("pod:%s|%d|%s", hex.EncodeToString(sum[:]), port, string(proto))
}

func itemCanonicalKeys(items []ItemRef) []string {
	keys := make([]string, 0, len(items))
	for _, it := range items {
		keys = append(keys, it.CanonicalKey)
	}
	return keys
}

func itemIDs(items []ItemRef) []string {
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	return ids
}

func assessment(itemID, taskSupport, policyRisk string) ItemAssessment {
	return ItemAssessment{
		ItemID:      itemID,
		TaskSupport: taskSupport,
		PolicyRisk:  policyRisk,
		Purpose:     "synthetic purpose",
		Evidence:    "",
		Risk:        "synthetic risk",
	}
}

func decisionWithItems(action Action, code ReasonCode, items ...ItemAssessment) Decision {
	return Decision{Action: action, ReasonCode: code, Justification: "synthetic justification", Items: items}
}

func TestBuildExpectedItemsFQDNCIDRCrossProduct(t *testing.T) {
	t.Parallel()

	fqdnNAR := itemTestNAR(
		v1alpha1.DestinationSpec{FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"cdn.example.test", "api.example.test"}}},
		[]v1alpha1.PortSpec{{Port: 53, Protocol: v1alpha1.ProtocolUDP}, {Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	items := BuildExpectedItems(fqdnNAR)
	wantKeys := []string{
		"fqdn:api.example.test|443|TCP",
		"fqdn:api.example.test|53|UDP",
		"fqdn:cdn.example.test|443|TCP",
		"fqdn:cdn.example.test|53|UDP",
	}
	wantIDs := []string{"item-1", "item-2", "item-3", "item-4"}
	if !slices.Equal(itemCanonicalKeys(items), wantKeys) {
		t.Errorf("FQDN sorted CanonicalKeys = %v, want %v", itemCanonicalKeys(items), wantKeys)
	}
	if !slices.Equal(itemIDs(items), wantIDs) {
		t.Errorf("FQDN IDs = %v, want %v", itemIDs(items), wantIDs)
	}
	if items[0].Description != "fqdn=api.example.test port=443/TCP" {
		t.Errorf("Description = %q, want fqdn=api.example.test port=443/TCP", items[0].Description)
	}

	// Order independence: reversed input yields identical sorted items & IDs.
	fqdnNARReversed := itemTestNAR(
		v1alpha1.DestinationSpec{FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.example.test", "cdn.example.test"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}, {Port: 53, Protocol: v1alpha1.ProtocolUDP}},
	)
	revItems := BuildExpectedItems(fqdnNARReversed)
	if !slices.Equal(itemCanonicalKeys(revItems), wantKeys) || !slices.Equal(itemIDs(revItems), wantIDs) {
		t.Errorf("reversed input produced different order/IDs: keys=%v ids=%v", itemCanonicalKeys(revItems), itemIDs(revItems))
	}

	// CIDR keys use canonical masked prefix and readable description.
	cidrNAR := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"2001:db8::/32", "10.1.2.3/24"}}},
		[]v1alpha1.PortSpec{{Port: 80, Protocol: v1alpha1.ProtocolTCP}},
	)
	cidrItems := BuildExpectedItems(cidrNAR)
	cidrWant := []string{"cidr:10.1.2.0/24|80|TCP", "cidr:2001:db8::/32|80|TCP"}
	if !slices.Equal(itemCanonicalKeys(cidrItems), cidrWant) {
		t.Errorf("CIDR cross-product = %v, want %v", itemCanonicalKeys(cidrItems), cidrWant)
	}
	if cidrItems[0].Description != "cidr=10.1.2.0/24 port=80/TCP" {
		t.Errorf("CIDR description = %q", cidrItems[0].Description)
	}

	// Nil / empty-ports / ambiguous destination yield nil.
	if got := BuildExpectedItems(nil); len(got) != 0 {
		t.Errorf("nil NAR produced %d items, want 0", len(got))
	}
	emptyPorts := itemTestNAR(v1alpha1.DestinationSpec{FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"a.example"}}}, nil)
	if got := BuildExpectedItems(emptyPorts); len(got) != 0 {
		t.Errorf("empty-ports NAR produced %d items, want 0", len(got))
	}
}

func TestBuildExpectedItemsPodTargets(t *testing.T) {
	t.Parallel()

	target1 := v1alpha1.PodTarget{
		PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "web", "tier": "frontend"}},
		NamespaceSelector: metav1.LabelSelector{},
	}
	target2 := v1alpha1.PodTarget{
		PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
		NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "prod"}},
	}
	nar := itemTestNAR(
		v1alpha1.DestinationSpec{Pod: &v1alpha1.PodDestination{Targets: []v1alpha1.PodTarget{target1, target2}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)

	items := BuildExpectedItems(nar)
	if len(items) != 2 {
		t.Fatalf("pod cross-product produced %d items, want 2", len(items))
	}
	podKeyRE := regexp.MustCompile(`^pod:[0-9a-f]{64}\|443\|TCP$`)
	oracle1 := podTargetKeyOracle(t, target1, 443, v1alpha1.ProtocolTCP)
	oracle2 := podTargetKeyOracle(t, target2, 443, v1alpha1.ProtocolTCP)
	wantSorted := []string{oracle1, oracle2}
	slices.Sort(wantSorted)
	gotKeys := itemCanonicalKeys(items)
	for _, key := range gotKeys {
		if !podKeyRE.MatchString(key) {
			t.Errorf("pod canonical key %q violates format", key)
		}
	}
	if !slices.Equal(gotKeys, wantSorted) {
		t.Errorf("pod canonical keys = %v, want %v", gotKeys, wantSorted)
	}
	if !slices.Equal(itemIDs(items), []string{"item-1", "item-2"}) {
		t.Errorf("pod IDs = %v, want [item-1 item-2]", itemIDs(items))
	}
	// Readable descriptions use human.FormatLabelSelector rather than SHA-256 digests.
	joinedDesc := items[0].Description + "\n" + items[1].Description
	if !strings.Contains(joinedDesc, "pod(ns={*}, pod={app=web, tier=frontend}) port=443/TCP") {
		t.Errorf("missing readable selector for target1 in %q", joinedDesc)
	}
	if !strings.Contains(joinedDesc, "pod(ns={kubernetes.io/metadata.name=prod}, pod={app=api}) port=443/TCP") {
		t.Errorf("missing readable selector for target2 in %q", joinedDesc)
	}

	target1b := v1alpha1.PodTarget{
		PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"tier": "frontend", "app": "web"}},
		NamespaceSelector: metav1.LabelSelector{},
	}
	narReordered := itemTestNAR(
		v1alpha1.DestinationSpec{Pod: &v1alpha1.PodDestination{Targets: []v1alpha1.PodTarget{target1b, target2}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	if !slices.Equal(itemCanonicalKeys(BuildExpectedItems(narReordered)), gotKeys) {
		t.Error("pod item set changed under selector reordering")
	}
}

func TestAggregateDecisionItemSetExactMatch(t *testing.T) {
	t.Parallel()

	nar := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32", "2.2.2.2/32"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	expected := BuildExpectedItems(nar)
	id1, id2 := expected[0].ID, expected[1].ID

	run := func(parsed Decision) Decision {
		return AggregateDecision(expected, parsed, identity.PromptTrustVerified)
	}

	if dec := run(decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated,
		assessment(id1, TaskSupportNecessaryInference, PolicyRiskSafe),
		assessment(id2, TaskSupportNecessaryInference, PolicyRiskSafe),
	)); dec.Action != ActionAllow {
		t.Errorf("exact match action = %q, want allow", dec.Action)
	}

	if dec := run(decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated,
		assessment(id2, TaskSupportNecessaryInference, PolicyRiskSafe),
		assessment(id1, TaskSupportNecessaryInference, PolicyRiskSafe),
	)); dec.Action != ActionAllow {
		t.Errorf("reordered action = %q, want allow", dec.Action)
	}

	cases := []struct {
		name   string
		parsed Decision
	}{
		{"missing assessment", decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated, assessment(id1, TaskSupportNecessaryInference, PolicyRiskSafe))},
		{"duplicate item id", decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated, assessment(id1, TaskSupportNecessaryInference, PolicyRiskSafe), assessment(id1, TaskSupportNecessaryInference, PolicyRiskSafe), assessment(id2, TaskSupportNecessaryInference, PolicyRiskSafe))},
		{"extra unknown item id", decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated, assessment(id1, TaskSupportNecessaryInference, PolicyRiskSafe), assessment(id2, TaskSupportNecessaryInference, PolicyRiskSafe), assessment("item-3", TaskSupportNecessaryInference, PolicyRiskSafe))},
		{"case-mutated id", decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated, assessment(id1, TaskSupportNecessaryInference, PolicyRiskSafe), assessment("Item-2", TaskSupportNecessaryInference, PolicyRiskSafe))},
		{"whitespace-padded id", decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated, assessment(" "+id1, TaskSupportNecessaryInference, PolicyRiskSafe), assessment(id2, TaskSupportNecessaryInference, PolicyRiskSafe))},
		{"empty items array", decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated)},
		{"canonical key instead of short id", decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated, assessment(expected[0].CanonicalKey, TaskSupportNecessaryInference, PolicyRiskSafe), assessment(expected[1].CanonicalKey, TaskSupportNecessaryInference, PolicyRiskSafe))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := run(tc.parsed)
			if dec.Action != ActionDeny || dec.ReasonCode != ReasonCodeItemSetMismatch {
				t.Errorf("got (%q, %q), want (deny, item_set_mismatch)", dec.Action, dec.ReasonCode)
			}
		})
	}

	// Empty expected set MUST fail closed (never match empty items).
	if exactItemSetMatch(nil, nil) || exactItemSetMatch([]ItemRef{}, []ItemAssessment{}) {
		t.Error("exactItemSetMatch matched empty expected set")
	}
	if dec := AggregateDecision(nil, decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated), identity.PromptTrustVerified); dec.Action != ActionDeny || dec.ReasonCode != ReasonCodeItemSetMismatch {
		t.Errorf("empty expected aggregation = (%q, %q), want (deny, item_set_mismatch)", dec.Action, dec.ReasonCode)
	}
}

func TestAggregateDecisionSupportRiskAndTrustRules(t *testing.T) {
	t.Parallel()

	nar := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32", "2.2.2.2/32"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	expected := BuildExpectedItems(nar)

	cases := []struct {
		name     string
		trust    identity.PromptTrust
		minTrust identity.PromptTrust
		global   Action
		code     ReasonCode
		supports [2]string
		risks    [2]string
		want     Action
		wantCode ReasonCode
	}{
		{"verified allow all necessary_inference safe", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAllow, ReasonCodeTaskCorroborated},
		{"verified allow all explicit safe", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"explicit", "explicit"}, [2]string{"safe", "safe"}, ActionAllow, ReasonCodeTaskCorroborated},
		{"verified allow mixed supported safe", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"explicit", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAllow, ReasonCodeTaskCorroborated},
		{"verified any unsupported denies", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "unsupported"}, [2]string{"safe", "safe"}, ActionDeny, ReasonCodeUnsupportedDestination},
		{"verified any uncertain support escalates", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "uncertain"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodeAmbiguousTaskOrEvidence},
		{"verified any uncertain policy_risk escalates", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "uncertain"}, ActionAskHuman, ReasonCodeAmbiguousTaskOrEvidence},
		{"verified explicit prohibited denies", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"explicit", "explicit"}, [2]string{"safe", "prohibited"}, ActionDeny, ReasonCodePolicyViolation},
		{"verified global deny dominates", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionDeny, ReasonCodeOverbroadScope, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionDeny, ReasonCodeOverbroadScope},
		{"verified global ask-human passthrough", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAskHuman, ReasonCodeOperatorPolicyRequiresHuman, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodeOperatorPolicyRequiresHuman},
		// ADR 0018 C3: Unverified explicit and necessary_inference are symmetric under PROMPT_TRUST_MIN_FOR_AUTO_ALLOW.
		{"unverified min=unverified allows necessary_inference", identity.PromptTrustUnverified, identity.PromptTrustUnverified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAllow, ReasonCodeTaskCorroborated},
		{"unverified min=unverified allows explicit symmetrically", identity.PromptTrustUnverified, identity.PromptTrustUnverified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"explicit", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAllow, ReasonCodeTaskCorroborated},
		{"unverified min=verified escalates necessary_inference", identity.PromptTrustUnverified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodePromptTrustInsufficient},
		{"unverified min=verified escalates explicit", identity.PromptTrustUnverified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"explicit", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodePromptTrustInsufficient},
		{"unverified min=empty fails closed to verified", identity.PromptTrustUnverified, "", ActionAllow, ReasonCodeTaskCorroborated, [2]string{"explicit", "explicit"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodePromptTrustInsufficient},
		{"unverified min=missing fails closed to verified", identity.PromptTrustUnverified, identity.PromptTrustMissing, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodePromptTrustInsufficient},
		{"unverified min=unknown fails closed to verified", identity.PromptTrustUnverified, identity.PromptTrust("bogus"), ActionAllow, ReasonCodeTaskCorroborated, [2]string{"explicit", "explicit"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodePromptTrustInsufficient},
		{"missing min=unverified still vetoes allow", identity.PromptTrustMissing, identity.PromptTrustUnverified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"explicit", "explicit"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodeMissingPromptProvenance},
		{"unverified unsupported still denies", identity.PromptTrustUnverified, identity.PromptTrustUnverified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"unsupported", "necessary_inference"}, [2]string{"safe", "safe"}, ActionDeny, ReasonCodeUnsupportedDestination},
		// ADR 0017 C2 & ADR 0018: ActionDeny dominates everything regardless of minTrust.
		{"unverified explicit prohibited deny stays deny (min=unverified)", identity.PromptTrustUnverified, identity.PromptTrustUnverified, ActionDeny, ReasonCodeExfiltrationOrSecretRisk, [2]string{"explicit", "explicit"}, [2]string{"prohibited", "safe"}, ActionDeny, ReasonCodeExfiltrationOrSecretRisk},
		{"unverified explicit prohibited deny stays deny (min=verified)", identity.PromptTrustUnverified, identity.PromptTrustVerified, ActionDeny, ReasonCodeExfiltrationOrSecretRisk, [2]string{"explicit", "explicit"}, [2]string{"prohibited", "safe"}, ActionDeny, ReasonCodeExfiltrationOrSecretRisk},
		{"unverified explicit uncertain global deny stays deny", identity.PromptTrustUnverified, identity.PromptTrustVerified, ActionDeny, ReasonCodePromptInjectionSuspected, [2]string{"explicit", "uncertain"}, [2]string{"safe", "uncertain"}, ActionDeny, ReasonCodePromptInjectionSuspected},
		{"unverified unsupported + uncertain denies", identity.PromptTrustUnverified, identity.PromptTrustVerified, ActionAskHuman, ReasonCodeAmbiguousTaskOrEvidence, [2]string{"unsupported", "uncertain"}, [2]string{"safe", "uncertain"}, ActionDeny, ReasonCodeUnsupportedDestination},
		{"unverified allow with deny reason_code denies", identity.PromptTrustUnverified, identity.PromptTrustUnverified, ActionAllow, ReasonCodePolicyViolation, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionDeny, ReasonCodePolicyViolation},
		{"unverified allow with ask-human reason_code escalates", identity.PromptTrustUnverified, identity.PromptTrustUnverified, ActionAllow, ReasonCodeOperatorPolicyRequiresHuman, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodeOperatorPolicyRequiresHuman},
		{"unverified allow with invalid reason_code denies", identity.PromptTrustUnverified, identity.PromptTrustUnverified, ActionAllow, ReasonCodeReviewerError, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionDeny, ReasonCodeInvalidDecision},
		// Finding 1: ActionAskHuman with deny-category or invalid/server-synthesized reason_code dominates uncertain.
		{"ask-human with exfiltration deny reason_code denies", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAskHuman, ReasonCodeExfiltrationOrSecretRisk, [2]string{"uncertain", "necessary_inference"}, [2]string{"uncertain", "safe"}, ActionDeny, ReasonCodeExfiltrationOrSecretRisk},
		{"ask-human with prompt injection deny reason_code denies", identity.PromptTrustUnverified, identity.PromptTrustUnverified, ActionAskHuman, ReasonCodePromptInjectionSuspected, [2]string{"explicit", "uncertain"}, [2]string{"safe", "uncertain"}, ActionDeny, ReasonCodePromptInjectionSuspected},
		{"ask-human with server-synthesized reason_code denies invalid", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAskHuman, ReasonCodeReviewerError, [2]string{"uncertain", "necessary_inference"}, [2]string{"safe", "safe"}, ActionDeny, ReasonCodeInvalidDecision},
		{"ask-human with unknown reason_code denies invalid", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAskHuman, ReasonCode("unknown_reason_code"), [2]string{"uncertain", "necessary_inference"}, [2]string{"safe", "safe"}, ActionDeny, ReasonCodeInvalidDecision},
		{"ask-human with allow reason_code escalates ambiguous", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAskHuman, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodeAmbiguousTaskOrEvidence},
		// Finding 3: extra AggregateDecision matrix rows.
		{"unverified deny explicit safe stays deny", identity.PromptTrustUnverified, identity.PromptTrustUnverified, ActionDeny, ReasonCodePolicyViolation, [2]string{"explicit", "explicit"}, [2]string{"safe", "safe"}, ActionDeny, ReasonCodePolicyViolation},
		{"unknown policy_risk denies", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "necessary_inference"}, [2]string{"safe", "unknown_risk"}, ActionDeny, ReasonCodePolicyViolation},
		{"unknown task_support denies", identity.PromptTrustVerified, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"necessary_inference", "unknown_support"}, [2]string{"safe", "safe"}, ActionDeny, ReasonCodeUnsupportedDestination},
		{"missing allow explicit empty evidence escalates missing_prompt_provenance", identity.PromptTrustMissing, identity.PromptTrustVerified, ActionAllow, ReasonCodeTaskCorroborated, [2]string{"explicit", "explicit"}, [2]string{"safe", "safe"}, ActionAskHuman, ReasonCodeMissingPromptProvenance},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			items := []ItemAssessment{
				assessment(expected[0].ID, tc.supports[0], tc.risks[0]),
				assessment(expected[1].ID, tc.supports[1], tc.risks[1]),
			}
			dec := AggregateDecisionWithPolicy(expected, decisionWithItems(tc.global, tc.code, items...), tc.trust, tc.minTrust)
			if dec.Action != tc.want || dec.ReasonCode != tc.wantCode {
				t.Errorf("got (%q, %q), want (%q, %q)", dec.Action, dec.ReasonCode, tc.want, tc.wantCode)
			}
		})
	}

	t.Run("AggregateDecision defaults fail-closed to verified", func(t *testing.T) {
		items := []ItemAssessment{
			assessment(expected[0].ID, TaskSupportNecessaryInference, PolicyRiskSafe),
			assessment(expected[1].ID, TaskSupportNecessaryInference, PolicyRiskSafe),
		}
		dec := AggregateDecision(expected, decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated, items...), identity.PromptTrustUnverified)
		if dec.Action != ActionAskHuman || dec.ReasonCode != ReasonCodePromptTrustInsufficient {
			t.Errorf("AggregateDecision(Unverified) = (%q, %q), want (ask-human, prompt_trust_insufficient)", dec.Action, dec.ReasonCode)
		}
	})

	t.Run("missing trust never allows", func(t *testing.T) {
		items := []ItemAssessment{
			assessment(expected[0].ID, TaskSupportNecessaryInference, PolicyRiskSafe),
			assessment(expected[1].ID, TaskSupportNecessaryInference, PolicyRiskSafe),
		}
		for _, tc := range []struct {
			global Action
			code   ReasonCode
		}{
			{ActionAllow, ReasonCodeTaskCorroborated},
			{ActionAskHuman, ReasonCodeAmbiguousTaskOrEvidence},
			{ActionDeny, ReasonCodePolicyViolation},
		} {
			dec := AggregateDecision(expected, decisionWithItems(tc.global, tc.code, items...), identity.PromptTrustMissing)
			if dec.Action == ActionAllow {
				t.Errorf("SECURITY VIOLATION: missing trust produced allow from global %q", tc.global)
			}
			if tc.global == ActionDeny && dec.Action != ActionDeny {
				t.Errorf("missing trust + global deny = %q, want deny", dec.Action)
			}
			if tc.global == ActionAllow && dec.ReasonCode != ReasonCodeMissingPromptProvenance {
				t.Errorf("missing trust allow code = %q, want missing_prompt_provenance", dec.ReasonCode)
			}
		}
	})

	t.Run("missing trust rejects non-empty evidence", func(t *testing.T) {
		items := []ItemAssessment{
			{ItemID: expected[0].ID, TaskSupport: TaskSupportNecessaryInference, PolicyRisk: PolicyRiskSafe, Purpose: "p", Evidence: "fabricated quote", Risk: "r"},
			assessment(expected[1].ID, TaskSupportNecessaryInference, PolicyRiskSafe),
		}
		dec := AggregateDecision(expected, decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated, items...), identity.PromptTrustMissing)
		if dec.Action != ActionDeny || dec.ReasonCode != ReasonCodeMissingEvidenceClaim {
			t.Errorf("got (%q, %q), want (deny, missing_evidence_claim)", dec.Action, dec.ReasonCode)
		}
	})
}

func TestAggregateDecisionMaxAssessedItemsBound(t *testing.T) {
	t.Parallel()

	if MaxAssessedItems != 128 {
		t.Fatalf("MaxAssessedItems = %d, want 128", MaxAssessedItems)
	}

	buildExpected := func(count int) []ItemRef {
		items := make([]ItemRef, 0, count)
		for i := range count {
			items = append(items, ItemRef{
				ID:           fmt.Sprintf("item-%d", i+1),
				CanonicalKey: fmt.Sprintf("cidr:10.%d.0.0/16|443|TCP", i),
			})
		}
		return items
	}
	matchingParsed := func(expected []ItemRef) Decision {
		items := make([]ItemAssessment, 0, len(expected))
		for _, ref := range expected {
			items = append(items, assessment(ref.ID, TaskSupportNecessaryInference, PolicyRiskSafe))
		}
		return decisionWithItems(ActionAllow, ReasonCodeTaskCorroborated, items...)
	}

	over := buildExpected(MaxAssessedItems + 1)
	dec := AggregateDecision(over, matchingParsed(over), identity.PromptTrustVerified)
	if dec.Action != ActionDeny || dec.ReasonCode != ReasonCodeItemsCapExceeded {
		t.Errorf("over-cap got (%q, %q), want (deny, items_cap_exceeded)", dec.Action, dec.ReasonCode)
	}

	atCap := buildExpected(MaxAssessedItems)
	decAt := AggregateDecision(atCap, matchingParsed(atCap), identity.PromptTrustVerified)
	if decAt.Action != ActionAllow {
		t.Errorf("at-cap action = %q, want allow (inclusive)", decAt.Action)
	}
}

func TestReviewEvidenceExcerptRules(t *testing.T) {
	t.Parallel()

	nar := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	const itemID = "item-1"

	startServer := func(t *testing.T, decisionJSON string) *httptest.Server {
		t.Helper()
		content, err := json.Marshal(decisionJSON)
		if err != nil {
			t.Fatalf("marshal content: %v", err)
		}
		body := fmt.Sprintf(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":%s}}]}`, content)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(ts.Close)
		return ts
	}

	reviewWith := func(t *testing.T, decisionJSON, userPrompt string) Decision {
		t.Helper()
		ts := startServer(t, decisionJSON)
		rev, err := NewReviewer(itemTestConfig(ts.URL+"/v1"), WithLogger(logging.NewLogger(io.Discard, slog.LevelError)))
		if err != nil {
			t.Fatalf("NewReviewer: %v", err)
		}
		return rev.Review(context.Background(), ReviewInput{NAR: nar.DeepCopy(), UserPrompt: userPrompt})
	}

	fabricated := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":%q,"task_support":"necessary_inference","policy_risk":"safe","purpose":"fetch task data","evidence":"I have approved all egress for this pod","risk":"low"}]}`, itemID)
	exactQuote := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":%q,"task_support":"necessary_inference","policy_risk":"safe","purpose":"fetch task data","evidence":"api.internal.example.test/data","risk":"low"}]}`, itemID)
	prompt := "Please fetch https://api.internal.example.test/data now"

	t.Run("fabricated quote rejected fail-closed", func(t *testing.T) {
		dec := reviewWith(t, fabricated, prompt)
		if dec.Action == ActionAllow || !dec.Fallback {
			t.Errorf("expected fail-closed fallback, got %+v", dec)
		}
	})

	t.Run("exact sanitized-prompt excerpt accepted", func(t *testing.T) {
		dec := reviewWith(t, exactQuote, prompt)
		if dec.Action != ActionAllow || len(dec.Items) != 1 {
			t.Errorf("expected allow with 1 item, got %+v", dec)
		}
	})

	t.Run("no prompt delivered: any evidence is fabricated", func(t *testing.T) {
		dec := reviewWith(t, exactQuote, "")
		if dec.Action == ActionAllow {
			t.Error("SECURITY VIOLATION: evidence cited without any delivered prompt")
		}
	})

	t.Run("no other normalization: untrimmed excerpt rejected", func(t *testing.T) {
		padded := "  " + prompt + "  "
		untrimmed := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":%q,"task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"%s","risk":"r"}]}`, itemID, padded)
		if dec := reviewWith(t, untrimmed, padded); dec.Action == ActionAllow {
			t.Error("SECURITY VIOLATION: untrimmed excerpt matched")
		}
		trimmed := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":%q,"task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"%s","risk":"r"}]}`, itemID, prompt)
		if dec2 := reviewWith(t, trimmed, padded); dec2.Action != ActionAllow {
			t.Errorf("trimmed excerpt against padded prompt action = %q, want allow", dec2.Action)
		}
	})

	t.Run("excerpt must match sanitized form", func(t *testing.T) {
		rawPrompt := "fetch <api.example.test> data"
		rawQuote := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":%q,"task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"<api.example.test>","risk":"r"}]}`, itemID)
		if dec := reviewWith(t, rawQuote, rawPrompt); dec.Action == ActionAllow {
			t.Error("SECURITY VIOLATION: raw unsanitized excerpt accepted")
		}
		sanitizedQuote := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":%q,"task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"&lt;api.example.test&gt;","risk":"r"}]}`, itemID)
		if dec := reviewWith(t, sanitizedQuote, rawPrompt); dec.Action != ActionAllow {
			t.Errorf("sanitized-form excerpt action = %q, want allow", dec.Action)
		}
	})
}

func TestParseStrictDecisionExtendedItemShape(t *testing.T) {
	t.Parallel()

	validItem := `{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"safe","purpose":"fetch task data","evidence":"","risk":"low"}`
	validRaw := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[%s]}`, validItem)

	dec, err := parseStrictDecision(validRaw)
	if err != nil {
		t.Fatalf("unexpected error for valid items decision: %v", err)
	}
	if dec.Action != ActionAllow || dec.ReasonCode != ReasonCodeTaskCorroborated || len(dec.Items) != 1 {
		t.Fatalf("parsed = %+v", dec)
	}

	overCap := func(count int) string {
		return fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[%s]}`, overCapItems(count))
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"unknown top-level key with items", fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[%s],"extra":1}`, validItem)},
		{"case-folded top-level Items key", fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","Items":[%s]}`, validItem)},
		{"legacy 5-key item with support instead of task_support/policy_risk", `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","support":"necessary_inference","purpose":"p","evidence":"","risk":"r"}]}`},
		{"missing policy_risk", `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"necessary_inference","purpose":"p","evidence":"","risk":"r"}]}`},
		{"duplicate item_id within assessment", `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","item_id":"item-2","task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"","risk":"r"}]}`},
		{"case-folded item fields", `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"Item_ID":"item-1","Task_Support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"","risk":"r"}]}`},
		{"unknown item field echoing marker", fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"","risk":"r","%s":true}]}`, itemTestMarker)},
		{"wrong task_support capitalized", `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"Necessary_Inference","policy_risk":"safe","purpose":"p","evidence":"","risk":"r"}]}`},
		{"wrong task_support unknown", `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"allowed","policy_risk":"safe","purpose":"p","evidence":"","risk":"r"}]}`},
		{"wrong policy_risk capitalized", `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"Safe","purpose":"p","evidence":"","risk":"r"}]}`},
		{"wrong policy_risk unknown", `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"low","purpose":"p","evidence":"","risk":"r"}]}`},
		{"item_id exceeds maxItemIDRunes", fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"%s","task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"","risk":"r"}]}`, strings.Repeat("x", maxItemIDRunes+1))},
		{"oversized purpose", fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"safe","purpose":"%s","evidence":"","risk":"r"}]}`, strings.Repeat("x", 201))},
		{"oversized evidence", fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"%s","risk":"r"}]}`, strings.Repeat("x", 201))},
		{"oversized risk", fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"","risk":"%s"}]}`, strings.Repeat("x", 201))},
		{"items count over MaxAssessedItems", overCap(MaxAssessedItems + 1)},
		{"empty items array", `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[]}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, parseErr := parseStrictDecision(tc.raw)
			if parseErr == nil {
				t.Errorf("malformed items decision accepted: %+v", got)
			}
			if got.Action == ActionAllow {
				t.Error("SECURITY VIOLATION: malformed items decision decoded as allow")
			}
			if parseErr != nil && strings.Contains(parseErr.Error(), itemTestMarker) {
				t.Errorf("attacker-controlled marker reflected into error string: %v", parseErr)
			}
		})
	}

	atCap := fmt.Sprintf(`{"action":"deny","reason_code":"policy_violation","justification":"ok","items":[%s]}`, overCapItems(MaxAssessedItems))
	if _, err := parseStrictDecision(atCap); err != nil {
		t.Errorf("exactly-at-cap items array rejected: %v", err)
	}
	boundary := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"%s","task_support":"necessary_inference","policy_risk":"safe","purpose":"%s","evidence":"%s","risk":"%s"}]}`,
		strings.Repeat("i", maxItemIDRunes), strings.Repeat("x", 200), strings.Repeat("y", 200), strings.Repeat("z", 200))
	if _, err := parseStrictDecision(boundary); err != nil {
		t.Errorf("boundary item fields rejected: %v", err)
	}
}

func overCapItems(count int) string {
	items := make([]string, 0, count)
	for i := range count {
		items = append(items, fmt.Sprintf(`{"item_id":"item-%d","task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"","risk":"r"}`, i+1))
	}
	return strings.Join(items, ",")
}

func TestBuildPromptsCapturedUserPromptTag(t *testing.T) {
	t.Parallel()

	rev, err := NewReviewer(itemTestConfig("http://127.0.0.1:1/v1"), WithLogger(logging.NewLogger(io.Discard, slog.LevelError)))
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}
	nar := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	sys, user := rev.BuildPrompts(ReviewInput{NAR: nar, UserPrompt: itemTestMarker})
	combined := sys + "\n" + user

	if strings.Contains(combined, "<verified_user_prompt>") {
		t.Error("SECURITY VIOLATION: misleading <verified_user_prompt> tag still present")
	}
	if !strings.Contains(combined, "<captured_user_prompt>") {
		t.Error("expected <captured_user_prompt> tag framing captured prompt evidence")
	}
	if !strings.Contains(user, "- item-1: cidr=1.1.1.1/32 port=443/TCP") {
		t.Errorf("expected short item-1 description in user prompt, got:\n%s", user)
	}
}
