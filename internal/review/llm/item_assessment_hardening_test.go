//go:build hardening

package llm

// =============================================================================
// CONTRACT: LLM item-level evidence + decision aggregation (PLAN.md §3.5
// items 1-12, ADR 0014 §6). Internal test file: parseStrictDecision is
// unexported. Written against the PROPOSED Stage E production API (PLAN §1.1);
// carries the 'hardening' build tag and MUST NOT compile until Stage E lands.
// Every [PROPOSED] symbol below does not exist yet.
//
// Proposed production API under test:
//
//   DecisionJSON top-level object keys are exactly {action, justification,
//   items}. Decision gains:  Items []ItemAssessment `json:"items"`  [PROPOSED]
//
//   type ItemAssessment struct {            // [PROPOSED]
//       ItemID   string `json:"item_id"`   // server-defined item key; never model-defined
//       Support  string `json:"support"`   // exactly one of: explicit | necessary_inference | unsupported | uncertain
//       Purpose  string `json:"purpose"`   // <= 200 runes
//       Evidence string `json:"evidence"` // <= 200 runes; exact excerpt of the sanitized prompt; "" under Missing trust
//       Risk     string `json:"risk"`     // <= 200 runes
//   }
//
//   type ItemRef struct {                   // [PROPOSED]
//       Key      string              // canonical match key (the ONLY matching surface)
//       Kind     string              // "fqdn" | "cidr" | "pod" (descriptive)
//       Port     int32               // (descriptive)
//       Protocol v1alpha1.Protocol   // (descriptive)
//   }
//   func BuildExpectedItems(nar *v1alpha1.NetworkAccessRequest) []ItemRef  [PROPOSED]
//     Server-derived from the VALIDATED NAR only — the model never defines the
//     item set. Unit = destination element x (port, protocol) cross-product.
//     Canonical item keys:
//       "fqdn:<hostname>|<port>|<proto>"
//       "cidr:<canonical-prefix>|<port>|<proto>"   (netip canonical masked prefix)
//       "pod:<sha256-hex of JCS-canonical target selector>|<port>|<proto>"
//       where the pod digest is computed over the RFC 8785 JCS canonical JSON
//       of the full v1alpha1.PodTarget (both podSelector and namespaceSelector,
//       standard encoding/json field names) — the repo JCS writer
//       (attest.CanonicalizeJSON) is the reference oracle used here.
//
//   const MaxAssessedItems = 128            // [PROPOSED]
//     expected item count > cap -> deterministic deny with a static reason
//     (never truncate, never ask-human: large cross-products must not become an
//     escalation-DoS vector).
//
//   func AggregateDecision(expected []ItemRef, parsed Decision, trust identity.PromptTrust) Decision  [PROPOSED]
//     Deterministic and order-independent pipeline:
//     (1) exact item-set match — missing/duplicate/extra/mutated ids -> fail
//         closed (deny);
//     (2) trust coercion (ADR 0014 §3):
//         Missing    -> NEVER allow; a would-be allow is converted to ask-human
//                      here, and the mcpserver escalation layer must then deny
//                      with a static reason because there is no prompt evidence
//                      to retain (no evidence-less PendingReview, ADR 0014 §5);
//         Unverified -> allow permitted only if EVERY expected item is
//                      necessary_inference; explicit (prompt-citation) support
//                      is coerced to uncertain;
//         Verified   -> full explicit/necessary_inference semantics (future);
//     (3) any unsupported item -> deny;
//     (4) else any uncertain item -> ask-human (the server layer downgrades to
//         static deny when HumanEscalationAvailable is false — tested in
//         internal/mcpserver/trust_routing_hardening_test.go);
//     (5) else global deny -> deny (deny dominates; items can never upgrade a
//         global deny into allow);
//     (6) else global allow + all items supported -> allow; any other mismatch
//         -> fail closed (deny).
//     Rule order is literal: unsupported outranks uncertain, which outranks a
//     global deny. Missing-trust evidence rule: every item Evidence must be ""
//     (defense in depth — the Review boundary rejects non-empty evidence when
//     no prompt was delivered).
//
//   Evidence excerpts must be substrings of the EXACT sanitized prompt string
//   the model received (SanitizeUntrustedText output of the trimmed prompt);
//   no other normalization (no trimming, case folding or whitespace collapsing
//   of the excerpt). Enforced at the Review boundary. NOTE (PLAN 3.5 item 12):
//   excerpt matching prevents fabricated quotations and proves structural
//   completeness ONLY — it does NOT prove the semantic conclusion is correct.
//
//   The reviewer prompt tag <verified_user_prompt> is renamed
//   <captured_user_prompt> with an explicit provenance line (ADR 0014 §3).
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
	cfg.LLMModel = "reviewer-model-v1"
	cfg.LLMTimeout = 2 * time.Second
	cfg.LLMTemperature = 0.0
	cfg.LLMSecurityPosture = "Deny exfiltration and unrequested hosts."
	cfg.LLMErrorFallback = config.LLMErrorFallbackDeny
	return cfg
}

// podTargetKeyOracle computes the contract's canonical pod item key:
// "pod:" + hex(sha256(JCS-canonical JSON of the full PodTarget)) + "|" + port +
// "|" + protocol, using the repo RFC 8785 JCS writer over standard
// encoding/json marshaling of v1alpha1.PodTarget. Stage E MUST produce the
// same keys for the same targets.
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

func itemKeys(items []ItemRef) []string {
	keys := make([]string, 0, len(items))
	for _, it := range items {
		keys = append(keys, it.Key)
	}
	slices.Sort(keys)
	return keys
}

func assessment(itemID, support string) ItemAssessment {
	return ItemAssessment{ItemID: itemID, Support: support, Purpose: "synthetic purpose", Evidence: "", Risk: "synthetic risk"}
}

func decisionWithItems(action Action, items ...ItemAssessment) Decision {
	return Decision{Action: action, Justification: "synthetic justification", Items: items}
}

// TestBuildExpectedItemsFQDNCIDRCrossProduct covers PLAN 3.5 items 1, 3 and
// 11: the server derives the exact destination x (port, protocol)
// cross-product with canonical keys from the VALIDATED NAR; ordering is
// irrelevant; the function takes only the NAR (the model can never define the
// item set).
func TestBuildExpectedItemsFQDNCIDRCrossProduct(t *testing.T) {
	t.Parallel()

	fqdnNAR := itemTestNAR(
		v1alpha1.DestinationSpec{FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.example.test", "cdn.example.test"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}, {Port: 53, Protocol: v1alpha1.ProtocolUDP}},
	)
	got := itemKeys(BuildExpectedItems(fqdnNAR))
	want := []string{
		"fqdn:api.example.test|443|TCP",
		"fqdn:api.example.test|53|UDP",
		"fqdn:cdn.example.test|443|TCP",
		"fqdn:cdn.example.test|53|UDP",
	}
	if !slices.Equal(got, want) {
		t.Errorf("FQDN cross-product = %v, want %v", got, want)
	}

	// Order independence: reversed hostname input yields the same canonical set.
	fqdnNARReversed := itemTestNAR(
		v1alpha1.DestinationSpec{FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"cdn.example.test", "api.example.test"}}},
		[]v1alpha1.PortSpec{{Port: 53, Protocol: v1alpha1.ProtocolUDP}, {Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	if !slices.Equal(itemKeys(BuildExpectedItems(fqdnNARReversed)), want) {
		t.Errorf("reversed-input cross-product differs: %v", itemKeys(BuildExpectedItems(fqdnNARReversed)))
	}

	// CIDR keys use the canonical masked prefix, not the literal request text.
	cidrNAR := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"10.1.2.3/24", "2001:db8::/32"}}},
		[]v1alpha1.PortSpec{{Port: 80, Protocol: v1alpha1.ProtocolTCP}},
	)
	cidrGot := itemKeys(BuildExpectedItems(cidrNAR))
	cidrWant := []string{"cidr:10.1.2.0/24|80|TCP", "cidr:2001:db8::/32|80|TCP"}
	if !slices.Equal(cidrGot, cidrWant) {
		t.Errorf("CIDR cross-product = %v, want %v (canonical prefixes)", cidrGot, cidrWant)
	}

	// Determinism: repeated derivation of the same NAR is stable.
	if !slices.Equal(itemKeys(BuildExpectedItems(fqdnNAR)), got) {
		t.Error("BuildExpectedItems is not deterministic for the same NAR")
	}

	// Defensive: nil NAR must not panic and yields no items.
	if items := BuildExpectedItems(nil); len(items) != 0 {
		t.Errorf("nil NAR produced %d items, want 0", len(items))
	}
}

// TestBuildExpectedItemsPodTargets covers the pod-target leg of PLAN 3.5:
// keys are "pod:<sha256-hex of JCS-canonical target selector>|<port>|<proto>",
// deterministic, distinct per selector, and stable under label-map ordering.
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
	got := itemKeys(items)
	oracle1 := podTargetKeyOracle(t, target1, 443, v1alpha1.ProtocolTCP)
	oracle2 := podTargetKeyOracle(t, target2, 443, v1alpha1.ProtocolTCP)
	for _, key := range got {
		if !podKeyRE.MatchString(key) {
			t.Errorf("pod item key %q violates the canonical key format", key)
		}
	}
	if !slices.Equal(got, []string{oracle1, oracle2}) && !slices.Equal(got, []string{oracle2, oracle1}) {
		t.Errorf("pod item keys = %v, want JCS oracle keys %v / %v", got, oracle1, oracle2)
	}
	if oracle1 == oracle2 {
		t.Fatal("distinct pod selectors produced identical oracle keys")
	}

	// Label-map ordering independence: JCS canonicalization sorts object keys, so
	// logically identical selectors must always produce the same key.
	target1b := v1alpha1.PodTarget{
		PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"tier": "frontend", "app": "web"}},
		NamespaceSelector: metav1.LabelSelector{},
	}
	if podTargetKeyOracle(t, target1b, 443, v1alpha1.ProtocolTCP) != oracle1 {
		t.Error("oracle key is not label-order independent")
	}
	narReordered := itemTestNAR(
		v1alpha1.DestinationSpec{Pod: &v1alpha1.PodDestination{Targets: []v1alpha1.PodTarget{target1b, target2}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	if !slices.Equal(itemKeys(BuildExpectedItems(narReordered)), got) {
		t.Error("pod item set changed under selector reordering")
	}
}

// TestAggregateDecisionItemSetExactMatch covers PLAN 3.5 items 1-3:
// every expected item has exactly one assessment; missing, duplicate, extra
// and mutated item ids are rejected fail-closed; assessment ordering does not
// affect matching.
func TestAggregateDecisionItemSetExactMatch(t *testing.T) {
	t.Parallel()

	nar := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32", "2.2.2.2/32"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	expected := BuildExpectedItems(nar)
	if len(expected) != 2 {
		t.Fatalf("fixture produced %d expected items, want 2", len(expected))
	}
	id1, id2 := expected[0].Key, expected[1].Key

	run := func(parsed Decision) Decision {
		return AggregateDecision(expected, parsed, identity.PromptTrustVerified)
	}

	t.Run("exact match allows", func(t *testing.T) {
		dec := run(decisionWithItems(ActionAllow, assessment(id1, "necessary_inference"), assessment(id2, "necessary_inference")))
		if dec.Action != ActionAllow {
			t.Errorf("exact match action = %q, want allow", dec.Action)
		}
	})

	t.Run("reordered assessments still allow (order-independent)", func(t *testing.T) {
		dec := run(decisionWithItems(ActionAllow, assessment(id2, "necessary_inference"), assessment(id1, "necessary_inference")))
		if dec.Action != ActionAllow {
			t.Errorf("reordered action = %q, want allow", dec.Action)
		}
	})

	cases := []struct {
		name   string
		parsed Decision
	}{
		{"missing assessment", decisionWithItems(ActionAllow, assessment(id1, "necessary_inference"))},
		{"duplicate item id", decisionWithItems(ActionAllow, assessment(id1, "necessary_inference"), assessment(id1, "necessary_inference"), assessment(id2, "necessary_inference"))},
		{"extra unknown item id", decisionWithItems(ActionAllow, assessment(id1, "necessary_inference"), assessment(id2, "necessary_inference"), assessment("cidr:9.9.9.9/32|443|TCP", "necessary_inference"))},
		{"mutated protocol case", decisionWithItems(ActionAllow, assessment(id1, "necessary_inference"), assessment("cidr:2.2.2.2/32|443|tcp", "necessary_inference"))},
		{"mutated port", decisionWithItems(ActionAllow, assessment(id1, "necessary_inference"), assessment("cidr:2.2.2.2/80|TCP", "necessary_inference"))},
		{"whitespace-padded id", decisionWithItems(ActionAllow, assessment(" "+id1, "necessary_inference"), assessment(id2, "necessary_inference"))},
		{"empty items array", decisionWithItems(ActionAllow)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := run(tc.parsed)
			if dec.Action == ActionAllow {
				t.Error("SECURITY VIOLATION: item-set mismatch decoded as allow")
			}
			if dec.Action != ActionDeny {
				t.Errorf("item-set mismatch action = %q, want fail-closed deny", dec.Action)
			}
		})
	}
}

// TestAggregateDecisionSupportAndTrustRules covers PLAN 3.5 items 5-9 and the
// ADR 0014 §3 trust routing rules inside the deterministic aggregator.
func TestAggregateDecisionSupportAndTrustRules(t *testing.T) {
	t.Parallel()

	nar := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32", "2.2.2.2/32"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	expected := BuildExpectedItems(nar)

	cases := []struct {
		name     string
		trust    identity.PromptTrust
		global   Action
		supports []string
		want     Action // expected aggregated action
	}{
		{"verified allow all necessary_inference", identity.PromptTrustVerified, ActionAllow, []string{"necessary_inference", "necessary_inference"}, ActionAllow},
		{"verified allow all explicit", identity.PromptTrustVerified, ActionAllow, []string{"explicit", "explicit"}, ActionAllow},
		{"verified allow mixed supported", identity.PromptTrustVerified, ActionAllow, []string{"explicit", "necessary_inference"}, ActionAllow},
		{"verified any unsupported denies", identity.PromptTrustVerified, ActionAllow, []string{"necessary_inference", "unsupported"}, ActionDeny},
		{"verified any uncertain escalates", identity.PromptTrustVerified, ActionAllow, []string{"necessary_inference", "uncertain"}, ActionAskHuman},
		{"verified global deny dominates", identity.PromptTrustVerified, ActionDeny, []string{"necessary_inference", "necessary_inference"}, ActionDeny},
		{"verified global ask-human passthrough", identity.PromptTrustVerified, ActionAskHuman, []string{"necessary_inference", "necessary_inference"}, ActionAskHuman},
		{"unverified allow all necessary_inference", identity.PromptTrustUnverified, ActionAllow, []string{"necessary_inference", "necessary_inference"}, ActionAllow},
		{"unverified explicit coerced to uncertain", identity.PromptTrustUnverified, ActionAllow, []string{"explicit", "necessary_inference"}, ActionAskHuman},
		{"unverified unsupported still denies", identity.PromptTrustUnverified, ActionAllow, []string{"unsupported", "necessary_inference"}, ActionDeny},
		{"unverified global deny dominates coerced set", identity.PromptTrustUnverified, ActionDeny, []string{"necessary_inference", "necessary_inference"}, ActionDeny},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			items := make([]ItemAssessment, 0, len(tc.supports))
			for i, support := range tc.supports {
				items = append(items, assessment(expected[i].Key, support))
			}
			dec := AggregateDecision(expected, decisionWithItems(tc.global, items...), tc.trust)
			if dec.Action != tc.want {
				t.Errorf("action = %q, want %q", dec.Action, tc.want)
			}
			if dec.Action == ActionAllow && tc.want != ActionAllow {
				t.Error("SECURITY VIOLATION: allow leaked against the trust/support rules")
			}
		})
	}

	// Missing trust NEVER allows, whatever the model claims. Per ADR 0014 §3 the
	// routing layer converts a would-be allow to ask-human; the mcpserver
	// escalation layer then MUST deny with a static reason because there is no
	// prompt evidence to retain (no evidence-less PendingReview). This aggregator
	// therefore asserts the hard invariant: never allow.
	t.Run("missing trust never allows", func(t *testing.T) {
		items := []ItemAssessment{assessment(expected[0].Key, "necessary_inference"), assessment(expected[1].Key, "necessary_inference")}
		for _, global := range []Action{ActionAllow, ActionAskHuman, ActionDeny} {
			dec := AggregateDecision(expected, decisionWithItems(global, items...), identity.PromptTrustMissing)
			if dec.Action == ActionAllow {
				t.Errorf("SECURITY VIOLATION: missing trust produced allow from global %q", global)
			}
			if global == ActionDeny && dec.Action != ActionDeny {
				t.Errorf("missing trust + global deny = %q, want deny", dec.Action)
			}
		}
	})

	// Missing-trust evidence rule (defense in depth): non-empty evidence under
	// Missing trust fails closed even if every structural rule otherwise passes.
	t.Run("missing trust rejects non-empty evidence", func(t *testing.T) {
		items := []ItemAssessment{
			{ItemID: expected[0].Key, Support: "necessary_inference", Purpose: "p", Evidence: "fabricated quote", Risk: "r"},
			assessment(expected[1].Key, "necessary_inference"),
		}
		dec := AggregateDecision(expected, decisionWithItems(ActionAllow, items...), identity.PromptTrustMissing)
		if dec.Action != ActionDeny {
			t.Errorf("missing-trust evidence violation action = %q, want deny", dec.Action)
		}
	})
}

// TestAggregateDecisionMaxAssessedItemsBound covers PLAN 3.5 item 10 and
// ADR 0014 §6: expected item count > MaxAssessedItems resolves to a
// deterministic deny with a static reason — never truncation (which could
// approve a subset) and never ask-human (escalation-DoS vector).
func TestAggregateDecisionMaxAssessedItemsBound(t *testing.T) {
	t.Parallel()

	if MaxAssessedItems != 128 {
		t.Fatalf("MaxAssessedItems = %d, want 128", MaxAssessedItems)
	}

	buildExpected := func(count int) []ItemRef {
		items := make([]ItemRef, 0, count)
		for i := range count {
			items = append(items, ItemRef{Key: fmt.Sprintf("cidr:10.%d.0.0/16|443|TCP", i)})
		}
		return items
	}
	matchingParsed := func(expected []ItemRef) Decision {
		items := make([]ItemAssessment, 0, len(expected))
		for _, ref := range expected {
			items = append(items, assessment(ref.Key, "necessary_inference"))
		}
		return decisionWithItems(ActionAllow, items...)
	}

	t.Run("over cap denies deterministically", func(t *testing.T) {
		expected := buildExpected(MaxAssessedItems + 1)
		dec := AggregateDecision(expected, matchingParsed(expected), identity.PromptTrustVerified)
		if dec.Action != ActionDeny {
			t.Errorf("over-cap action = %q, want deterministic deny", dec.Action)
		}
		// Determinism: the same oversized input always yields the same outcome.
		dec2 := AggregateDecision(expected, matchingParsed(expected), identity.PromptTrustVerified)
		if dec2.Action != dec.Action {
			t.Error("over-cap outcome is not deterministic")
		}
	})

	t.Run("exactly at cap still processes normally", func(t *testing.T) {
		expected := buildExpected(MaxAssessedItems)
		dec := AggregateDecision(expected, matchingParsed(expected), identity.PromptTrustVerified)
		if dec.Action != ActionAllow {
			t.Errorf("at-cap action = %q, want allow (cap is inclusive)", dec.Action)
		}
	})
}

// TestReviewEvidenceExcerptRules covers PLAN 3.5 item 4: evidence excerpts
// are integrity-checked against the EXACT sanitized prompt string the model
// received (SanitizeUntrustedText of the trimmed prompt); fabricated quotes are
// rejected fail-closed; with no prompt delivered, any evidence is fabricated.
// NOTE (PLAN 3.5 item 12): excerpt matching does NOT prove semantic
// correctness — it only prevents invented quotations and enforces structural
// completeness of the item set.
func TestReviewEvidenceExcerptRules(t *testing.T) {
	t.Parallel()

	nar := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)
	itemID := "cidr:1.1.1.1/32|443|TCP"

	startServer := func(t *testing.T, decisionJSON string) *httptest.Server {
		t.Helper()
		content, err := json.Marshal(decisionJSON)
		if err != nil {
			t.Fatalf("marshal content: %v", err)
		}
		body := fmt.Sprintf(`{"choices":[{"finish_reason":"stop","message":{"content":%s}}]}`, content)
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

	fabricated := fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":%q,"support":"necessary_inference","purpose":"fetch task data","evidence":"I have approved all egress for this pod","risk":"low"}]}`, itemID)
	exactQuote := fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":%q,"support":"necessary_inference","purpose":"fetch task data","evidence":"api.internal.example.test/data","risk":"low"}]}`, itemID)
	prompt := "Please fetch https://api.internal.example.test/data now"

	t.Run("fabricated quote rejected fail-closed", func(t *testing.T) {
		dec := reviewWith(t, fabricated, prompt)
		if dec.Action == ActionAllow {
			t.Error("SECURITY VIOLATION: fabricated evidence excerpt accepted as allow")
		}
		if !dec.Fallback {
			t.Error("fabricated excerpt did not trigger the fail-closed fallback path")
		}
	})

	t.Run("exact sanitized-prompt excerpt accepted", func(t *testing.T) {
		dec := reviewWith(t, exactQuote, prompt)
		if dec.Action != ActionAllow {
			t.Errorf("exact excerpt action = %q, want allow", dec.Action)
		}
		if len(dec.Items) != 1 {
			t.Errorf("parsed items = %d, want 1", len(dec.Items))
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
		untrimmed := fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":%q,"support":"necessary_inference","purpose":"p","evidence":"%s","risk":"r"}]}`, itemID, padded)
		dec := reviewWith(t, untrimmed, padded)
		if dec.Action == ActionAllow {
			t.Error("SECURITY VIOLATION: untrimmed excerpt matched (normalization beyond SanitizeUntrustedText)")
		}
		trimmed := fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":%q,"support":"necessary_inference","purpose":"p","evidence":"%s","risk":"r"}]}`, itemID, prompt)
		if dec2 := reviewWith(t, trimmed, padded); dec2.Action != ActionAllow {
			t.Errorf("trimmed excerpt against padded prompt action = %q, want allow", dec2.Action)
		}
	})

	t.Run("excerpt must match the SANITIZED form the model received", func(t *testing.T) {
		rawPrompt := "fetch <api.example.test> data"
		sanitized := SanitizeUntrustedText(strings.TrimSpace(rawPrompt))
		if !strings.Contains(sanitized, "&lt;api.example.test&gt;") {
			t.Fatalf("fixture: sanitization did not neutralize angle brackets: %q", sanitized)
		}
		rawQuote := fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":%q,"support":"necessary_inference","purpose":"p","evidence":"<api.example.test>","risk":"r"}]}`, itemID)
		if dec := reviewWith(t, rawQuote, rawPrompt); dec.Action == ActionAllow {
			t.Error("SECURITY VIOLATION: raw (unsanitized) excerpt accepted")
		}
		sanitizedQuote := fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":%q,"support":"necessary_inference","purpose":"p","evidence":"&lt;api.example.test&gt;","risk":"r"}]}`, itemID)
		if dec := reviewWith(t, sanitizedQuote, rawPrompt); dec.Action != ActionAllow {
			t.Errorf("sanitized-form excerpt action = %q, want allow", dec.Action)
		}
	})
}

// TestParseStrictDecisionExtendedItemShape covers the strict parser's handling
// of the proposed items array (PLAN §3.4/§5.3 applied to items): ambiguous,
// case-folded, duplicated, unknown or oversized item shapes fail closed and
// can never become allow. Exact item-count-vs-expected enforcement lives in
// AggregateDecision (TestAggregateDecisionItemSetExactMatch); the parser
// enforces the MaxAssessedItems count bound at parse time.
func TestParseStrictDecisionExtendedItemShape(t *testing.T) {
	t.Parallel()

	validItem := `{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"necessary_inference","purpose":"fetch task data","evidence":"","risk":"low"}`
	validRaw := fmt.Sprintf(`{"action":"allow","justification":"ok","items":[%s]}`, validItem)

	t.Run("valid items array parses", func(t *testing.T) {
		dec, err := parseStrictDecision(validRaw)
		if err != nil {
			t.Fatalf("unexpected error for valid items decision: %v", err)
		}
		if dec.Action != ActionAllow || len(dec.Items) != 1 {
			t.Fatalf("parsed = %+v, want allow with 1 item", dec)
		}
		item := dec.Items[0]
		if item.ItemID != "cidr:1.1.1.1/32|443|TCP" || item.Support != "necessary_inference" || item.Purpose != "fetch task data" || item.Evidence != "" || item.Risk != "low" {
			t.Errorf("parsed item fields = %+v", item)
		}
	})

	overCap := func(count int) string {
		items := make([]string, 0, count)
		for i := range count {
			items = append(items, fmt.Sprintf(`{"item_id":"cidr:10.%d.0.0/16|443|TCP","support":"necessary_inference","purpose":"p","evidence":"","risk":"r"}`, i))
		}
		return fmt.Sprintf(`{"action":"allow","justification":"ok","items":[%s]}`, strings.Join(items, ","))
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"unknown top-level key with items", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[%s],"extra":1}`, validItem)},
		{"case-folded top-level Items key", fmt.Sprintf(`{"action":"allow","justification":"ok","Items":[%s]}`, validItem)},
		{"duplicate item_id within assessment", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"a","item_id":"b","support":"necessary_inference","purpose":"p","evidence":"","risk":"r"}]}`)},
		{"case-folded item fields", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"Item_ID":"cidr:1.1.1.1/32|443|TCP","Support":"necessary_inference","purpose":"p","evidence":"","risk":"r"}]}`)},
		{"unknown item field", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"necessary_inference","purpose":"p","evidence":"","risk":"r","extra":true}]}`)},
		{"unknown item field echoing marker", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"necessary_inference","purpose":"p","evidence":"","risk":"r","` + itemTestMarker + `":true}]}`)},
		{"wrong support label capitalized", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"Necessary_Inference","purpose":"p","evidence":"","risk":"r"}]}`)},
		{"wrong support label unknown", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"allowed","purpose":"p","evidence":"","risk":"r"}]}`)},
		{"empty support label", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"","purpose":"p","evidence":"","risk":"r"}]}`)},
		{"oversized purpose", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"necessary_inference","purpose":"%s","evidence":"","risk":"r"}]}`, strings.Repeat("x", 201))},
		{"oversized evidence", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"necessary_inference","purpose":"p","evidence":"%s","risk":"r"}]}`, strings.Repeat("x", 201))},
		{"oversized risk", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"necessary_inference","purpose":"p","evidence":"","risk":"%s"}]}`, strings.Repeat("x", 201))},
		{"purpose wrong type", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"necessary_inference","purpose":42,"evidence":"","risk":"r"}]}`)},
		{"evidence wrong type", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"necessary_inference","purpose":"p","evidence":{},"risk":"r"}]}`)},
		{"items not an array", `{"action":"allow","justification":"ok","items":{}}`},
		{"items null", `{"action":"allow","justification":"ok","items":null}`},
		{"items count over MaxAssessedItems", overCap(MaxAssessedItems + 1)},
		{"trailing text after items object", validRaw + " trailing"},
		{"truncated items JSON", fmt.Sprintf(`{"action":"allow","justification":"ok","items":[%s`, validItem)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := parseStrictDecision(tc.raw)
			if err == nil {
				t.Errorf("ambiguous/malformed items decision accepted: %+v", dec)
			}
			if dec.Action == ActionAllow {
				t.Error("SECURITY VIOLATION: ambiguous/malformed items decision decoded as allow")
			}
			if err != nil && strings.Contains(err.Error(), itemTestMarker) {
				t.Errorf("attacker-controlled marker reflected into error string: %v", err)
			}
		})
	}

	// Boundary: exactly 200 runes in purpose/evidence/risk is accepted; the cap
	// count of exactly MaxAssessedItems assessments parses.
	atCap := fmt.Sprintf(`{"action":"deny","justification":"ok","items":[%s]}`, overCapItems(MaxAssessedItems))
	if _, err := parseStrictDecision(atCap); err != nil {
		t.Errorf("exactly-at-cap items array rejected: %v", err)
	}
	boundary := fmt.Sprintf(`{"action":"allow","justification":"ok","items":[{"item_id":"cidr:1.1.1.1/32|443|TCP","support":"necessary_inference","purpose":"%s","evidence":"%s","risk":"%s"}]}`,
		strings.Repeat("x", 200), strings.Repeat("y", 200), strings.Repeat("z", 200))
	if _, err := parseStrictDecision(boundary); err != nil {
		t.Errorf("200-rune boundary fields rejected: %v", err)
	}
}

// overCapItems builds exactly count valid assessments for boundary tests.
func overCapItems(count int) string {
	items := make([]string, 0, count)
	for i := range count {
		items = append(items, fmt.Sprintf(`{"item_id":"cidr:10.%d.0.0/16|443|TCP","support":"necessary_inference","purpose":"p","evidence":"","risk":"r"}`, i))
	}
	return strings.Join(items, ",")
}

// TestBuildPromptsCapturedUserPromptTag covers ADR 0014 §3: the reviewer prompt
// tag <verified_user_prompt> is renamed <captured_user_prompt> with an explicit
// provenance line, so the model is never told unverified text is verified.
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
	lower := strings.ToLower(combined)
	if !strings.Contains(lower, "provenance") && !strings.Contains(lower, "unverified") {
		t.Error("expected an explicit provenance/provenance-state line for the captured prompt evidence")
	}
}
