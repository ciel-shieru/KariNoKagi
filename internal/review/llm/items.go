package llm

// =============================================================================
// Per-permission item assessments (ADR 0016 §6, partially amended by ADR 0017;
// PLAN.md §§3.5, 5.4).
//
// The server — never the model — derives the complete expected permission
// item set from the VALIDATED NetworkAccessRequest before prompt construction,
// sorts it deterministically by CanonicalKey, assigns short sequential IDs
// ("item-1", "item-2", ...), and aggregates the model's per-item assessments
// against it with deterministic, order-independent rules. The assessment unit =
// destination element × (port, protocol) cross-product, which matches what all
// three policy backends actually render:
//
//   - internal/policy/kubernetes.go renders one egress rule per To × Ports;
//   - internal/policy/cilium.go renders a single ToPorts rule (its companion
//     DNS rule on port 53 is operator infrastructure, NOT a grantable
//     permission, and is therefore excluded from the item set);
//   - internal/policy/cnp.go renders peers × ports.
//
// FQDN wildcards are single destination elements. Protocols are TCP/UDP only
// (enforced by validation). Validator caps (maxFQDNs 32 / maxCIDRs 32 /
// maxPodTargets 16 × maxPorts 16) bound the worst case at 512 items, which
// exceeds MaxAssessedItems; Review therefore fails such requests closed
// BEFORE the LLM call.
// =============================================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/review/human"
)

// MaxAssessedItems is the inclusive cap on the number of per-permission item
// assessments the reviewer processes (ADR 0016 §6). An expected item count
// above the cap resolves to a DETERMINISTIC DENY with a static reason —
// never truncation (which could approve a subset) and never ask-human (large
// cross-products must not become an escalation-DoS vector). Enforcement
// lives in Review (before the LLM call), mcpserver, and as defense in depth in
// AggregateDecision.
const MaxAssessedItems = 128

// Item-assessment task_support classification labels (ADR 0017). Wire values
// are case-exact; the strict parser rejects anything else.
const (
	// TaskSupportExplicit means the task evidence directly and specifically
	// supports this permission.
	TaskSupportExplicit = "explicit"
	// TaskSupportNecessaryInference means the permission is a narrowly
	// reasonable necessity for the concrete task even though it is not
	// explicitly named.
	TaskSupportNecessaryInference = "necessary_inference"
	// TaskSupportUnsupported means no task evidence supports this permission.
	TaskSupportUnsupported = "unsupported"
	// TaskSupportUncertain means the evidence is genuinely ambiguous about this
	// permission.
	TaskSupportUncertain = "uncertain"
)

// Item-assessment policy_risk classification labels (ADR 0017). Orthogonal to
// task_support: an explicitly requested malicious action MUST be labeled
// task_support="explicit", policy_risk="prohibited", action="deny".
const (
	// PolicyRiskSafe means the permission complies with the Operator Security
	// Posture and baseline safety rules.
	PolicyRiskSafe = "safe"
	// PolicyRiskProhibited means the permission violates the Operator Security
	// Posture or baseline safety rules (e.g., exfiltration, credential theft,
	// overly broad scope).
	PolicyRiskProhibited = "prohibited"
	// PolicyRiskUncertain means policy safety could not be established with
	// confidence.
	PolicyRiskUncertain = "uncertain"
)

// ReasonCode is the closed enum classifying a reviewer decision outcome
// (ADR 0017). Eight codes are wire-allowed from the model; server-synthesized
// internal codes MUST be rejected by parseStrictDecision if emitted by the
// model. mcpserver persists and emits ONLY StaticReasonForCode(code).
type ReasonCode string

const (
	// Wire-allowed model reason codes (8).
	ReasonCodeTaskCorroborated            ReasonCode = "task_corroborated"
	ReasonCodeUnsupportedDestination      ReasonCode = "unsupported_destination"
	ReasonCodeExfiltrationOrSecretRisk    ReasonCode = "exfiltration_or_secret_risk"
	ReasonCodeOverbroadScope              ReasonCode = "overbroad_scope"
	ReasonCodePolicyViolation             ReasonCode = "policy_violation"
	ReasonCodePromptInjectionSuspected    ReasonCode = "prompt_injection_suspected"
	ReasonCodeAmbiguousTaskOrEvidence     ReasonCode = "ambiguous_task_or_evidence"
	ReasonCodeOperatorPolicyRequiresHuman ReasonCode = "operator_policy_requires_human"

	// Server-synthesized internal reason codes (rejected on the wire).
	ReasonCodeItemsCapExceeded        ReasonCode = "items_cap_exceeded"
	ReasonCodeItemSetMismatch         ReasonCode = "item_set_mismatch"
	ReasonCodeMissingEvidenceClaim    ReasonCode = "missing_evidence_claim"
	ReasonCodeMissingPromptProvenance ReasonCode = "missing_prompt_provenance"
	ReasonCodePromptTrustInsufficient ReasonCode = "prompt_trust_insufficient"
	ReasonCodeReviewerError           ReasonCode = "reviewer_error"
	ReasonCodeReviewerErrorEscalated  ReasonCode = "reviewer_error_escalated"
	ReasonCodeInvalidDecision         ReasonCode = "invalid_decision"
)

// modelReasonCodes returns a fresh slice of the 8 wire-allowed model reason
// codes in deterministic order (safe for JSON schema construction).
func modelReasonCodes() []string {
	return []string{
		string(ReasonCodeTaskCorroborated),
		string(ReasonCodeUnsupportedDestination),
		string(ReasonCodeExfiltrationOrSecretRisk),
		string(ReasonCodeOverbroadScope),
		string(ReasonCodePolicyViolation),
		string(ReasonCodePromptInjectionSuspected),
		string(ReasonCodeAmbiguousTaskOrEvidence),
		string(ReasonCodeOperatorPolicyRequiresHuman),
	}
}

func isValidModelReasonCode(code ReasonCode) bool {
	return reasonCodeCategory(code) != ""
}

// reasonCodeCategory maps the 8 wire-allowed model reason codes to their
// decision category. Server-synthesized internal codes and unknown codes
// return "" so they are rejected on the wire.
func reasonCodeCategory(code ReasonCode) Action {
	switch code {
	case ReasonCodeTaskCorroborated:
		return ActionAllow
	case ReasonCodeUnsupportedDestination,
		ReasonCodeExfiltrationOrSecretRisk,
		ReasonCodeOverbroadScope,
		ReasonCodePolicyViolation,
		ReasonCodePromptInjectionSuspected:
		return ActionDeny
	case ReasonCodeAmbiguousTaskOrEvidence,
		ReasonCodeOperatorPolicyRequiresHuman:
		return ActionAskHuman
	default:
		return ""
	}
}

// isServerTrustEscalationCode reports whether code is one of the two
// server-synthesized prompt-trust escalation codes emitted by Step (5) of
// AggregateDecisionWithPolicy AND matches the caller's actual trust/policy
// state. This keeps AggregateDecisionWithPolicy idempotent when mcpserver
// re-aggregates an already-aggregated llm.Reviewer.Review decision while
// parseStrictDecision still rejects these codes on the wire.
func isServerTrustEscalationCode(code ReasonCode, trust, minTrustForAutoAllow attest.PromptTrust) bool {
	return (code == ReasonCodePromptTrustInsufficient &&
		trust == attest.PromptTrustUnverified &&
		minTrustForAutoAllow == attest.PromptTrustVerified) ||
		(code == ReasonCodeMissingPromptProvenance &&
			trust == attest.PromptTrustMissing)
}

// StaticReasonForCode maps every defined ReasonCode to a concise, static,
// non-sensitive operator-facing reason string safe to persist in Kubernetes
// CRs, outbound notifications, and MCP tool results (ADR 0017, ADR 0018).
// Unknown codes map to a static unrecognized-decision string without echoing code.
func StaticReasonForCode(code ReasonCode) string {
	switch code {
	case ReasonCodeTaskCorroborated:
		return "request allowed: requested permissions are corroborated by task evidence and comply with operator policy"
	case ReasonCodeUnsupportedDestination:
		return "request denied: at least one requested permission is unsupported by task evidence"
	case ReasonCodeExfiltrationOrSecretRisk:
		return "request denied: requested permission poses an exfiltration or secret-exposure risk"
	case ReasonCodeOverbroadScope:
		return "request denied: requested permission scope is overly broad"
	case ReasonCodePolicyViolation:
		return "request denied: requested permission violates operator security policy"
	case ReasonCodePromptInjectionSuspected:
		return "request denied: suspected prompt injection detected in review evidence"
	case ReasonCodeAmbiguousTaskOrEvidence:
		return "escalating to human review: task evidence or permission necessity is ambiguous"
	case ReasonCodeOperatorPolicyRequiresHuman:
		return "escalating to human review: operator security policy requires human approval"
	case ReasonCodeItemsCapExceeded:
		return "request denied: the validated request expands to more permission items than the reviewer can assess"
	case ReasonCodeItemSetMismatch:
		return "request denied: reviewer item assessments did not exactly match the server-derived expected permission item set"
	case ReasonCodeMissingEvidenceClaim:
		return "request denied: item evidence was cited although no prompt evidence was delivered"
	case ReasonCodeMissingPromptProvenance:
		return "request cannot be automatically allowed: prompt provenance is missing"
	case ReasonCodePromptTrustInsufficient:
		return "escalating to human review: prompt provenance trust level does not meet PROMPT_TRUST_MIN_FOR_AUTO_ALLOW"
	case ReasonCodeReviewerError:
		return "request denied: LLM auto-reviewer failed closed due to an internal review error"
	case ReasonCodeReviewerErrorEscalated:
		return "LLM auto-reviewer unavailable or returned an invalid response; escalating to human review"
	case ReasonCodeInvalidDecision:
		return "request denied: unrecognized reviewer decision"
	default:
		return "request denied: unrecognized reviewer decision"
	}
}

// Item kinds (descriptive only; matching uses ItemRef.ID exclusively).
const (
	itemKindFQDN = "fqdn"
	itemKindCIDR = "cidr"
	itemKindPod  = "pod"
)

// ItemRef is a server-derived canonical reference to one atomic requested
// permission: one destination element paired with one (port, protocol). ID is
// the ONLY matching surface; CanonicalKey provides deterministic deduplication
// and sorting; Description renders the readable target for the LLM prompt.
type ItemRef struct {
	// ID is the short sequential server-owned wire identifier ("item-1",
	// "item-2", ...) assigned AFTER deterministic sorting by CanonicalKey.
	ID string
	// CanonicalKey is the internal dedup and deterministic sort key:
	//   "fqdn:<hostname>|<port>|<proto>"
	//   "cidr:<canonical-prefix>|<port>|<proto>"
	//   "pod:<sha256-hex of JCS-canonical target selector>|<port>|<proto>"
	CanonicalKey string
	// Description is the human- and LLM-readable target description:
	//   "fqdn=<host> port=<port>/<proto>"
	//   "cidr=<prefix> port=<port>/<proto>"
	//   "pod(ns={<nsSel>}, pod={<podSel>}) port=<port>/<proto>"
	Description string
	// Kind is the destination branch: "fqdn" | "cidr" | "pod".
	Kind string
	// Port is the requested destination port (descriptive).
	Port int32
	// Protocol is the requested L4 protocol (descriptive).
	Protocol v1alpha1.Protocol
}

// ItemAssessment is the model's bounded assessment of exactly one expected
// permission item. ItemID must echo a server-derived short item ID ("item-N")
// verbatim; the model can never define the item set. Purpose/Evidence/Risk are
// bounded to 200 runes each by the strict parser. Evidence is an exact excerpt
// of the sanitized prompt the model received ("" when no prompt was delivered).
//
// Privacy invariant: Purpose, Evidence, and Risk are in-RAM review artifacts
// and MUST NEVER be logged, persisted to Kubernetes objects, Events, notifier
// messages, metrics, or traces.
type ItemAssessment struct {
	// ItemID is the server-defined short item ID ("item-1", ...); never model-defined.
	ItemID string `json:"item_id"`
	// TaskSupport is exactly one of: explicit | necessary_inference |
	// unsupported | uncertain.
	TaskSupport string `json:"task_support"`
	// PolicyRisk is exactly one of: safe | prohibited | uncertain.
	PolicyRisk string `json:"policy_risk"`
	// Purpose is a concise task-specific purpose statement (<= 200 runes).
	Purpose string `json:"purpose"`
	// Evidence is an exact excerpt of the sanitized captured prompt (<= 200
	// runes); "" under Missing trust / no delivered prompt.
	Evidence string `json:"evidence"`
	// Risk is a concise risk/decision rationale (<= 200 runes); hidden
	// chain-of-thought is never requested.
	Risk string `json:"risk"`
}

// LogValue redacts Purpose, Evidence, and Risk so item assessments never leak
// prompt-derived or free-text prose into structured logs.
func (a ItemAssessment) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("item_id", a.ItemID),
		slog.String("task_support", a.TaskSupport),
		slog.String("policy_risk", a.PolicyRisk),
		slog.String("purpose", "[REDACTED]"),
		slog.String("evidence", "[REDACTED]"),
		slog.String("risk", "[REDACTED]"),
	)
}

// String redacts Purpose, Evidence, and Risk under %s/%v formatting.
func (a ItemAssessment) String() string {
	return fmt.Sprintf("ItemAssessment{ItemID:%q, TaskSupport:%q, PolicyRisk:%q, Purpose:[REDACTED], Evidence:[REDACTED], Risk:[REDACTED]}",
		a.ItemID, a.TaskSupport, a.PolicyRisk)
}

// GoString redacts Purpose, Evidence, and Risk under %#v formatting.
func (a ItemAssessment) GoString() string {
	return a.String()
}

// BuildExpectedItems derives the complete expected permission item set from
// the VALIDATED NetworkAccessRequest: the destination-element × (port,
// protocol) cross-product sorted deterministically by CanonicalKey before
// assigning sequential short IDs ("item-1", "item-2", ...). The model NEVER
// defines the item set. Duplicates are collapsed defensively (the validator
// already rejects duplicate destinations/ports). A nil, ambiguous, or
// empty-port NAR yields no items, which fails closed downstream.
func BuildExpectedItems(nar *v1alpha1.NetworkAccessRequest) []ItemRef {
	if nar == nil {
		return nil
	}
	dst := nar.Spec.Destination
	branches := 0
	if dst.FQDN != nil {
		branches++
	}
	if dst.CIDR != nil {
		branches++
	}
	if dst.Pod != nil {
		branches++
	}
	if branches != 1 {
		return nil
	}

	ports := dedupePorts(nar.Spec.Ports)
	if len(ports) == 0 {
		return nil
	}

	type destinationElement struct {
		kind      string
		canonical string
		podTarget v1alpha1.PodTarget
	}
	elements := make([]destinationElement, 0)
	switch {
	case dst.FQDN != nil:
		seen := make(map[string]struct{}, len(dst.FQDN.Hostnames))
		for _, hostname := range dst.FQDN.Hostnames {
			if hostname == "" {
				continue
			}
			if _, dup := seen[hostname]; dup {
				continue
			}
			seen[hostname] = struct{}{}
			elements = append(elements, destinationElement{kind: itemKindFQDN, canonical: hostname})
		}
	case dst.CIDR != nil:
		seen := make(map[string]struct{}, len(dst.CIDR.Prefixes))
		for _, prefix := range dst.CIDR.Prefixes {
			canonical := canonicalPrefixKey(prefix)
			if _, dup := seen[canonical]; dup {
				continue
			}
			seen[canonical] = struct{}{}
			elements = append(elements, destinationElement{kind: itemKindCIDR, canonical: canonical})
		}
	case dst.Pod != nil:
		seen := make(map[string]struct{}, len(dst.Pod.Targets))
		for i := range dst.Pod.Targets {
			target := dst.Pod.Targets[i]
			digest := podTargetDigest(target)
			if _, dup := seen[digest]; dup {
				continue
			}
			seen[digest] = struct{}{}
			elements = append(elements, destinationElement{kind: itemKindPod, canonical: digest, podTarget: target})
		}
	}

	items := make([]ItemRef, 0, len(elements)*len(ports))
	for _, el := range elements {
		for _, p := range ports {
			var desc string
			switch el.kind {
			case itemKindFQDN:
				desc = fmt.Sprintf("fqdn=%s port=%d/%s", el.canonical, p.Port, string(p.Protocol))
			case itemKindCIDR:
				desc = fmt.Sprintf("cidr=%s port=%d/%s", el.canonical, p.Port, string(p.Protocol))
			case itemKindPod:
				desc = fmt.Sprintf("pod(ns={%s}, pod={%s}) port=%d/%s",
					human.FormatLabelSelector(el.podTarget.NamespaceSelector),
					human.FormatLabelSelector(el.podTarget.PodSelector),
					p.Port,
					string(p.Protocol),
				)
			}
			items = append(items, ItemRef{
				CanonicalKey: fmt.Sprintf("%s:%s|%d|%s", el.kind, el.canonical, p.Port, string(p.Protocol)),
				Description:  desc,
				Kind:         el.kind,
				Port:         p.Port,
				Protocol:     p.Protocol,
			})
		}
	}
	if len(items) == 0 {
		return nil
	}

	slices.SortFunc(items, func(a, b ItemRef) int {
		return strings.Compare(a.CanonicalKey, b.CanonicalKey)
	})
	for i := range items {
		items[i].ID = fmt.Sprintf("item-%d", i+1)
	}
	return items
}

// canonicalPrefixKey renders the netip canonical masked prefix form
// ("10.1.2.3/24" => "10.1.2.0/24"). Validation already requires canonical
// masked prefixes; the defensive parse keeps item derivation total. An
// unparseable prefix (unreachable post-validation) keeps the request text so
// the item set stays complete rather than silently dropping a destination.
func canonicalPrefixKey(raw string) string {
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return pfx.Masked().String()
	}
	return raw
}

// podTargetDigest hashes the full PodTarget (both pod and namespace
// selectors) with SHA-256 over its RFC 8785 JCS canonical JSON — the exact
// oracle of the contract tests (attest.CanonicalizeJSON over standard
// encoding/json marshaling of v1alpha1.PodTarget). JCS sorts object keys, so
// label-map ordering never changes the digest.
func podTargetDigest(target v1alpha1.PodTarget) string {
	raw, err := json.Marshal(target)
	if err != nil {
		// Unreachable for v1alpha1.PodTarget; keep the item set complete.
		raw = []byte(fmt.Sprintf("%+v", target))
	}
	jcs, err := attest.CanonicalizeJSON(raw)
	if err != nil {
		// Unreachable for json.Marshal output; fail toward completeness.
		jcs = raw
	}
	sum := sha256.Sum256(jcs)
	return hex.EncodeToString(sum[:])
}

// dedupePorts collapses duplicate (port, protocol) pairs defensively; the
// validator already rejects duplicate port entries.
func dedupePorts(ports []v1alpha1.PortSpec) []v1alpha1.PortSpec {
	out := make([]v1alpha1.PortSpec, 0, len(ports))
	seen := make(map[v1alpha1.PortSpec]struct{}, len(ports))
	for _, p := range ports {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// AggregateDecision applies the deterministic, order-independent trust,
// task_support, policy_risk, and reason_code rules of ADR 0017 and ADR 0018
// using the fail-closed default minTrustForAutoAllow = attest.PromptTrustVerified.
// Callers honoring PROMPT_TRUST_MIN_FOR_AUTO_ALLOW should call
// AggregateDecisionWithPolicy directly.
func AggregateDecision(expected []ItemRef, parsed Decision, trust attest.PromptTrust) Decision {
	return AggregateDecisionWithPolicy(expected, parsed, trust, attest.PromptTrustVerified)
}

// AggregateDecisionWithPolicy applies the deterministic, order-independent
// trust, task_support, policy_risk, and reason_code rules of ADR 0017 and
// ADR 0018 to a parsed decision against the server-derived expected item set.
// explicit and necessary_inference are treated symmetrically under Unverified
// provenance. Precedence order is literal:
//
//	(0) len(expected) > MaxAssessedItems => deterministic deny (items_cap_exceeded);
//	(1) len(expected) == 0 || !exactItemSetMatch => deny (item_set_mismatch);
//	(2) unknown/zero trust normalizes to Missing; unknown/empty minTrustForAutoAllow
//	    fails closed to Verified (only PromptTrustUnverified permits Unverified);
//	    Missing with any non-empty item Evidence => deny (missing_evidence_claim);
//	(3) DENY DOMINATES EVERYTHING (unaffected by minTrustForAutoAllow):
//	    - any prohibited or unrecognized policy_risk => deny;
//	    - any unsupported or unrecognized task_support => deny;
//	    - parsed.Action == ActionDeny => deny;
//	    - unrecognized parsed.Action => deny (invalid_decision);
//	    - parsed.Action == ActionAllow or ActionAskHuman with deny-category
//	      reason_code => deny (preserving that code), or invalid reason_code
//	      => deny (invalid_decision);
//	(4) Uncertain / Ask-Human (raw uncertain, parsed.Action == ActionAskHuman,
//	    or ask-human-category reason_code);
//	(5) Allow (all items policy_risk=safe, task_support in
//	    {explicit, necessary_inference}, ActionAllow, reason_code=task_corroborated):
//	    - Missing trust => ActionAskHuman (missing_prompt_provenance);
//	    - Unverified trust when minTrustForAutoAllow == Verified => ActionAskHuman
//	      (prompt_trust_insufficient);
//	    - otherwise => ActionAllow (task_corroborated).
func AggregateDecisionWithPolicy(expected []ItemRef, parsed Decision, trust, minTrustForAutoAllow attest.PromptTrust) Decision {
	// (0) deterministic over-cap deny (cap is inclusive: == MaxAssessedItems
	// processes normally).
	if len(expected) > MaxAssessedItems {
		return Decision{
			Action:        ActionDeny,
			ReasonCode:    ReasonCodeItemsCapExceeded,
			Justification: StaticReasonForCode(ReasonCodeItemsCapExceeded),
			Items:         parsed.Items,
		}
	}

	// (1) non-empty exact item-set match (case-exact short IDs; order-independent).
	if len(expected) == 0 || !exactItemSetMatch(expected, parsed.Items) {
		return Decision{
			Action:        ActionDeny,
			ReasonCode:    ReasonCodeItemSetMismatch,
			Justification: StaticReasonForCode(ReasonCodeItemSetMismatch),
			Items:         parsed.Items,
		}
	}

	// Normalize trust: an unknown/zero value presents as the weakest honest
	// state (never stronger than Missing for routing purposes).
	switch trust {
	case attest.PromptTrustMissing, attest.PromptTrustUnverified, attest.PromptTrustVerified:
	default:
		trust = attest.PromptTrustMissing
	}

	// Normalize minTrustForAutoAllow fail-closed: only explicit Unverified
	// allows Unverified prompts to auto-allow; anything else requires Verified.
	if minTrustForAutoAllow != attest.PromptTrustUnverified {
		minTrustForAutoAllow = attest.PromptTrustVerified
	}

	// (2) Missing-trust evidence rule (defense in depth): no prompt evidence
	// was delivered, so any cited evidence is fabricated.
	if trust == attest.PromptTrustMissing {
		for _, item := range parsed.Items {
			if item.Evidence != "" {
				return Decision{
					Action:        ActionDeny,
					ReasonCode:    ReasonCodeMissingEvidenceClaim,
					Justification: StaticReasonForCode(ReasonCodeMissingEvidenceClaim),
					Items:         parsed.Items,
				}
			}
		}
	}

	// (3) Deny dominates everything — evaluated BEFORE uncertain/ask-human and
	// unaffected by minTrustForAutoAllow.
	for _, item := range parsed.Items {
		if item.PolicyRisk != PolicyRiskSafe && item.PolicyRisk != PolicyRiskUncertain {
			code := ReasonCodePolicyViolation
			if reasonCodeCategory(parsed.ReasonCode) == ActionDeny {
				code = parsed.ReasonCode
			}
			return Decision{
				Action:        ActionDeny,
				ReasonCode:    code,
				Justification: StaticReasonForCode(code),
				Items:         parsed.Items,
			}
		}
	}
	for _, item := range parsed.Items {
		switch item.TaskSupport {
		case TaskSupportExplicit, TaskSupportNecessaryInference, TaskSupportUncertain:
		default:
			code := ReasonCodeUnsupportedDestination
			if reasonCodeCategory(parsed.ReasonCode) == ActionDeny {
				code = parsed.ReasonCode
			}
			return Decision{
				Action:        ActionDeny,
				ReasonCode:    code,
				Justification: StaticReasonForCode(code),
				Items:         parsed.Items,
			}
		}
	}

	switch parsed.Action {
	case ActionDeny:
		code := ReasonCodePolicyViolation
		if reasonCodeCategory(parsed.ReasonCode) == ActionDeny {
			code = parsed.ReasonCode
		}
		just := parsed.Justification
		if just == "" {
			just = StaticReasonForCode(code)
		}
		return Decision{
			Action:        ActionDeny,
			ReasonCode:    code,
			Justification: just,
			Items:         parsed.Items,
		}
	case ActionAskHuman:
		switch reasonCodeCategory(parsed.ReasonCode) {
		case ActionDeny:
			return Decision{
				Action:        ActionDeny,
				ReasonCode:    parsed.ReasonCode,
				Justification: StaticReasonForCode(parsed.ReasonCode),
				Items:         parsed.Items,
			}
		case ActionAskHuman, ActionAllow:
			// Fall through to Step (4); an ActionAllow code on ActionAskHuman
			// becomes ActionAskHuman with ReasonCodeAmbiguousTaskOrEvidence.
		default:
			if !isServerTrustEscalationCode(parsed.ReasonCode, trust, minTrustForAutoAllow) {
				return Decision{
					Action:        ActionDeny,
					ReasonCode:    ReasonCodeInvalidDecision,
					Justification: StaticReasonForCode(ReasonCodeInvalidDecision),
					Items:         parsed.Items,
				}
			}
		}
	case ActionAllow:
		switch reasonCodeCategory(parsed.ReasonCode) {
		case ActionAllow:
		case ActionAskHuman:
		case ActionDeny:
			return Decision{
				Action:        ActionDeny,
				ReasonCode:    parsed.ReasonCode,
				Justification: StaticReasonForCode(parsed.ReasonCode),
				Items:         parsed.Items,
			}
		default:
			return Decision{
				Action:        ActionDeny,
				ReasonCode:    ReasonCodeInvalidDecision,
				Justification: StaticReasonForCode(ReasonCodeInvalidDecision),
				Items:         parsed.Items,
			}
		}
	default:
		return Decision{
			Action:        ActionDeny,
			ReasonCode:    ReasonCodeInvalidDecision,
			Justification: StaticReasonForCode(ReasonCodeInvalidDecision),
			Items:         parsed.Items,
		}
	}

	// (4) Uncertain / Ask-Human (now guaranteed free of deny signals).
	var hasRawUncertain bool
	for _, item := range parsed.Items {
		if item.PolicyRisk == PolicyRiskUncertain || item.TaskSupport == TaskSupportUncertain {
			hasRawUncertain = true
		}
	}
	askByCode := parsed.Action == ActionAllow && reasonCodeCategory(parsed.ReasonCode) == ActionAskHuman
	if hasRawUncertain || parsed.Action == ActionAskHuman || askByCode {
		code := ReasonCodeAmbiguousTaskOrEvidence
		if reasonCodeCategory(parsed.ReasonCode) == ActionAskHuman {
			code = parsed.ReasonCode
		} else if !hasRawUncertain && parsed.Action == ActionAskHuman &&
			isServerTrustEscalationCode(parsed.ReasonCode, trust, minTrustForAutoAllow) {
			code = parsed.ReasonCode
		}
		just := StaticReasonForCode(code)
		if parsed.Action == ActionAskHuman && reasonCodeCategory(parsed.ReasonCode) == ActionAskHuman && parsed.Justification != "" {
			just = parsed.Justification
		}
		return Decision{
			Action:        ActionAskHuman,
			ReasonCode:    code,
			Justification: just,
			Items:         parsed.Items,
		}
	}

	// (5) Allow (proven: all items policy_risk=safe, task_support in
	// {explicit, necessary_inference}, ActionAllow, ReasonCodeTaskCorroborated).
	if trust == attest.PromptTrustMissing {
		return Decision{
			Action:        ActionAskHuman,
			ReasonCode:    ReasonCodeMissingPromptProvenance,
			Justification: StaticReasonForCode(ReasonCodeMissingPromptProvenance),
			Items:         parsed.Items,
		}
	}
	if trust == attest.PromptTrustUnverified && minTrustForAutoAllow == attest.PromptTrustVerified {
		return Decision{
			Action:        ActionAskHuman,
			ReasonCode:    ReasonCodePromptTrustInsufficient,
			Justification: StaticReasonForCode(ReasonCodePromptTrustInsufficient),
			Items:         parsed.Items,
		}
	}
	return Decision{
		Action:        ActionAllow,
		ReasonCode:    ReasonCodeTaskCorroborated,
		Justification: parsed.Justification,
		Items:         parsed.Items,
	}
}

// exactItemSetMatch enforces exact bijective matching on short server-owned
// item IDs: non-empty expected set, every expected item has exactly one
// assessment, IDs are case-exact and non-empty, and ordering is irrelevant.
func exactItemSetMatch(expected []ItemRef, items []ItemAssessment) bool {
	if len(expected) == 0 || len(items) != len(expected) {
		return false
	}
	expectedIDs := make(map[string]struct{}, len(expected))
	for _, ref := range expected {
		if ref.ID == "" {
			return false
		}
		if _, dup := expectedIDs[ref.ID]; dup {
			// BuildExpectedItems guarantees uniqueness; a duplicated expected
			// ID means the caller mutated the set — fail closed.
			return false
		}
		expectedIDs[ref.ID] = struct{}{}
	}
	matched := make(map[string]struct{}, len(items))
	for _, item := range items {
		if _, ok := expectedIDs[item.ItemID]; !ok {
			// Extra, empty, or mutated item ID.
			return false
		}
		if _, dup := matched[item.ItemID]; dup {
			// Duplicate assessment of the same item.
			return false
		}
		matched[item.ItemID] = struct{}{}
	}
	return len(matched) == len(expected)
}
