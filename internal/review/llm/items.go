package llm

// =============================================================================
// Per-permission item assessments (WP4; ADR 0016 §6; PLAN.md §§3.5, 5.4).
//
// The server — never the model — derives the complete expected permission
// item set from the VALIDATED NetworkAccessRequest before prompt construction
// and aggregates the model's per-item assessments against it with
// deterministic, order-independent rules. The assessment unit = destination
// element × (port, protocol) cross-product, which matches what all three
// policy backends actually render:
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
	"net/netip"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
)

// MaxAssessedItems is the inclusive cap on the number of per-permission item
// assessments the reviewer processes (ADR 0016 §6). An expected item count
// above the cap resolves to a DETERMINISTIC DENY with a static reason —
// never truncation (which could approve a subset) and never ask-human (large
// cross-products must not become an escalation-DoS vector). Enforcement
// lives in Review (before the LLM call) and, as defense in depth, in
// AggregateDecision; any other caller aggregating decisions MUST keep the
// cap check.
const MaxAssessedItems = 128

// Item-assessment support classification labels. Wire values are case-exact;
// the strict parser rejects anything else.
const (
	// SupportExplicit means the task evidence directly and specifically
	// supports this permission.
	SupportExplicit = "explicit"
	// SupportNecessaryInference means the permission is a narrowly reasonable
	// necessity for the concrete task even though it is not explicitly named.
	SupportNecessaryInference = "necessary_inference"
	// SupportUnsupported means no task evidence supports this permission.
	SupportUnsupported = "unsupported"
	// SupportUncertain means the evidence is genuinely ambiguous about this
	// permission.
	SupportUncertain = "uncertain"
)

// Item kinds (descriptive only; matching uses ItemRef.Key exclusively).
const (
	itemKindFQDN = "fqdn"
	itemKindCIDR = "cidr"
	itemKindPod  = "pod"
)

// ItemRef is a server-derived canonical reference to one atomic requested
// permission: one destination element paired with one (port, protocol). Key
// is the ONLY matching surface; Kind/Port/Protocol are descriptive.
type ItemRef struct {
	// Key is the canonical match key:
	//   "fqdn:<hostname>|<port>|<proto>"
	//   "cidr:<canonical-prefix>|<port>|<proto>"
	//   "pod:<sha256-hex of JCS-canonical target selector>|<port>|<proto>"
	Key string
	// Kind is the destination branch: "fqdn" | "cidr" | "pod".
	Kind string
	// Port is the requested destination port (descriptive).
	Port int32
	// Protocol is the requested L4 protocol (descriptive).
	Protocol v1alpha1.Protocol
}

// ItemAssessment is the model's bounded assessment of exactly one expected
// permission item. ItemID must echo a server-derived item key verbatim; the
// model can never define the item set. Purpose/Evidence/Risk are bounded to
// 200 runes each by the strict parser. Evidence is an exact excerpt of the
// sanitized prompt the model received ("" when no prompt was delivered).
//
// Privacy invariant (watch-out 18): Evidence excerpts are in-RAM review
// artifacts and MUST NEVER be logged, persisted to Kubernetes objects,
// Events, notifier messages, metrics, or traces.
type ItemAssessment struct {
	// ItemID is the server-defined item key; never model-defined.
	ItemID string `json:"item_id"`
	// Support is exactly one of: explicit | necessary_inference |
	// unsupported | uncertain.
	Support string `json:"support"`
	// Purpose is a concise task-specific purpose statement (<= 200 runes).
	Purpose string `json:"purpose"`
	// Evidence is an exact excerpt of the sanitized captured prompt (<= 200
	// runes); "" under Missing trust / no delivered prompt.
	Evidence string `json:"evidence"`
	// Risk is a concise risk/decision rationale (<= 200 runes); hidden
	// chain-of-thought is never requested.
	Risk string `json:"risk"`
}

// BuildExpectedItems derives the complete expected permission item set from
// the VALIDATED NetworkAccessRequest: the destination-element × (port,
// protocol) cross-product with canonical item keys. The model NEVER defines
// the item set. It is deterministic and order-independent (logically
// identical requests always produce the same key set); duplicates are
// collapsed defensively (the validator already rejects duplicate
// destinations/ports). A nil or ambiguous NAR yields no items, which fails
// closed at aggregation whenever the decision carries items.
func BuildExpectedItems(nar *v1alpha1.NetworkAccessRequest) []ItemRef {
	if nar == nil {
		return nil
	}
	dst := nar.Spec.Destination
	// Exactly one destination branch (DestinationSpec semantics); an
	// ambiguous or absent destination yields no items (fail closed downstream).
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
			digest := podTargetDigest(dst.Pod.Targets[i])
			if _, dup := seen[digest]; dup {
				continue
			}
			seen[digest] = struct{}{}
			elements = append(elements, destinationElement{kind: itemKindPod, canonical: digest})
		}
	}

	items := make([]ItemRef, 0, len(elements)*len(ports))
	for _, el := range elements {
		for _, p := range ports {
			items = append(items, ItemRef{
				Key:      fmt.Sprintf("%s:%s|%d|%s", el.kind, el.canonical, p.Port, string(p.Protocol)),
				Kind:     el.kind,
				Port:     p.Port,
				Protocol: p.Protocol,
			})
		}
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

// Static, non-sensitive aggregation decision reasons. Aggregation outcomes
// never reflect model output into these strings (watch-out 18).
const (
	overCapDecisionReason       = "request denied: the validated request expands to more permission items than the reviewer can assess; deterministic fail-closed deny"
	itemSetMismatchReason       = "request denied: reviewer item assessments did not exactly match the server-derived expected permission item set"
	unsupportedItemDenyReason   = "request denied: at least one requested permission was assessed as unsupported by the task evidence"
	uncertainItemEscalateReason = "escalating to human review: at least one requested permission could not be resolved with confidence"
	missingEvidenceDenyReason   = "request denied: item evidence was cited although no prompt evidence was delivered"
	missingTrustEscalateReason  = "request cannot be automatically allowed: prompt provenance is missing; fail-closed trust routing escalates instead"
	unknownActionDenyReason     = "request denied: unrecognized reviewer decision"
)

// AggregateDecision applies the deterministic, order-independent trust and
// support rules of ADR 0016 §3/§6 and PLAN 3.5 items 5-9 to a parsed
// decision against the server-derived expected item set. Rule order is
// literal:
//
//	(0) expected count > MaxAssessedItems => deterministic deny (never
//	    truncate, never ask-human: escalation-DoS avoidance);
//	(1) exact item-set match — missing/duplicate/extra/mutated IDs =>
//	    fail closed (deny);
//	(2) trust coercion — Missing: NEVER allow (a would-be allow converts to
//	    ask-human here; the mcpserver escalation layer then denies with a
//	    static reason because there is no prompt evidence to retain), and
//	    every item Evidence must be "" (defense in depth); Unverified: allow
//	    permitted only if EVERY expected item is necessary_inference —
//	    explicit (prompt-citation) support is coerced to uncertain;
//	    Verified: full explicit/necessary_inference semantics (reserved);
//	(3) any unsupported item => deny (unsupported outranks uncertain, which
//	    outranks a global deny);
//	(4) else any uncertain item => ask-human (the server layer downgrades to
//	    a static deny when escalation is unavailable);
//	(5) else global deny => deny (deny dominates); global ask-human passes
//	    through;
//	(6) else global allow + all items supported => allow; any other mismatch
//	    => fail closed (deny).
//
// Evidence excerpt matching prevents fabricated quotations and enforces
// structural completeness ONLY — it does NOT prove the model's semantic
// conclusion is correct (PLAN 3.5 item 12). The excerpt-versus-prompt
// integrity check itself lives at the Review boundary, which holds the
// delivered prompt.
func AggregateDecision(expected []ItemRef, parsed Decision, trust attest.PromptTrust) Decision {
	// (0) deterministic over-cap deny (cap is inclusive: == MaxAssessedItems
	// processes normally).
	if len(expected) > MaxAssessedItems {
		return Decision{Action: ActionDeny, Justification: overCapDecisionReason, Items: parsed.Items}
	}

	// (1) exact item-set match (case-exact IDs; order-independent).
	if !exactItemSetMatch(expected, parsed.Items) {
		return Decision{Action: ActionDeny, Justification: itemSetMismatchReason, Items: parsed.Items}
	}

	// Normalize trust: an unknown/zero value presents as the weakest honest
	// state (never stronger than Missing for routing purposes).
	switch trust {
	case attest.PromptTrustMissing, attest.PromptTrustUnverified, attest.PromptTrustVerified:
	default:
		trust = attest.PromptTrustMissing
	}

	// (2) Missing-trust evidence rule (defense in depth): no prompt evidence
	// was delivered, so any cited evidence is fabricated.
	if trust == attest.PromptTrustMissing {
		for _, item := range parsed.Items {
			if item.Evidence != "" {
				return Decision{Action: ActionDeny, Justification: missingEvidenceDenyReason, Items: parsed.Items}
			}
		}
	}

	// (2) trust coercion: under Unverified, prompt-citation support cannot
	// yield allow; coerce explicit -> uncertain.
	supports := make([]string, len(parsed.Items))
	for i, item := range parsed.Items {
		support := item.Support
		if trust == attest.PromptTrustUnverified && support == SupportExplicit {
			support = SupportUncertain
		}
		supports[i] = support
	}

	// (3) unsupported outranks uncertain and a global deny. Any unrecognized
	// label is treated as unsupported (fail closed).
	for _, s := range supports {
		if s != SupportExplicit && s != SupportNecessaryInference && s != SupportUncertain {
			return Decision{Action: ActionDeny, Justification: unsupportedItemDenyReason, Items: parsed.Items}
		}
	}

	// (4) uncertain outranks a global deny.
	for _, s := range supports {
		if s == SupportUncertain {
			return Decision{Action: ActionAskHuman, Justification: uncertainItemEscalateReason, Items: parsed.Items}
		}
	}

	switch parsed.Action {
	case ActionDeny:
		// (5) deny dominates: items can never upgrade a global deny.
		return Decision{Action: ActionDeny, Justification: parsed.Justification, Items: parsed.Items}
	case ActionAskHuman:
		// (5) global ask-human passes through.
		return Decision{Action: ActionAskHuman, Justification: parsed.Justification, Items: parsed.Items}
	case ActionAllow:
		// (6) allow requires global allow + all items supported (verified
		// above) + trust rules.
		if trust == attest.PromptTrustMissing {
			// Missing provenance NEVER allows: convert the would-be allow to
			// escalation; the mcpserver layer denies statically because there
			// is no prompt evidence to retain (ADR 0016 §3/§5).
			return Decision{Action: ActionAskHuman, Justification: missingTrustEscalateReason, Items: parsed.Items}
		}
		return Decision{Action: ActionAllow, Justification: parsed.Justification, Items: parsed.Items}
	default:
		// Any other global action: fail closed.
		return Decision{Action: ActionDeny, Justification: unknownActionDenyReason, Items: parsed.Items}
	}
}

// exactItemSetMatch enforces PLAN 3.5 items 1-3: every expected item has
// exactly one assessment; IDs are case-exact; missing, duplicate, extra, or
// mutated IDs fail closed. Ordering is irrelevant.
func exactItemSetMatch(expected []ItemRef, items []ItemAssessment) bool {
	if len(items) != len(expected) {
		return false
	}
	expectedKeys := make(map[string]struct{}, len(expected))
	for _, ref := range expected {
		if _, dup := expectedKeys[ref.Key]; dup {
			// BuildExpectedItems guarantees uniqueness; a duplicated expected
			// key means the caller mutated the set — fail closed.
			return false
		}
		expectedKeys[ref.Key] = struct{}{}
	}
	matched := make(map[string]struct{}, len(items))
	for _, item := range items {
		if _, ok := expectedKeys[item.ItemID]; !ok {
			// Extra or mutated item ID.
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
