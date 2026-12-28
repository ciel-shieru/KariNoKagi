// Package validation implements KariNoKagi's 5-stage deterministic pre-review
// validation pipeline (PLAN.md §6.2), rejecting unsupported capabilities,
// malformed inputs, blocked CIDRs/FQDNs/namespaces, zero-match target pods,
// sanitizer failures, and server-side DryRunAll errors before any human or LLM
// reviewer is invoked.
package validation

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/policy"
)

const (
	// ErrFQDNNotSupportedMessage is the exact deterministic Stage 1 denial
	// message required by PLAN.md §6.2.1 & §11.4.
	ErrFQDNNotSupportedMessage = "FQDN/DNS based network policies are not supported by the NetworkPolicy implementation used."

	maxJustificationRunes = 2000
	maxPorts              = 16
	maxFQDNs              = 32
	maxCIDRs              = 32
	maxPodTargets         = 16
)

// Stage identifies which stage of the deterministic pre-review pipeline
// rejected a NetworkAccessRequest.
type Stage string

const (
	StageCapability Stage = "capability"
	StageSyntax     Stage = "syntax"
	StageBlocklist  Stage = "blocklist"
	StageTargetPods Stage = "target-pods"
	StageDryRun     Stage = "dry-run"
)

// ValidationError is a fail-closed deterministic rejection produced by the
// pre-review validation pipeline.
type ValidationError struct {
	Stage   Stage
	Message string
	Cause   error
}

func (e *ValidationError) Error() string { return e.Message }
func (e *ValidationError) Unwrap() error { return e.Cause }

func invalidRequest(stage Stage, reason string, cause error) error {
	return &ValidationError{
		Stage:   stage,
		Message: "invalid request: " + reason,
		Cause:   cause,
	}
}

// Validator executes the 5-stage deterministic pre-review validation pipeline.
type Validator struct {
	cfg     *config.Config
	backend policy.Backend
	client  client.Client
}

// NewValidator creates a Validator, failing closed if any dependency is nil,
// if unparsed BlockedCIDRs entries are invalid, or if any BlockedFQDNPatterns
// entry has invalid glob syntax.
func NewValidator(cfg *config.Config, backend policy.Backend, k8sClient client.Client) (*Validator, error) {
	if cfg == nil {
		return nil, errors.New("config must not be nil")
	}
	if backend == nil {
		return nil, errors.New("policy backend must not be nil")
	}
	if k8sClient == nil {
		return nil, errors.New("kubernetes client must not be nil")
	}

	for _, raw := range cfg.BlockedFQDNPatterns {
		if err := validateBlockedFQDNPattern(raw); err != nil {
			return nil, fmt.Errorf("invalid BLOCKED_FQDN_PATTERNS entry %q: %w", raw, err)
		}
	}

	effectiveCfg := cfg
	if len(cfg.BlockedCIDRs) > 0 && len(cfg.ParsedBlockedCIDRs) == 0 {
		copied := *cfg
		parsed := make([]netip.Prefix, 0, len(cfg.BlockedCIDRs))
		for _, raw := range cfg.BlockedCIDRs {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			pfx, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, fmt.Errorf("invalid BLOCKED_CIDRS entry %q: %w", raw, err)
			}
			parsed = append(parsed, pfx.Masked())
		}
		copied.ParsedBlockedCIDRs = parsed
		effectiveCfg = &copied
	}

	return &Validator{
		cfg:     effectiveCfg,
		backend: backend,
		client:  k8sClient,
	}, nil
}

// ParseDuration parses an optional Go duration string (empty returns nil, nil)
// and enforces a strictly positive value.
func ParseDuration(raw string) (*metav1.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return nil, invalidRequest(StageSyntax, fmt.Sprintf("invalid duration %q: %v", raw, err), err)
	}
	if d <= 0 {
		return nil, invalidRequest(StageSyntax, fmt.Sprintf("duration %q must be > 0", raw), nil)
	}
	return &metav1.Duration{Duration: d}, nil
}

// Validate runs all 5 deterministic pre-review stages in order, failing closed
// on the first violation.
func (v *Validator) Validate(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) error {
	if nar == nil {
		return invalidRequest(StageSyntax, "network access request must not be nil", nil)
	}

	// Stage 1: FQDN Capability Check (exact verbatim denial message, no prefix).
	if nar.Spec.Destination.FQDN != nil && !v.backend.SupportsFQDN() {
		return &ValidationError{
			Stage:   StageCapability,
			Message: ErrFQDNNotSupportedMessage,
			Cause:   policy.ErrFQDNNotSupported,
		}
	}

	// Stage 2: Input & Syntax Validation.
	parsed, err := validateSyntax(nar)
	if err != nil {
		return err
	}

	// Stage 3: Configurable Security Guardrail Blocklists.
	if err := v.validateBlocklists(parsed); err != nil {
		return err
	}

	// Stage 4: Live Target-Pod Existence Check (destination.pod).
	if parsed.destType == v1alpha1.DestinationTypePod {
		if err := v.validateTargetPods(ctx, parsed.podTargets); err != nil {
			return err
		}
	}

	// Stage 5: Backend Render/Sanitize + Kubernetes Server-Side DryRunAll.
	obj, err := v.backend.Render(nar)
	if err != nil {
		return invalidRequest(StageDryRun, fmt.Sprintf("policy render failed: %v", err), err)
	}
	if err := v.client.Create(ctx, obj, client.DryRunAll); err != nil {
		return invalidRequest(StageDryRun, fmt.Sprintf("policy dry-run failed: %v", err), err)
	}

	return nil
}

type parsedPodTarget struct {
	podSelector labels.Selector
	nsSelector  labels.Selector
}

type parsedRequest struct {
	destType   v1alpha1.DestinationType
	hostnames  []string // lowercased validated FQDNs
	cidrs      []netip.Prefix
	podTargets []parsedPodTarget
}

func validateSyntax(nar *v1alpha1.NetworkAccessRequest) (*parsedRequest, error) {
	if err := policy.ValidateNamespace(nar.Namespace); err != nil {
		return nil, invalidRequest(StageSyntax, err.Error(), err)
	}
	if err := policy.ValidatePodID(nar.Spec.SourcePod.PodID); err != nil {
		return nil, invalidRequest(StageSyntax, err.Error(), err)
	}

	trimmedJust := strings.TrimSpace(nar.Spec.Justification)
	if trimmedJust == "" {
		return nil, invalidRequest(StageSyntax, "justification must be non-empty", nil)
	}
	if utf8.RuneCountInString(trimmedJust) > maxJustificationRunes {
		return nil, invalidRequest(StageSyntax, fmt.Sprintf("justification exceeds maximum length of %d characters", maxJustificationRunes), nil)
	}

	if nar.Spec.RequestedDuration != nil && nar.Spec.RequestedDuration.Duration <= 0 {
		return nil, invalidRequest(StageSyntax, "requested duration must be > 0", nil)
	}

	if len(nar.Spec.Ports) < 1 || len(nar.Spec.Ports) > maxPorts {
		return nil, invalidRequest(StageSyntax, fmt.Sprintf("ports must contain between 1 and %d entries", maxPorts), nil)
	}
	seenPorts := make(map[v1alpha1.PortSpec]struct{}, len(nar.Spec.Ports))
	for i, p := range nar.Spec.Ports {
		if p.Port < 1 || p.Port > 65535 {
			return nil, invalidRequest(StageSyntax, fmt.Sprintf("ports[%d].port %d must be between 1 and 65535", i, p.Port), nil)
		}
		if p.Protocol != v1alpha1.ProtocolTCP && p.Protocol != v1alpha1.ProtocolUDP {
			return nil, invalidRequest(StageSyntax, fmt.Sprintf("ports[%d].protocol %q must be TCP or UDP", i, p.Protocol), nil)
		}
		if _, dup := seenPorts[p]; dup {
			return nil, invalidRequest(StageSyntax, fmt.Sprintf("ports[%d] duplicates (%d/%s)", i, p.Port, p.Protocol), nil)
		}
		seenPorts[p] = struct{}{}
	}

	destType := nar.Spec.Destination.Type()
	if destType == "" {
		return nil, invalidRequest(StageSyntax, "destination must specify exactly one of fqdn, cidr, or pod", nil)
	}
	if nar.Spec.DestinationType != "" && nar.Spec.DestinationType != destType {
		return nil, invalidRequest(StageSyntax, fmt.Sprintf("destinationType %q does not match destination %q", nar.Spec.DestinationType, destType), nil)
	}

	out := &parsedRequest{destType: destType}
	switch destType {
	case v1alpha1.DestinationTypeFQDN:
		hosts := nar.Spec.Destination.FQDN.Hostnames
		if len(hosts) < 1 || len(hosts) > maxFQDNs {
			return nil, invalidRequest(StageSyntax, fmt.Sprintf("destination.fqdn.hostnames must contain between 1 and %d entries", maxFQDNs), nil)
		}
		out.hostnames = make([]string, 0, len(hosts))
		seenHosts := make(map[string]struct{}, len(hosts))
		for i, raw := range hosts {
			normalized, err := policy.ValidateFQDNSyntax(raw)
			if err != nil {
				return nil, invalidRequest(StageSyntax, fmt.Sprintf("destination.fqdn.hostnames[%d]: %v", i, err), err)
			}
			if _, dup := seenHosts[normalized]; dup {
				return nil, invalidRequest(StageSyntax, fmt.Sprintf("destination.fqdn.hostnames[%d] %q duplicates an earlier hostname", i, raw), nil)
			}
			seenHosts[normalized] = struct{}{}
			out.hostnames = append(out.hostnames, normalized)
		}

	case v1alpha1.DestinationTypeCIDR:
		prefixes := nar.Spec.Destination.CIDR.Prefixes
		if len(prefixes) < 1 || len(prefixes) > maxCIDRs {
			return nil, invalidRequest(StageSyntax, fmt.Sprintf("destination.cidr.prefixes must contain between 1 and %d entries", maxCIDRs), nil)
		}
		out.cidrs = make([]netip.Prefix, 0, len(prefixes))
		seenCIDRs := make(map[netip.Prefix]struct{}, len(prefixes))
		for i, raw := range prefixes {
			if raw == "" || raw != strings.TrimSpace(raw) {
				return nil, invalidRequest(StageSyntax, fmt.Sprintf("destination.cidr.prefixes[%d] %q must not contain whitespace", i, raw), nil)
			}
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, invalidRequest(StageSyntax, fmt.Sprintf("destination.cidr.prefixes[%d] %q is not a valid CIDR: %v", i, raw, err), err)
			}
			if pfx != pfx.Masked() {
				return nil, invalidRequest(StageSyntax, fmt.Sprintf("destination.cidr.prefixes[%d] %q must be canonical masked prefix (use %s)", i, raw, pfx.Masked()), nil)
			}
			if _, dup := seenCIDRs[pfx]; dup {
				return nil, invalidRequest(StageSyntax, fmt.Sprintf("destination.cidr.prefixes[%d] %q duplicates an earlier CIDR prefix", i, raw), nil)
			}
			seenCIDRs[pfx] = struct{}{}
			out.cidrs = append(out.cidrs, pfx)
		}

	case v1alpha1.DestinationTypePod:
		targets := nar.Spec.Destination.Pod.Targets
		if len(targets) < 1 || len(targets) > maxPodTargets {
			return nil, invalidRequest(StageSyntax, fmt.Sprintf("destination.pod.targets must contain between 1 and %d entries", maxPodTargets), nil)
		}
		out.podTargets = make([]parsedPodTarget, 0, len(targets))
		basePath := field.NewPath("destination", "pod", "targets")
		for i := range targets {
			podSel, err := policy.ValidateLabelSelector(&targets[i].PodSelector, basePath.Index(i).Child("podSelector"))
			if err != nil {
				return nil, invalidRequest(StageSyntax, err.Error(), err)
			}
			nsSel, err := policy.ValidateLabelSelector(&targets[i].NamespaceSelector, basePath.Index(i).Child("namespaceSelector"))
			if err != nil {
				return nil, invalidRequest(StageSyntax, err.Error(), err)
			}
			out.podTargets = append(out.podTargets, parsedPodTarget{
				podSelector: podSel,
				nsSelector:  nsSel,
			})
		}
	}

	return out, nil
}

func (v *Validator) validateBlocklists(parsed *parsedRequest) error {
	switch parsed.destType {
	case v1alpha1.DestinationTypeCIDR:
		for _, pfx := range parsed.cidrs {
			if blocked, reason := v.cfg.IsCIDRBlocked(pfx); blocked {
				return invalidRequest(StageBlocklist, reason, nil)
			}
		}
	case v1alpha1.DestinationTypeFQDN:
		for _, host := range parsed.hostnames {
			for _, rawPattern := range v.cfg.BlockedFQDNPatterns {
				if fqdnPatternsOverlap(host, rawPattern) {
					return invalidRequest(
						StageBlocklist,
						fmt.Sprintf("FQDN %q overlaps blocked pattern %q", host, rawPattern),
						nil,
					)
				}
			}
		}
	}
	return nil
}

type parsedBlockedFQDN struct {
	empty        bool
	bareWildcard bool
	leadingWild  bool
	labels       []string
}

func parseBlockedFQDNPattern(raw string) (parsedBlockedFQDN, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return parsedBlockedFQDN{empty: true}, nil
	}
	if trimmed == "*" || trimmed == "**" {
		return parsedBlockedFQDN{bareWildcard: true}, nil
	}
	if trimmed == "." || trimmed == "*." || trimmed == "**." {
		return parsedBlockedFQDN{}, errors.New("wildcard pattern must have a non-empty base")
	}
	blk := strings.TrimSuffix(trimmed, ".")
	if strings.ContainsAny(blk, "/\\") {
		return parsedBlockedFQDN{}, errors.New("pattern must not contain path separators")
	}

	var leadingWild bool
	base := blk
	switch {
	case strings.HasPrefix(blk, "**."):
		leadingWild = true
		base = blk[3:]
	case strings.HasPrefix(blk, "*."):
		leadingWild = true
		base = blk[2:]
	}
	if base == "" {
		return parsedBlockedFQDN{}, errors.New("wildcard pattern must have a non-empty base")
	}

	parts := strings.Split(base, ".")
	for _, lbl := range parts {
		if lbl == "" {
			return parsedBlockedFQDN{}, errors.New("pattern must not contain empty labels")
		}
		if _, err := path.Match(lbl, "a"); err != nil {
			return parsedBlockedFQDN{}, fmt.Errorf("invalid glob syntax in label %q: %w", lbl, err)
		}
	}
	return parsedBlockedFQDN{
		leadingWild: leadingWild,
		labels:      parts,
	}, nil
}

func validateBlockedFQDNPattern(raw string) error {
	_, err := parseBlockedFQDNPattern(raw)
	return err
}

func labelMatchesPattern(pattern, concreteLabel string) bool {
	matched, err := path.Match(pattern, concreteLabel)
	if err != nil {
		// Fail closed on any glob evaluation error.
		return true
	}
	return matched
}

// fqdnPatternsOverlap reports whether requested FQDN pattern req (already
// validated and lowercased, exact or leading "*.") overlaps blocked pattern
// rawBlk in either direction (case-insensitive). Fails closed (returns true)
// on any malformed operator glob pattern.
//
// Bidirectional label-by-label intersection guarantees:
//   - If "*.internal" or "**.corp.example.com" is blocked, matching exact and
//     subdomain wildcard requests (including broader "*.example.com") are denied.
//   - If "secret.example.com", "api-*.example.com", or "secret.*.com" is
//     blocked, "*.example.com" is ALSO denied because the wildcard grant could
//     match a blocked hostname.
func fqdnPatternsOverlap(req, rawBlk string) bool {
	blk, err := parseBlockedFQDNPattern(rawBlk)
	if err != nil {
		// Fail closed on malformed operator blocklist pattern.
		return true
	}
	if blk.empty {
		return false
	}
	if blk.bareWildcard {
		return req == "*" || req == "**"
	}

	reqWild, reqBase := splitWildcardFQDN(req)
	reqLabels := strings.Split(reqBase, ".")
	k := len(reqLabels)
	m := len(blk.labels)

	if !reqWild {
		if !blk.leadingWild {
			if k != m {
				return false
			}
			for i := range m {
				if !labelMatchesPattern(blk.labels[i], reqLabels[i]) {
					return false
				}
			}
			return true
		}
		// Leading *. or **. requires >= 1 concrete label before blk.labels.
		if k <= m {
			return false
		}
		offset := k - m
		for i := range m {
			if !labelMatchesPattern(blk.labels[i], reqLabels[offset+i]) {
				return false
			}
		}
		return true
	}

	// Wildcard request *.r_0..r_{k-1} matches [x_1..x_p, r_0..r_{k-1}] for p >= 1.
	if !blk.leadingWild {
		// Concrete-length blocklist b_0..b_{m-1} intersects iff m > k and
		// trailing k labels b_{m-k..m-1} match r_0..r_{k-1}.
		if m <= k {
			return false
		}
		offset := m - k
		for i := range k {
			if !labelMatchesPattern(blk.labels[offset+i], reqLabels[i]) {
				return false
			}
		}
		return true
	}

	// Both have leading wildcards: *.r_0..r_{k-1} and (*|**. )b_0..b_{m-1}.
	// They share a common concrete hostname iff their right-aligned overlapping
	// suffix of length min(k, m) matches label-by-label.
	n := min(k, m)
	reqOffset := k - n
	blkOffset := m - n
	for i := range n {
		if !labelMatchesPattern(blk.labels[blkOffset+i], reqLabels[reqOffset+i]) {
			return false
		}
	}
	return true
}

func splitWildcardFQDN(pattern string) (isWildcard bool, base string) {
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		return true, rest
	}
	return false, pattern
}

func (v *Validator) validateTargetPods(ctx context.Context, targets []parsedPodTarget) error {
	blockedNS := make(map[string]struct{})
	for _, ns := range v.cfg.EffectiveBlockedTargetNamespaces() {
		blockedNS[ns] = struct{}{}
	}

	for i, target := range targets {
		var nsList corev1.NamespaceList
		if err := v.client.List(ctx, &nsList, client.MatchingLabelsSelector{Selector: target.nsSelector}); err != nil {
			return invalidRequest(StageTargetPods, fmt.Sprintf("pod destination target[%d] failed to list namespaces: %v", i, err), err)
		}

		matchedNamespaces := make([]corev1.Namespace, 0, len(nsList.Items))
		for _, ns := range nsList.Items {
			if !target.nsSelector.Matches(labels.Set(ns.Labels)) {
				continue
			}
			// Check blocked namespaces BEFORE filtering terminating namespaces so
			// selectors matching kube-system / controller namespaces always fail closed.
			if _, blocked := blockedNS[ns.Name]; blocked {
				return invalidRequest(
					StageTargetPods,
					fmt.Sprintf("pod destination target[%d] namespaceSelector matches blocked namespace %q", i, ns.Name),
					nil,
				)
			}
			if ns.DeletionTimestamp != nil || ns.Status.Phase == corev1.NamespaceTerminating {
				continue
			}
			matchedNamespaces = append(matchedNamespaces, ns)
		}

		if len(matchedNamespaces) == 0 {
			return invalidRequest(
				StageTargetPods,
				fmt.Sprintf("pod destination target[%d] matched 0 namespaces in cluster", i),
				nil,
			)
		}

		activePods := 0
		for _, ns := range matchedNamespaces {
			var podList corev1.PodList
			if err := v.client.List(ctx, &podList, client.InNamespace(ns.Name), client.MatchingLabelsSelector{Selector: target.podSelector}); err != nil {
				return invalidRequest(StageTargetPods, fmt.Sprintf("pod destination target[%d] failed to list pods in namespace %q: %v", i, ns.Name, err), err)
			}
			for _, pod := range podList.Items {
				if !target.podSelector.Matches(labels.Set(pod.Labels)) {
					continue
				}
				if isActivePod(&pod) {
					activePods++
				}
			}
		}

		if activePods == 0 {
			return invalidRequest(
				StageTargetPods,
				fmt.Sprintf("pod destination target[%d] matched 0 active pods in cluster", i),
				nil,
			)
		}
	}

	return nil
}

func isActivePod(pod *corev1.Pod) bool {
	if pod == nil || pod.DeletionTimestamp != nil {
		return false
	}
	return pod.Status.Phase != corev1.PodSucceeded &&
		pod.Status.Phase != corev1.PodFailed &&
		pod.Status.Phase != corev1.PodUnknown
}
