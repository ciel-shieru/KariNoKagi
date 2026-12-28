// Package policy renders KariNoKagi NetworkAccessRequests into concrete
// Kubernetes network policy objects across supported backends (native
// networking.k8s.io/v1 NetworkPolicy, CiliumNetworkPolicy, and
// sigs.k8s.io/network-policy-api ClusterNetworkPolicy v1beta1/v1alpha2).
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	metav1validation "k8s.io/apimachinery/pkg/apis/meta/v1/validation"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	k8svalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	cnpv1alpha2 "sigs.k8s.io/network-policy-api/apis/v1alpha2"
	cnpv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
)

const (
	policyNamePrefix   = "karinokagi-"
	maxDNS1123Label    = 63
	nameHashHexLen     = 16
	maxHostnameLen     = 253
	k8sMetadataNameKey = "kubernetes.io/metadata.name"
)

// ErrFQDNNotSupported is returned when a backend that does not support
// FQDN/DNS egress policies is asked to render an FQDN destination.
var ErrFQDNNotSupported = errors.New("FQDN/DNS based network policies are not supported by the NetworkPolicy implementation used")

// Backend defines the policy-rendering and metadata contract implemented by
// each supported KariNoKagi network policy backend.
type Backend interface {
	// Kind returns the configured NetworkPolicyKind handled by this backend.
	Kind() v1alpha1.PolicyKind
	// SupportsFQDN reports whether this backend supports FQDN/DNS egress rules.
	SupportsFQDN() bool
	// Namespaced reports whether rendered policy objects are namespace-scoped.
	Namespaced() bool
	// Render builds and sanitizes (where applicable) the concrete Kubernetes
	// policy object for nar. Implementations must be deterministic and idempotent.
	Render(nar *v1alpha1.NetworkAccessRequest) (client.Object, error)
	// ChildPolicyRef returns the ChildPolicyRef identifying the concrete policy
	// object rendered for nar.
	ChildPolicyRef(nar *v1alpha1.NetworkAccessRequest) v1alpha1.ChildPolicyRef
	// EmptyObject returns a fresh empty concrete policy object for client operations.
	EmptyObject() client.Object
	// EmptyList returns a fresh empty concrete policy list object for list sweeps.
	EmptyList() client.ObjectList
}

// AddToScheme registers corev1, networkingv1, ciliumv2, ClusterNetworkPolicy
// (v1beta1 and v1alpha2), and KariNoKagi v1alpha1 types into s.
func AddToScheme(s *runtime.Scheme) error {
	if s == nil {
		return errors.New("scheme must not be nil")
	}
	adders := []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		networkingv1.AddToScheme,
		ciliumv2.AddToScheme,
		cnpv1beta1.Install,
		cnpv1alpha2.Install,
		v1alpha1.AddToScheme,
	}
	for _, add := range adders {
		if err := add(s); err != nil {
			return fmt.Errorf("register scheme: %w", err)
		}
	}
	return nil
}

// NewBackend constructs the single active Backend selected by cfg.NetworkPolicyKind,
// failing closed on nil or invalid backend configuration.
func NewBackend(cfg *config.Config) (Backend, error) {
	if cfg == nil {
		return nil, errors.New("config must not be nil")
	}
	switch cfg.NetworkPolicyKind {
	case config.PolicyKindKubernetes:
		return &kubernetesBackend{cfg: cfg}, nil
	case config.PolicyKindCilium:
		switch cfg.CiliumDNSRuleMode {
		case config.CiliumDNSRuleWildcard, config.CiliumDNSRuleStrict:
			return &ciliumBackend{cfg: cfg}, nil
		default:
			return nil, fmt.Errorf("unsupported CILIUM_DNS_RULE_MODE %q", cfg.CiliumDNSRuleMode)
		}
	case config.PolicyKindKubeNetworkPolicies:
		if cfg.CNPAPIVersion != config.CNPAPIVersionV1Beta1 && cfg.CNPAPIVersion != config.CNPAPIVersionV1Alpha2 {
			return nil, fmt.Errorf("unsupported CNP_API_VERSION %q", cfg.CNPAPIVersion)
		}
		if cfg.CNPTier != "Admin" && cfg.CNPTier != "Baseline" {
			return nil, fmt.Errorf("unsupported CNP_TIER %q", cfg.CNPTier)
		}
		if cfg.CNPPriority < 0 || cfg.CNPPriority > 1000 {
			return nil, fmt.Errorf("invalid CNP_PRIORITY %d: must be between 0 and 1000", cfg.CNPPriority)
		}
		return &cnpBackend{cfg: cfg}, nil
	default:
		return nil, fmt.Errorf("unsupported NETWORK_POLICY_KIND %q", cfg.NetworkPolicyKind)
	}
}

// PolicyName returns a deterministic, DNS-1123 label safe (<= 63 chars) name
// for the child policy generated from nar. Including the namespace in the
// 64-bit (16 hex char) SHA-256 hash suffix prevents name collisions for
// cluster-scoped ClusterNetworkPolicies.
func PolicyName(nar *v1alpha1.NetworkAccessRequest) string {
	var ns, name string
	if nar != nil {
		ns = nar.Namespace
		name = nar.Name
	}

	sum := sha256.Sum256([]byte(ns + "\x00" + name))
	hashSuffix := hex.EncodeToString(sum[:])[:nameHashHexLen]

	slug := sanitizeDNSLabelSlug(name)
	if slug == "" {
		return policyNamePrefix + hashSuffix
	}

	// Reserve len("karinokagi-") + len("-") + len(hashSuffix) = 28 chars.
	maxSlugLen := maxDNS1123Label - len(policyNamePrefix) - 1 - len(hashSuffix)
	if len(slug) > maxSlugLen {
		slug = strings.TrimRight(slug[:maxSlugLen], "-")
	}
	if slug == "" {
		return policyNamePrefix + hashSuffix
	}
	return policyNamePrefix + slug + "-" + hashSuffix
}

func sanitizeDNSLabelSlug(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	prevDash := false
	for i := range len(raw) {
		ch := raw[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
			b.WriteByte(ch)
			prevDash = false
		case ch >= 'A' && ch <= 'Z':
			b.WriteByte(ch + ('a' - 'A'))
			prevDash = false
		default:
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// PolicyLabels returns the standard domain-independent and domain-prefixed
// management labels attached to every KariNoKagi-rendered policy object.
func PolicyLabels(cfg *config.Config, nar *v1alpha1.NetworkAccessRequest) map[string]string {
	lbls := config.ManagedByLabels()
	if cfg == nil || nar == nil {
		return lbls
	}
	lbls[cfg.LabelKey(config.LabelRequestUIDSuffix)] = safeLabelValue(string(nar.UID))
	lbls[cfg.LabelKey(config.LabelRequestNameSuffix)] = safeLabelValue(nar.Name)
	lbls[cfg.LabelKey(config.LabelSourcePodUIDSuffix)] = safeLabelValue(string(nar.Spec.SourcePod.UID))
	return lbls
}

func safeLabelValue(raw string) string {
	if len(raw) <= maxDNS1123Label && len(k8svalidation.IsValidLabelValue(raw)) == 0 {
		return raw
	}
	sum := sha256.Sum256([]byte(raw))
	hashSuffix := hex.EncodeToString(sum[:])[:nameHashHexLen]
	slug := sanitizeDNSLabelSlug(raw)
	maxSlugLen := maxDNS1123Label - 1 - len(hashSuffix)
	if len(slug) > maxSlugLen {
		slug = strings.TrimRight(slug[:maxSlugLen], "-")
	}
	if slug == "" {
		return hashSuffix
	}
	return slug + "-" + hashSuffix
}

// BuildOwnerReferences returns a single controller OwnerReference pointing to
// the owning NetworkAccessRequest with BlockOwnerDeletion=false.
//
// In Kubernetes, garbage collection only deletes a dependent object once ALL
// of its ownerReferences are removed; setting only the NetworkAccessRequest
// owner ensures `kubectl delete nar` triggers immediate GC without requiring
// extra finalizer permissions, while the reconciler/Pod-watcher deletes child
// policies immediately upon source Pod termination, expiry, or revocation.
//
// Returns nil when nar is nil or has no UID yet (such as pre-create DryRunAll).
// Cluster-scoped backends (ClusterNetworkPolicy) MUST NOT attach namespaced
// ownerReferences.
func BuildOwnerReferences(nar *v1alpha1.NetworkAccessRequest) []metav1.OwnerReference {
	if nar == nil || nar.UID == "" || nar.Name == "" {
		return nil
	}
	return []metav1.OwnerReference{
		{
			APIVersion:         v1alpha1.GroupVersion.String(),
			Kind:               "NetworkAccessRequest",
			Name:               nar.Name,
			UID:                nar.UID,
			Controller:         ptr.To(true),
			BlockOwnerDeletion: ptr.To(false),
		},
	}
}

// ValidateNamespace verifies ns is a valid, untrimmed-free Kubernetes DNS-1123 label.
func ValidateNamespace(ns string) error {
	if ns == "" || ns != strings.TrimSpace(ns) {
		return fmt.Errorf("namespace %q must be a non-empty DNS-1123 label without whitespace", ns)
	}
	if errs := k8svalidation.IsDNS1123Label(ns); len(errs) > 0 {
		return fmt.Errorf("namespace %q is not a valid DNS-1123 label: %s", ns, strings.Join(errs, "; "))
	}
	return nil
}

// ValidatePodID verifies podID is a non-empty, whitespace-free valid Kubernetes label value.
func ValidatePodID(podID string) error {
	if podID == "" || podID != strings.TrimSpace(podID) {
		return fmt.Errorf("sourcePod.podID %q must be non-empty without whitespace", podID)
	}
	if errs := k8svalidation.IsValidLabelValue(podID); len(errs) > 0 {
		return fmt.Errorf("sourcePod.podID %q is not a valid label value: %s", podID, strings.Join(errs, "; "))
	}
	return nil
}

// ValidateFQDNSyntax validates a single FQDN hostname (exact multi-label
// DNS-1123 hostname or single leading wildcard *.domain.tld with >= 2 base
// labels), returning the lowercased canonical hostname. Rejects URLs, ports,
// paths, whitespace, trailing/double dots, non-ASCII / IDN homoglyphs, control
// characters, and punycode xn-- labels.
func ValidateFQDNSyntax(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("hostname must be non-empty")
	}
	if len(raw) > maxHostnameLen {
		return "", fmt.Errorf("hostname %q exceeds maximum length of %d", raw, maxHostnameLen)
	}

	for i := range len(raw) {
		ch := raw[i]
		isValidChar := (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '.' || ch == '*'
		if !isValidChar {
			return "", fmt.Errorf("hostname %q contains forbidden character", raw)
		}
	}

	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, ".") || strings.HasSuffix(lower, ".") || strings.Contains(lower, "..") {
		return "", fmt.Errorf("hostname %q must not have leading, trailing, or consecutive dots", raw)
	}

	base := lower
	if strings.Contains(lower, "*") {
		if !strings.HasPrefix(lower, "*.") {
			return "", fmt.Errorf("hostname %q may only use a single leading '*.' wildcard", raw)
		}
		base = lower[2:]
		if strings.Contains(base, "*") {
			return "", fmt.Errorf("hostname %q may only contain a single leading '*.' wildcard", raw)
		}
	}

	parts := strings.Split(base, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("hostname %q must contain at least 2 DNS labels", raw)
	}
	for _, label := range parts {
		if len(label) < 1 || len(label) > maxDNS1123Label {
			return "", fmt.Errorf("hostname %q contains invalid DNS label length", raw)
		}
		if strings.HasPrefix(label, "xn--") {
			return "", fmt.Errorf("hostname %q uses disallowed IDN/punycode label", raw)
		}
		if !isASCIIAlnum(label[0]) || !isASCIIAlnum(label[len(label)-1]) {
			return "", fmt.Errorf("hostname %q label %q must start and end with alphanumeric ASCII", raw, label)
		}
		for i := range len(label) {
			ch := label[i]
			if !isASCIIAlnum(ch) && ch != '-' {
				return "", fmt.Errorf("hostname %q label %q contains invalid character", raw, label)
			}
		}
	}
	return lower, nil
}

func isASCIIAlnum(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
}

// ValidateLabelSelector validates a Kubernetes LabelSelector with upstream
// metav1/validation and metav1.LabelSelectorAsSelector, and rejects reserved
// Cilium / Kubernetes synthetic identity label keys (io.cilium.*,
// io.kubernetes.pod.*, or any key containing ':') to prevent label smuggling.
func ValidateLabelSelector(ls *metav1.LabelSelector, fldPath *field.Path) (k8slabels.Selector, error) {
	if ls == nil {
		return nil, fmt.Errorf("%s: selector must not be nil", fldPath.String())
	}
	if errs := metav1validation.ValidateLabelSelector(ls, metav1validation.LabelSelectorValidationOptions{}, fldPath); len(errs) > 0 {
		return nil, fmt.Errorf("%s: %s", fldPath.String(), errs.ToAggregate().Error())
	}
	for k := range ls.MatchLabels {
		if err := validateSelectorKey(k); err != nil {
			return nil, fmt.Errorf("%s.matchLabels[%q]: %w", fldPath.String(), k, err)
		}
	}
	for i, req := range ls.MatchExpressions {
		if err := validateSelectorKey(req.Key); err != nil {
			return nil, fmt.Errorf("%s.matchExpressions[%d].key %q: %w", fldPath.String(), i, req.Key, err)
		}
	}
	sel, err := metav1.LabelSelectorAsSelector(ls)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fldPath.String(), err)
	}
	return sel, nil
}

func validateSelectorKey(key string) error {
	lower := strings.ToLower(key)
	if strings.Contains(key, ":") {
		return errors.New("label key must not contain ':'")
	}
	if strings.HasPrefix(lower, "io.cilium.") || strings.HasPrefix(lower, "io.kubernetes.pod.") {
		return errors.New("reserved Cilium/Kubernetes synthetic identity label key is forbidden")
	}
	return nil
}

// validateRenderInput enforces fail-closed preconditions shared across all
// policy backends before rendering.
func validateRenderInput(nar *v1alpha1.NetworkAccessRequest) error {
	if nar == nil {
		return errors.New("network access request must not be nil")
	}
	if err := ValidateNamespace(nar.Namespace); err != nil {
		return err
	}
	if nar.Name == "" || nar.Name != strings.TrimSpace(nar.Name) {
		return errors.New("network access request name must be non-empty without whitespace")
	}
	if err := ValidatePodID(nar.Spec.SourcePod.PodID); err != nil {
		return err
	}
	if len(nar.Spec.Ports) == 0 {
		return errors.New("at least one destination port is required")
	}
	for i, p := range nar.Spec.Ports {
		if p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("ports[%d].port %d must be between 1 and 65535", i, p.Port)
		}
		if p.Protocol != v1alpha1.ProtocolTCP && p.Protocol != v1alpha1.ProtocolUDP {
			return fmt.Errorf("ports[%d].protocol %q must be TCP or UDP", i, p.Protocol)
		}
	}

	destType := nar.Spec.Destination.Type()
	switch destType {
	case v1alpha1.DestinationTypeFQDN:
		if len(nar.Spec.Destination.FQDN.Hostnames) == 0 {
			return errors.New("destination.fqdn.hostnames must be non-empty")
		}
		for i, h := range nar.Spec.Destination.FQDN.Hostnames {
			if _, err := ValidateFQDNSyntax(h); err != nil {
				return fmt.Errorf("destination.fqdn.hostnames[%d]: %w", i, err)
			}
		}
	case v1alpha1.DestinationTypeCIDR:
		if len(nar.Spec.Destination.CIDR.Prefixes) == 0 {
			return errors.New("destination.cidr.prefixes must be non-empty")
		}
		for i, raw := range nar.Spec.Destination.CIDR.Prefixes {
			if _, err := canonicalCIDR(raw); err != nil {
				return fmt.Errorf("destination.cidr.prefixes[%d]: %w", i, err)
			}
		}
	case v1alpha1.DestinationTypePod:
		if len(nar.Spec.Destination.Pod.Targets) == 0 {
			return errors.New("destination.pod.targets must be non-empty")
		}
		basePath := field.NewPath("destination", "pod", "targets")
		for i := range nar.Spec.Destination.Pod.Targets {
			target := &nar.Spec.Destination.Pod.Targets[i]
			if _, err := ValidateLabelSelector(&target.PodSelector, basePath.Index(i).Child("podSelector")); err != nil {
				return err
			}
			if _, err := ValidateLabelSelector(&target.NamespaceSelector, basePath.Index(i).Child("namespaceSelector")); err != nil {
				return err
			}
		}
	default:
		return errors.New("destination must specify exactly one of fqdn, cidr, or pod")
	}

	return nil
}

func canonicalCIDR(raw string) (netip.Prefix, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", raw)
	}
	pfx, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	if pfx != pfx.Masked() {
		return netip.Prefix{}, fmt.Errorf("CIDR %q must be canonical masked prefix (use %s)", raw, pfx.Masked())
	}
	return pfx, nil
}

func dedupPorts(ports []v1alpha1.PortSpec) []v1alpha1.PortSpec {
	out := make([]v1alpha1.PortSpec, 0, len(ports))
	seen := make(map[v1alpha1.PortSpec]struct{}, len(ports))
	for _, p := range ports {
		if _, exists := seen[p]; exists {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func dedupNormalizedHostnames(hosts []string) ([]string, error) {
	out := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for i, raw := range hosts {
		h, err := ValidateFQDNSyntax(raw)
		if err != nil {
			return nil, fmt.Errorf("destination.fqdn.hostnames[%d]: %w", i, err)
		}
		if _, exists := seen[h]; exists {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out, nil
}

func dedupCanonicalCIDRs(prefixes []string) ([]string, error) {
	out := make([]string, 0, len(prefixes))
	seen := make(map[netip.Prefix]struct{}, len(prefixes))
	for i, raw := range prefixes {
		pfx, err := canonicalCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("destination.cidr.prefixes[%d]: %w", i, err)
		}
		if _, exists := seen[pfx]; exists {
			continue
		}
		seen[pfx] = struct{}{}
		out = append(out, pfx.String())
	}
	return out, nil
}

func sortedBlockedTargetNamespaces(cfg *config.Config) []string {
	blocked := cfg.EffectiveBlockedTargetNamespaces()
	slices.Sort(blocked)
	return blocked
}

// hardenedNamespaceSelector enforces data-plane exclusion of blocked target
// namespaces across all backends to eliminate TOCTOU label-mutation gaps:
//   - Fails closed if MatchLabels["kubernetes.io/metadata.name"] pins a blocked namespace.
//   - Whenever MatchLabels["kubernetes.io/metadata.name"] does not already pin a
//     single unblocked namespace, appends a NotIn MatchExpression excluding
//     sorted cfg.EffectiveBlockedTargetNamespaces().
func hardenedNamespaceSelector(cfg *config.Config, nsSel metav1.LabelSelector) (metav1.LabelSelector, error) {
	out := *nsSel.DeepCopy()
	blocked := sortedBlockedTargetNamespaces(cfg)

	if pinned, ok := out.MatchLabels[k8sMetadataNameKey]; ok {
		if slices.Contains(blocked, pinned) {
			return metav1.LabelSelector{}, fmt.Errorf("namespaceSelector targets blocked namespace %q", pinned)
		}
		return out, nil
	}

	if len(blocked) > 0 {
		out.MatchExpressions = append(out.MatchExpressions, metav1.LabelSelectorRequirement{
			Key:      k8sMetadataNameKey,
			Operator: metav1.LabelSelectorOpNotIn,
			Values:   slices.Clone(blocked),
		})
	}
	return out, nil
}
