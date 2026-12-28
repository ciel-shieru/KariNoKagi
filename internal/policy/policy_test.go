package policy

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	ciliumio "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	ciliumapi "github.com/cilium/cilium/pkg/policy/api"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	k8svalidation "k8s.io/apimachinery/pkg/util/validation"
	cnpv1alpha2 "sigs.k8s.io/network-policy-api/apis/v1alpha2"
	cnpv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
)

func newTestConfig(kind config.NetworkPolicyKind) *config.Config {
	cfg := config.DefaultConfig()
	cfg.NetworkPolicyKind = kind
	cfg.AuthorizedSubjectsRaw = []string{"agents:default"}
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	return cfg
}

func newTestNAR(dest v1alpha1.DestinationSpec, ports []v1alpha1.PortSpec) *v1alpha1.NetworkAccessRequest {
	return &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nar-01jxyz1234567890",
			Namespace: "agent-ns",
			UID:       types.UID("11111111-2222-3333-4444-555555555555"),
		},
		Spec: v1alpha1.NetworkAccessRequestSpec{
			SourcePod: v1alpha1.SourcePodRef{
				Name:           "agent-pod-0",
				UID:            types.UID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
				PodID:          "f47ac10b-58cc-4372-a567-0e02b2c3d479",
				ServiceAccount: "default",
				SessionID:      "sess-1",
			},
			ValidityMode:    v1alpha1.ValidityModeTTL,
			Justification:   "fetch upstream documentation",
			DestinationType: dest.Type(),
			Destination:     dest,
			Ports:           ports,
		},
	}
}

func TestAddToScheme(t *testing.T) {
	if err := AddToScheme(nil); err == nil {
		t.Fatal("expected error for nil scheme")
	}

	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatalf("AddToScheme() unexpected error: %v", err)
	}

	mustRecognize := []runtime.Object{
		&corev1.Pod{},
		&corev1.Namespace{},
		&networkingv1.NetworkPolicy{},
		&ciliumv2.CiliumNetworkPolicy{},
		&cnpv1beta1.ClusterNetworkPolicy{},
		&cnpv1alpha2.ClusterNetworkPolicy{},
		&v1alpha1.NetworkAccessRequest{},
	}
	for _, obj := range mustRecognize {
		gvks, _, err := s.ObjectKinds(obj)
		if err != nil || len(gvks) == 0 {
			t.Errorf("scheme does not recognize %T: gvks=%v err=%v", obj, gvks, err)
		}
	}
}

func TestNewBackend(t *testing.T) {
	if _, err := NewBackend(nil); err == nil {
		t.Fatal("expected error for nil config")
	}

	tests := []struct {
		name      string
		mutate    func(*config.Config)
		wantErr   bool
		wantKind  v1alpha1.PolicyKind
		wantFQDN  bool
		wantScope bool
	}{
		{
			name:      "kubernetes",
			mutate:    func(c *config.Config) { c.NetworkPolicyKind = config.PolicyKindKubernetes },
			wantKind:  v1alpha1.PolicyKindKubernetes,
			wantFQDN:  false,
			wantScope: true,
		},
		{
			name:      "cilium wildcard",
			mutate:    func(c *config.Config) { c.NetworkPolicyKind = config.PolicyKindCilium; c.CiliumDNSRuleMode = config.CiliumDNSRuleWildcard },
			wantKind:  v1alpha1.PolicyKindCilium,
			wantFQDN:  true,
			wantScope: true,
		},
		{
			name:      "cilium strict",
			mutate:    func(c *config.Config) { c.NetworkPolicyKind = config.PolicyKindCilium; c.CiliumDNSRuleMode = config.CiliumDNSRuleStrict },
			wantKind:  v1alpha1.PolicyKindCilium,
			wantFQDN:  true,
			wantScope: true,
		},
		{
			name:      "kube-network-policies v1beta1",
			mutate:    func(c *config.Config) { c.NetworkPolicyKind = config.PolicyKindKubeNetworkPolicies; c.CNPAPIVersion = config.CNPAPIVersionV1Beta1 },
			wantKind:  v1alpha1.PolicyKindKubeNetworkPolicies,
			wantFQDN:  true,
			wantScope: false,
		},
		{
			name:      "kube-network-policies v1alpha2",
			mutate:    func(c *config.Config) { c.NetworkPolicyKind = config.PolicyKindKubeNetworkPolicies; c.CNPAPIVersion = config.CNPAPIVersionV1Alpha2 },
			wantKind:  v1alpha1.PolicyKindKubeNetworkPolicies,
			wantFQDN:  true,
			wantScope: false,
		},
		{
			name:    "unknown backend",
			mutate:  func(c *config.Config) { c.NetworkPolicyKind = "calico" },
			wantErr: true,
		},
		{
			name:    "invalid cilium dns mode",
			mutate:  func(c *config.Config) { c.NetworkPolicyKind = config.PolicyKindCilium; c.CiliumDNSRuleMode = "bogus" },
			wantErr: true,
		},
		{
			name:    "invalid cnp api version",
			mutate:  func(c *config.Config) { c.NetworkPolicyKind = config.PolicyKindKubeNetworkPolicies; c.CNPAPIVersion = "v99" },
			wantErr: true,
		},
		{
			name:    "invalid cnp tier",
			mutate:  func(c *config.Config) { c.NetworkPolicyKind = config.PolicyKindKubeNetworkPolicies; c.CNPTier = "Invalid" },
			wantErr: true,
		},
		{
			name:    "invalid cnp priority",
			mutate:  func(c *config.Config) { c.NetworkPolicyKind = config.PolicyKindKubeNetworkPolicies; c.CNPPriority = 1001 },
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newTestConfig(config.PolicyKindCilium)
			tc.mutate(cfg)
			b, err := NewBackend(cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if b.Kind() != tc.wantKind {
				t.Errorf("Kind() = %q, want %q", b.Kind(), tc.wantKind)
			}
			if b.SupportsFQDN() != tc.wantFQDN {
				t.Errorf("SupportsFQDN() = %v, want %v", b.SupportsFQDN(), tc.wantFQDN)
			}
			if b.Namespaced() != tc.wantScope {
				t.Errorf("Namespaced() = %v, want %v", b.Namespaced(), tc.wantScope)
			}
		})
	}
}

func TestPolicyName(t *testing.T) {
	narA := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "nar-01jxyz", Namespace: "ns-a"},
	}
	narB := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "nar-01jxyz", Namespace: "ns-b"},
	}
	narLong := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nar-" + strings.Repeat("abcdefghij", 20),
			Namespace: "agent-namespace",
		},
	}
	narSpecial := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "NAR_Upper.Case---", Namespace: "ns-a"},
	}

	nameA1 := PolicyName(narA)
	nameA2 := PolicyName(narA)
	if nameA1 != nameA2 {
		t.Fatalf("PolicyName is not deterministic: %q != %q", nameA1, nameA2)
	}

	nameB := PolicyName(narB)
	if nameA1 == nameB {
		t.Fatalf("PolicyName collided across namespaces: %q == %q", nameA1, nameB)
	}

	// Verify widened 64-bit (16 hex char) hash suffix.
	parts := strings.Split(nameA1, "-")
	if len(parts[len(parts)-1]) != 16 {
		t.Errorf("expected 16-hex-char hash suffix in %q, got %q", nameA1, parts[len(parts)-1])
	}

	for _, name := range []string{nameA1, nameB, PolicyName(narLong), PolicyName(narSpecial), PolicyName(nil)} {
		if len(name) == 0 || len(name) > 63 {
			t.Errorf("PolicyName %q length %d out of 1..63", name, len(name))
		}
		if errs := k8svalidation.IsDNS1123Label(name); len(errs) > 0 {
			t.Errorf("PolicyName %q is not a valid DNS-1123 label: %v", name, errs)
		}
		if !strings.HasPrefix(name, "karinokagi-") {
			t.Errorf("PolicyName %q missing karinokagi- prefix", name)
		}
	}
}

func TestPolicyLabelsAndOwnerReferences(t *testing.T) {
	cfg := newTestConfig(config.PolicyKindKubernetes)
	cfg.DomainPrefix = "custom.example.org"

	nar := newTestNAR(v1alpha1.DestinationSpec{
		CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}},
	}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})
	nar.Name = "nar-" + strings.Repeat("x", 80)

	lbls := PolicyLabels(cfg, nar)
	if lbls[config.ManagedByLabelKey] != config.ManagedByLabelValue {
		t.Errorf("managed-by label = %q, want %q", lbls[config.ManagedByLabelKey], config.ManagedByLabelValue)
	}
	if lbls["custom.example.org/request-uid"] != string(nar.UID) {
		t.Errorf("request-uid = %q, want %q", lbls["custom.example.org/request-uid"], nar.UID)
	}
	if lbls["custom.example.org/source-pod-uid"] != string(nar.Spec.SourcePod.UID) {
		t.Errorf("source-pod-uid = %q, want %q", lbls["custom.example.org/source-pod-uid"], nar.Spec.SourcePod.UID)
	}
	reqNameLbl := lbls["custom.example.org/request-name"]
	if reqNameLbl == "" {
		t.Fatal("request-name label is empty")
	}
	if errs := k8svalidation.IsValidLabelValue(reqNameLbl); len(errs) > 0 {
		t.Errorf("request-name label %q invalid: %v", reqNameLbl, errs)
	}

	refs := BuildOwnerReferences(nar)
	if len(refs) != 1 {
		t.Fatalf("len(BuildOwnerReferences) = %d, want 1", len(refs))
	}
	ref := refs[0]
	if ref.APIVersion != v1alpha1.GroupVersion.String() || ref.Kind != "NetworkAccessRequest" {
		t.Errorf("unexpected OwnerReference GVK: %+v", ref)
	}
	if ref.Name != nar.Name || ref.UID != nar.UID {
		t.Errorf("unexpected OwnerReference target: %+v", ref)
	}
	if ref.Controller == nil || !*ref.Controller {
		t.Errorf("OwnerReference.Controller = %v, want true", ref.Controller)
	}
	if ref.BlockOwnerDeletion == nil || *ref.BlockOwnerDeletion {
		t.Errorf("OwnerReference.BlockOwnerDeletion = %v, want false", ref.BlockOwnerDeletion)
	}

	// Pre-create candidate NAR without UID must omit OwnerReferences so DryRunAll succeeds.
	noUID := nar.DeepCopy()
	noUID.UID = ""
	if got := BuildOwnerReferences(noUID); len(got) != 0 {
		t.Errorf("expected nil OwnerReferences for NAR without UID, got %+v", got)
	}
	if got := BuildOwnerReferences(nil); len(got) != 0 {
		t.Errorf("expected nil OwnerReferences for nil NAR, got %+v", got)
	}
}

func TestKubernetesBackendRender(t *testing.T) {
	cfg := newTestConfig(config.PolicyKindKubernetes)
	b, err := NewBackend(cfg)
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}

	t.Run("rejects FQDN destination", func(t *testing.T) {
		nar := newTestNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.github.com"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})
		_, err := b.Render(nar)
		if !errors.Is(err, ErrFQDNNotSupported) {
			t.Fatalf("expected ErrFQDNNotSupported, got %v", err)
		}
	})

	t.Run("renders CIDR destination and deduplicates", func(t *testing.T) {
		nar := newTestNAR(v1alpha1.DestinationSpec{
			CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32", "1.1.1.1/32", "2606:4700:4700::1111/128"}},
		}, []v1alpha1.PortSpec{
			{Port: 443, Protocol: v1alpha1.ProtocolTCP},
			{Port: 443, Protocol: v1alpha1.ProtocolTCP},
			{Port: 53, Protocol: v1alpha1.ProtocolUDP},
		})
		obj, err := b.Render(nar)
		if err != nil {
			t.Fatalf("Render() error: %v", err)
		}
		np, ok := obj.(*networkingv1.NetworkPolicy)
		if !ok {
			t.Fatalf("expected *networkingv1.NetworkPolicy, got %T", obj)
		}
		if np.Namespace != nar.Namespace || np.Name != PolicyName(nar) {
			t.Errorf("unexpected meta: %s/%s", np.Namespace, np.Name)
		}
		if len(np.OwnerReferences) != 1 || *np.OwnerReferences[0].BlockOwnerDeletion {
			t.Errorf("unexpected ownerReferences: %+v", np.OwnerReferences)
		}
		podIDKey := cfg.LabelKey(config.LabelPodIDSuffix)
		if np.Spec.PodSelector.MatchLabels[podIDKey] != nar.Spec.SourcePod.PodID {
			t.Errorf("PodSelector = %+v, want %s=%s", np.Spec.PodSelector, podIDKey, nar.Spec.SourcePod.PodID)
		}
		if len(np.Spec.PolicyTypes) != 1 || np.Spec.PolicyTypes[0] != networkingv1.PolicyTypeEgress {
			t.Errorf("PolicyTypes = %v, want [Egress]", np.Spec.PolicyTypes)
		}
		if len(np.Spec.Egress) != 1 {
			t.Fatalf("len(Egress) = %d, want 1", len(np.Spec.Egress))
		}
		egress := np.Spec.Egress[0]
		if len(egress.To) != 2 || egress.To[0].IPBlock == nil || egress.To[0].IPBlock.CIDR != "1.1.1.1/32" ||
			egress.To[1].IPBlock == nil || egress.To[1].IPBlock.CIDR != "2606:4700:4700::1111/128" {
			t.Errorf("unexpected Egress.To: %+v", egress.To)
		}
		if len(egress.Ports) != 2 ||
			*egress.Ports[0].Protocol != corev1.ProtocolTCP || *egress.Ports[0].Port != intstr.FromInt32(443) ||
			*egress.Ports[1].Protocol != corev1.ProtocolUDP || *egress.Ports[1].Port != intstr.FromInt32(53) {
			t.Errorf("unexpected Egress.Ports: %+v", egress.Ports)
		}

		ref := b.ChildPolicyRef(nar)
		if ref.APIVersion != "networking.k8s.io/v1" || ref.Kind != "NetworkPolicy" || ref.Namespace != nar.Namespace || ref.Name != np.Name {
			t.Errorf("unexpected ChildPolicyRef: %+v", ref)
		}
		if _, ok := b.EmptyObject().(*networkingv1.NetworkPolicy); !ok {
			t.Errorf("EmptyObject() unexpected type %T", b.EmptyObject())
		}
		if _, ok := b.EmptyList().(*networkingv1.NetworkPolicyList); !ok {
			t.Errorf("EmptyList() unexpected type %T", b.EmptyList())
		}
	})

	t.Run("renders Pod destination with data-plane blocked-namespace hardening", func(t *testing.T) {
		// Pinned unblocked namespace needs no extra NotIn.
		narPinned := newTestNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "postgres"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "db"}},
					},
				},
			},
		}, []v1alpha1.PortSpec{{Port: 5432, Protocol: v1alpha1.ProtocolTCP}})
		obj, err := b.Render(narPinned)
		if err != nil {
			t.Fatalf("Render() error: %v", err)
		}
		np := obj.(*networkingv1.NetworkPolicy)
		peer := np.Spec.Egress[0].To[0]
		if peer.PodSelector == nil || peer.PodSelector.MatchLabels["app"] != "postgres" {
			t.Errorf("unexpected PodSelector: %+v", peer.PodSelector)
		}
		if peer.NamespaceSelector == nil || peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "db" || len(peer.NamespaceSelector.MatchExpressions) != 0 {
			t.Errorf("unexpected pinned NamespaceSelector: %+v", peer.NamespaceSelector)
		}

		// Non-pinned namespaceSelector MUST receive NotIn exclusion for sorted blocked namespaces.
		narNonPinned := newTestNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "postgres"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
					},
				},
			},
		}, []v1alpha1.PortSpec{{Port: 5432, Protocol: v1alpha1.ProtocolTCP}})
		obj2, err := b.Render(narNonPinned)
		if err != nil {
			t.Fatalf("Render(non-pinned) error: %v", err)
		}
		np2 := obj2.(*networkingv1.NetworkPolicy)
		exprs := np2.Spec.Egress[0].To[0].NamespaceSelector.MatchExpressions
		if len(exprs) != 1 || exprs[0].Key != k8sMetadataNameKey || exprs[0].Operator != metav1.LabelSelectorOpNotIn ||
			!slices.Equal(exprs[0].Values, []string{"karinokagi", "kube-system"}) {
			t.Errorf("expected NotIn blocked namespaces exclusion, got %+v", exprs)
		}

		// Direct render pinning a blocked namespace MUST fail closed.
		narBlocked := newTestNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}},
					},
				},
			},
		}, []v1alpha1.PortSpec{{Port: 53, Protocol: v1alpha1.ProtocolUDP}})
		if _, err := b.Render(narBlocked); err == nil {
			t.Fatal("expected direct Render pinning kube-system to fail closed")
		}
	})

	t.Run("rejects non-canonical CIDR", func(t *testing.T) {
		nar := newTestNAR(v1alpha1.DestinationSpec{
			CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"198.51.100.5/24"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})
		if _, err := b.Render(nar); err == nil {
			t.Fatal("expected error for non-canonical CIDR")
		}
	})
}

func TestCiliumBackendRender(t *testing.T) {
	t.Run("FQDN wildcard DNS mode", func(t *testing.T) {
		cfg := newTestConfig(config.PolicyKindCilium)
		cfg.CiliumDNSRuleMode = config.CiliumDNSRuleWildcard
		b, err := NewBackend(cfg)
		if err != nil {
			t.Fatalf("NewBackend: %v", err)
		}

		nar := newTestNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"API.GitHub.COM", "api.github.com", "*.arxiv.org"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})

		obj, err := b.Render(nar)
		if err != nil {
			t.Fatalf("Render() error: %v", err)
		}
		cnp, ok := obj.(*ciliumv2.CiliumNetworkPolicy)
		if !ok {
			t.Fatalf("expected *ciliumv2.CiliumNetworkPolicy, got %T", obj)
		}
		if cnp.Namespace != nar.Namespace || cnp.Name != PolicyName(nar) {
			t.Errorf("unexpected meta: %s/%s", cnp.Namespace, cnp.Name)
		}
		if len(cnp.OwnerReferences) != 1 || *cnp.OwnerReferences[0].BlockOwnerDeletion {
			t.Errorf("unexpected ownerReferences: %+v", cnp.OwnerReferences)
		}
		if cnp.Spec == nil {
			t.Fatal("cnp.Spec is nil")
		}
		if cnp.Spec.EnableDefaultDeny.Ingress != nil {
			t.Errorf("cnp.Spec.EnableDefaultDeny.Ingress should not be mutated by Sanitize, got %v", *cnp.Spec.EnableDefaultDeny.Ingress)
		}

		// Explicit k8s: label-source scoping on EndpointSelector.
		k8sPodIDKey := labels.LabelSourceK8sKeyPrefix + cfg.LabelKey(config.LabelPodIDSuffix)
		if cnp.Spec.EndpointSelector.MatchLabels[k8sPodIDKey] != nar.Spec.SourcePod.PodID {
			t.Errorf("EndpointSelector = %+v, want %s=%s", cnp.Spec.EndpointSelector, k8sPodIDKey, nar.Spec.SourcePod.PodID)
		}

		if len(cnp.Spec.Egress) != 2 {
			t.Fatalf("len(Egress) = %d, want 2 (FQDN + companion DNS)", len(cnp.Spec.Egress))
		}
		fqdnRule := cnp.Spec.Egress[0]
		// Case-folded duplicate api.github.com must be deduplicated.
		if len(fqdnRule.ToFQDNs) != 2 {
			t.Fatalf("len(ToFQDNs) = %d, want 2", len(fqdnRule.ToFQDNs))
		}
		if fqdnRule.ToFQDNs[0].MatchName != "api.github.com" || fqdnRule.ToFQDNs[0].MatchPattern != "" {
			t.Errorf("ToFQDNs[0] = %+v, want MatchName=api.github.com", fqdnRule.ToFQDNs[0])
		}
		if fqdnRule.ToFQDNs[1].MatchPattern != "*.arxiv.org" || fqdnRule.ToFQDNs[1].MatchName != "" {
			t.Errorf("ToFQDNs[1] = %+v, want MatchPattern=*.arxiv.org", fqdnRule.ToFQDNs[1])
		}
		if len(fqdnRule.ToPorts) != 1 || len(fqdnRule.ToPorts[0].Ports) != 1 ||
			fqdnRule.ToPorts[0].Ports[0].Port != "443" || fqdnRule.ToPorts[0].Ports[0].Protocol != ciliumapi.ProtoTCP {
			t.Errorf("unexpected ToPorts on FQDN rule: %+v", fqdnRule.ToPorts)
		}

		dnsRule := cnp.Spec.Egress[1]
		if len(dnsRule.ToEndpoints) != 1 {
			t.Fatalf("len(dnsRule.ToEndpoints) = %d, want 1", len(dnsRule.ToEndpoints))
		}
		dnsES := dnsRule.ToEndpoints[0]
		nsKey := labels.LabelSourceK8sKeyPrefix + ciliumio.PodNamespaceLabel
		if dnsES.MatchLabels[nsKey] != "kube-system" {
			t.Errorf("dns ToEndpoints namespace label %s = %q, want kube-system", nsKey, dnsES.MatchLabels[nsKey])
		}
		if len(dnsES.MatchExpressions) != 1 || dnsES.MatchExpressions[0].Key != labels.LabelSourceK8sKeyPrefix+"k8s-app" {
			t.Errorf("unexpected dns ToEndpoints MatchExpressions (must use k8s:k8s-app): %+v", dnsES.MatchExpressions)
		}
		if len(dnsRule.ToPorts) != 1 || len(dnsRule.ToPorts[0].Ports) != 1 ||
			dnsRule.ToPorts[0].Ports[0].Port != "53" || dnsRule.ToPorts[0].Ports[0].Protocol != ciliumapi.ProtoAny {
			t.Errorf("unexpected dns ToPorts: %+v", dnsRule.ToPorts)
		}
		if dnsRule.ToPorts[0].Rules == nil || len(dnsRule.ToPorts[0].Rules.DNS) != 1 ||
			dnsRule.ToPorts[0].Rules.DNS[0].MatchPattern != "*" {
			t.Errorf("expected wildcard DNS rule, got %+v", dnsRule.ToPorts[0].Rules)
		}

		// Verify upstream Cilium Sanitize and Parse pass cleanly on a DeepCopy.
		if err := cnp.Spec.DeepCopy().Sanitize(); err != nil {
			t.Fatalf("upstream Cilium Sanitize() failed: %v", err)
		}
		if _, err := cnp.DeepCopy().Parse(slog.Default(), "default"); err != nil {
			t.Fatalf("upstream Cilium Parse() failed: %v", err)
		}

		ref := b.ChildPolicyRef(nar)
		if ref.APIVersion != "cilium.io/v2" || ref.Kind != "CiliumNetworkPolicy" || ref.Namespace != nar.Namespace {
			t.Errorf("unexpected ChildPolicyRef: %+v", ref)
		}
	})

	t.Run("FQDN strict DNS mode", func(t *testing.T) {
		cfg := newTestConfig(config.PolicyKindCilium)
		cfg.CiliumDNSRuleMode = config.CiliumDNSRuleStrict
		b, err := NewBackend(cfg)
		if err != nil {
			t.Fatalf("NewBackend: %v", err)
		}
		nar := newTestNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.github.com", "*.arxiv.org"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})

		obj, err := b.Render(nar)
		if err != nil {
			t.Fatalf("Render() error: %v", err)
		}
		cnp := obj.(*ciliumv2.CiliumNetworkPolicy)
		dnsRules := cnp.Spec.Egress[1].ToPorts[0].Rules.DNS
		if len(dnsRules) != 2 {
			t.Fatalf("len(strict DNS rules) = %d, want 2", len(dnsRules))
		}
		if dnsRules[0].MatchName != "api.github.com" || dnsRules[1].MatchPattern != "*.arxiv.org" {
			t.Errorf("unexpected strict DNS rules: %+v", dnsRules)
		}
		if err := cnp.Spec.DeepCopy().Sanitize(); err != nil {
			t.Fatalf("upstream Cilium Sanitize() failed: %v", err)
		}
	})

	t.Run("CIDR destination", func(t *testing.T) {
		cfg := newTestConfig(config.PolicyKindCilium)
		b, err := NewBackend(cfg)
		if err != nil {
			t.Fatalf("NewBackend: %v", err)
		}
		nar := newTestNAR(v1alpha1.DestinationSpec{
			CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"100.64.0.1/32"}},
		}, []v1alpha1.PortSpec{{Port: 8443, Protocol: v1alpha1.ProtocolTCP}})

		obj, err := b.Render(nar)
		if err != nil {
			t.Fatalf("Render() error: %v", err)
		}
		cnp := obj.(*ciliumv2.CiliumNetworkPolicy)
		if len(cnp.Spec.Egress) != 1 || len(cnp.Spec.Egress[0].ToCIDRSet) != 1 || cnp.Spec.Egress[0].ToCIDRSet[0].Cidr != "100.64.0.1/32" {
			t.Errorf("unexpected Cilium CIDR egress: %+v", cnp.Spec.Egress)
		}
		if err := cnp.Spec.DeepCopy().Sanitize(); err != nil {
			t.Fatalf("Sanitize() failed: %v", err)
		}
	})

	t.Run("Pod destination combines pod and namespace selectors with blocked-namespace exclusion", func(t *testing.T) {
		cfg := newTestConfig(config.PolicyKindCilium)
		b, err := NewBackend(cfg)
		if err != nil {
			t.Fatalf("NewBackend: %v", err)
		}
		// Pinned namespace + extra labels.
		nar := newTestNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{"app": "redis"},
							MatchExpressions: []metav1.LabelSelectorRequirement{
								{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"cache"}},
							},
						},
						NamespaceSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{
								"kubernetes.io/metadata.name": "cache-ns",
								"env":                         "prod",
							},
							MatchExpressions: []metav1.LabelSelectorRequirement{
								{Key: "team", Operator: metav1.LabelSelectorOpIn, Values: []string{"platform"}},
							},
						},
					},
				},
			},
		}, []v1alpha1.PortSpec{{Port: 6379, Protocol: v1alpha1.ProtocolTCP}})

		obj, err := b.Render(nar)
		if err != nil {
			t.Fatalf("Render() error: %v", err)
		}
		cnp := obj.(*ciliumv2.CiliumNetworkPolicy)
		if len(cnp.Spec.Egress) != 1 || len(cnp.Spec.Egress[0].ToEndpoints) != 1 {
			t.Fatalf("unexpected ToEndpoints: %+v", cnp.Spec.Egress)
		}
		es := cnp.Spec.Egress[0].ToEndpoints[0]
		if es.MatchLabels["k8s:app"] != "redis" {
			t.Errorf("expected k8s:app=redis, got %+v", es.MatchLabels)
		}
		if es.MatchLabels["k8s:"+ciliumio.PodNamespaceLabel] != "cache-ns" {
			t.Errorf("expected k8s:io.kubernetes.pod.namespace=cache-ns, got %+v", es.MatchLabels)
		}
		if es.MatchLabels["k8s:"+ciliumio.PodNamespaceMetaLabelsPrefix+"env"] != "prod" {
			t.Errorf("expected namespace meta label for env=prod, got %+v", es.MatchLabels)
		}
		if len(es.MatchExpressions) != 2 {
			t.Fatalf("expected 2 matchExpressions, got %+v", es.MatchExpressions)
		}
		if err := cnp.Spec.DeepCopy().Sanitize(); err != nil {
			t.Fatalf("Sanitize() failed: %v", err)
		}
		if _, err := cnp.DeepCopy().Parse(slog.Default(), "default"); err != nil {
			t.Fatalf("Parse() failed: %v", err)
		}

		// Non-pinned namespaceSelector gets k8s:io.kubernetes.pod.namespace NotIn blocked namespaces.
		narNonPinned := newTestNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "redis"}},
						NamespaceSelector: metav1.LabelSelector{},
					},
				},
			},
		}, []v1alpha1.PortSpec{{Port: 6379, Protocol: v1alpha1.ProtocolTCP}})
		obj2, err := b.Render(narNonPinned)
		if err != nil {
			t.Fatalf("Render(non-pinned) error: %v", err)
		}
		cnp2 := obj2.(*ciliumv2.CiliumNetworkPolicy)
		es2 := cnp2.Spec.Egress[0].ToEndpoints[0]
		wantKey := labels.LabelSourceK8sKeyPrefix + ciliumio.PodNamespaceLabel
		if len(es2.MatchExpressions) != 1 || es2.MatchExpressions[0].Key != wantKey ||
			es2.MatchExpressions[0].Operator != slim_metav1.LabelSelectorOpNotIn ||
			!slices.Equal(es2.MatchExpressions[0].Values, []string{"karinokagi", "kube-system"}) {
			t.Errorf("expected NotIn blocked namespaces on %s, got %+v", wantKey, es2.MatchExpressions)
		}
		if err := cnp2.Spec.DeepCopy().Sanitize(); err != nil {
			t.Fatalf("Sanitize(non-pinned) failed: %v", err)
		}
		if _, err := cnp2.DeepCopy().Parse(slog.Default(), "default"); err != nil {
			t.Fatalf("Parse(non-pinned) failed: %v", err)
		}
	})
}

func TestClusterNetworkPolicyBackendRender(t *testing.T) {
	versions := []struct {
		ver        config.CNPAPIVersion
		apiVersion string
	}{
		{config.CNPAPIVersionV1Beta1, "policy.networking.k8s.io/v1beta1"},
		{config.CNPAPIVersionV1Alpha2, "policy.networking.k8s.io/v1alpha2"},
	}

	for _, ver := range versions {
		t.Run(string(ver.ver), func(t *testing.T) {
			cfg := newTestConfig(config.PolicyKindKubeNetworkPolicies)
			cfg.CNPAPIVersion = ver.ver
			cfg.CNPTier = "Admin"
			cfg.CNPPriority = 42
			b, err := NewBackend(cfg)
			if err != nil {
				t.Fatalf("NewBackend: %v", err)
			}

			// Test FQDN with 30 distinct hostnames (verifying chunking <= 25 per peer).
			hosts := make([]string, 30)
			for i := range hosts {
				hosts[i] = fmt.Sprintf("host-%02d.example.com", i)
			}
			hosts[0] = "API.Example.COM"
			hosts[1] = "*.sub.example.com"

			narFQDN := newTestNAR(v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: hosts},
			}, []v1alpha1.PortSpec{
				{Port: 443, Protocol: v1alpha1.ProtocolTCP},
				{Port: 53, Protocol: v1alpha1.ProtocolUDP},
			})

			obj, err := b.Render(narFQDN)
			if err != nil {
				t.Fatalf("Render(FQDN) error: %v", err)
			}

			if obj.GetNamespace() != "" {
				t.Errorf("ClusterNetworkPolicy must be cluster-scoped, got namespace %q", obj.GetNamespace())
			}
			if len(obj.GetOwnerReferences()) != 0 {
				t.Errorf("ClusterNetworkPolicy must not have namespaced ownerReferences, got %+v", obj.GetOwnerReferences())
			}
			ref := b.ChildPolicyRef(narFQDN)
			if ref.APIVersion != ver.apiVersion || ref.Kind != "ClusterNetworkPolicy" || ref.Namespace != "" || ref.Name != obj.GetName() {
				t.Errorf("unexpected ChildPolicyRef: %+v", ref)
			}

			podIDKey := cfg.LabelKey(config.LabelPodIDSuffix)
			switch ver.ver {
			case config.CNPAPIVersionV1Beta1:
				cnp, ok := obj.(*cnpv1beta1.ClusterNetworkPolicy)
				if !ok {
					t.Fatalf("expected *v1beta1.ClusterNetworkPolicy, got %T", obj)
				}
				if cnp.Spec.Tier != cnpv1beta1.AdminTier || cnp.Spec.Priority != 42 {
					t.Errorf("unexpected tier/priority: %v/%d", cnp.Spec.Tier, cnp.Spec.Priority)
				}
				if cnp.Spec.Subject.Pods == nil ||
					cnp.Spec.Subject.Pods.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != narFQDN.Namespace ||
					cnp.Spec.Subject.Pods.PodSelector.MatchLabels[podIDKey] != narFQDN.Spec.SourcePod.PodID {
					t.Errorf("unexpected Subject.Pods: %+v", cnp.Spec.Subject.Pods)
				}
				if len(cnp.Spec.Egress) != 1 || cnp.Spec.Egress[0].Action != cnpv1beta1.ClusterNetworkPolicyRuleActionAccept {
					t.Fatalf("unexpected Egress: %+v", cnp.Spec.Egress)
				}
				if len(cnp.Spec.Egress[0].To) != 2 ||
					len(cnp.Spec.Egress[0].To[0].DomainNames) != 25 ||
					len(cnp.Spec.Egress[0].To[1].DomainNames) != 5 {
					t.Errorf("expected 2 chunked DomainNames peers (25+5), got %+v", cnp.Spec.Egress[0].To)
				}
				if cnp.Spec.Egress[0].To[0].DomainNames[0] != "api.example.com" || cnp.Spec.Egress[0].To[0].DomainNames[1] != "*.sub.example.com" {
					t.Errorf("unexpected DomainNames normalization: %+v", cnp.Spec.Egress[0].To[0].DomainNames[:2])
				}
				if len(cnp.Spec.Egress[0].Protocols) != 2 ||
					cnp.Spec.Egress[0].Protocols[0].TCP == nil || cnp.Spec.Egress[0].Protocols[0].TCP.DestinationPort.Number != 443 ||
					cnp.Spec.Egress[0].Protocols[1].UDP == nil || cnp.Spec.Egress[0].Protocols[1].UDP.DestinationPort.Number != 53 {
					t.Errorf("unexpected Protocols: %+v", cnp.Spec.Egress[0].Protocols)
				}
				if _, ok := b.EmptyObject().(*cnpv1beta1.ClusterNetworkPolicy); !ok {
					t.Errorf("EmptyObject unexpected type %T", b.EmptyObject())
				}
				if _, ok := b.EmptyList().(*cnpv1beta1.ClusterNetworkPolicyList); !ok {
					t.Errorf("EmptyList unexpected type %T", b.EmptyList())
				}

			case config.CNPAPIVersionV1Alpha2:
				cnp, ok := obj.(*cnpv1alpha2.ClusterNetworkPolicy)
				if !ok {
					t.Fatalf("expected *v1alpha2.ClusterNetworkPolicy, got %T", obj)
				}
				if cnp.Spec.Tier != cnpv1alpha2.AdminTier || cnp.Spec.Priority != 42 {
					t.Errorf("unexpected tier/priority: %v/%d", cnp.Spec.Tier, cnp.Spec.Priority)
				}
				if cnp.Spec.Subject.Pods == nil ||
					cnp.Spec.Subject.Pods.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != narFQDN.Namespace ||
					cnp.Spec.Subject.Pods.PodSelector.MatchLabels[podIDKey] != narFQDN.Spec.SourcePod.PodID {
					t.Errorf("unexpected Subject.Pods: %+v", cnp.Spec.Subject.Pods)
				}
				if len(cnp.Spec.Egress) != 1 || cnp.Spec.Egress[0].Action != cnpv1alpha2.ClusterNetworkPolicyRuleActionAccept {
					t.Fatalf("unexpected Egress: %+v", cnp.Spec.Egress)
				}
				if len(cnp.Spec.Egress[0].To) != 2 ||
					len(cnp.Spec.Egress[0].To[0].DomainNames) != 25 ||
					len(cnp.Spec.Egress[0].To[1].DomainNames) != 5 {
					t.Errorf("expected 2 chunked DomainNames peers (25+5), got %+v", cnp.Spec.Egress[0].To)
				}
				if _, ok := b.EmptyObject().(*cnpv1alpha2.ClusterNetworkPolicy); !ok {
					t.Errorf("EmptyObject unexpected type %T", b.EmptyObject())
				}
				if _, ok := b.EmptyList().(*cnpv1alpha2.ClusterNetworkPolicyList); !ok {
					t.Errorf("EmptyList unexpected type %T", b.EmptyList())
				}
			}

			// CIDR & Pod destinations (including non-pinned blocked-namespace NotIn) render cleanly.
			narCIDR := newTestNAR(v1alpha1.DestinationSpec{
				CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"100.64.0.1/32", "100.64.0.1/32"}},
			}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})
			cidrObj, err := b.Render(narCIDR)
			if err != nil {
				t.Fatalf("Render(CIDR) error: %v", err)
			}
			switch v := cidrObj.(type) {
			case *cnpv1beta1.ClusterNetworkPolicy:
				if len(v.Spec.Egress[0].To[0].Networks) != 1 {
					t.Errorf("expected deduplicated Networks, got %+v", v.Spec.Egress[0].To[0].Networks)
				}
			case *cnpv1alpha2.ClusterNetworkPolicy:
				if len(v.Spec.Egress[0].To[0].Networks) != 1 {
					t.Errorf("expected deduplicated Networks, got %+v", v.Spec.Egress[0].To[0].Networks)
				}
			}

			narPod := newTestNAR(v1alpha1.DestinationSpec{
				Pod: &v1alpha1.PodDestination{
					Targets: []v1alpha1.PodTarget{
						{
							PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
							NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tier": "backend"}},
						},
					},
				},
			}, []v1alpha1.PortSpec{{Port: 8080, Protocol: v1alpha1.ProtocolTCP}})
			podObj, err := b.Render(narPod)
			if err != nil {
				t.Fatalf("Render(Pod) error: %v", err)
			}
			switch v := podObj.(type) {
			case *cnpv1beta1.ClusterNetworkPolicy:
				exprs := v.Spec.Egress[0].To[0].Pods.NamespaceSelector.MatchExpressions
				if len(exprs) != 1 || exprs[0].Key != k8sMetadataNameKey || exprs[0].Operator != metav1.LabelSelectorOpNotIn ||
					!slices.Equal(exprs[0].Values, []string{"karinokagi", "kube-system"}) {
					t.Errorf("v1beta1 missing blocked-namespace NotIn: %+v", exprs)
				}
			case *cnpv1alpha2.ClusterNetworkPolicy:
				exprs := v.Spec.Egress[0].To[0].Pods.NamespaceSelector.MatchExpressions
				if len(exprs) != 1 || exprs[0].Key != k8sMetadataNameKey || exprs[0].Operator != metav1.LabelSelectorOpNotIn ||
					!slices.Equal(exprs[0].Values, []string{"karinokagi", "kube-system"}) {
					t.Errorf("v1alpha2 missing blocked-namespace NotIn: %+v", exprs)
				}
			}
		})
	}
}

func TestRenderSecurityHardeningAndIdempotency(t *testing.T) {
	backends := make([]Backend, 0, 4)
	for _, kind := range []config.NetworkPolicyKind{
		config.PolicyKindKubernetes,
		config.PolicyKindCilium,
		config.PolicyKindKubeNetworkPolicies,
	} {
		b, err := NewBackend(newTestConfig(kind))
		if err != nil {
			t.Fatalf("NewBackend(%s): %v", kind, err)
		}
		backends = append(backends, b)
	}
	cfgV1A2 := newTestConfig(config.PolicyKindKubeNetworkPolicies)
	cfgV1A2.CNPAPIVersion = config.CNPAPIVersionV1Alpha2
	bV1A2, err := NewBackend(cfgV1A2)
	if err != nil {
		t.Fatalf("NewBackend(v1alpha2): %v", err)
	}
	backends = append(backends, bV1A2)

	t.Run("rejects synthetic Cilium/K8s identity label keys across all backends", func(t *testing.T) {
		forbiddenTargets := []v1alpha1.PodTarget{
			{
				PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"io.kubernetes.pod.namespace": "kube-system"}},
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app"}},
			},
			{
				PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"io.cilium.k8s.policy.serviceaccount": "coredns"}},
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app"}},
			},
			{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
				NamespaceSelector: metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{
						{Key: "io.cilium.k8s.namespace.labels.env", Operator: metav1.LabelSelectorOpDoesNotExist},
					},
				},
			},
			{
				PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"k8s:app": "api"}},
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app"}},
			},
		}
		for _, target := range forbiddenTargets {
			nar := newTestNAR(v1alpha1.DestinationSpec{
				Pod: &v1alpha1.PodDestination{Targets: []v1alpha1.PodTarget{target}},
			}, []v1alpha1.PortSpec{{Port: 8080, Protocol: v1alpha1.ProtocolTCP}})
			for _, bk := range backends {
				if _, err := bk.Render(nar); err == nil {
					t.Errorf("backend %s unexpectedly allowed forbidden selector %+v", bk.Kind(), target)
				}
			}
		}
	})

	t.Run("rejects direct Render pinning blocked namespace across all backends", func(t *testing.T) {
		nar := newTestNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "karinokagi"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "karinokagi"}},
					},
				},
			},
		}, []v1alpha1.PortSpec{{Port: 8444, Protocol: v1alpha1.ProtocolTCP}})
		for _, bk := range backends {
			if _, err := bk.Render(nar); err == nil {
				t.Errorf("backend %s unexpectedly allowed blocked namespace karinokagi", bk.Kind())
			}
		}
	})

	t.Run("rejects invalid namespace, podID, and FQDN on direct Render", func(t *testing.T) {
		ciliumB, _ := NewBackend(newTestConfig(config.PolicyKindCilium))

		badFQDN := newTestNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"https://evil.example.com/path"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})
		if _, err := ciliumB.Render(badFQDN); err == nil {
			t.Error("expected direct Render to reject invalid FQDN")
		}

		badNS := newTestNAR(v1alpha1.DestinationSpec{
			CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})
		badNS.Namespace = "Bad_NS "
		if _, err := ciliumB.Render(badNS); err == nil {
			t.Error("expected direct Render to reject invalid Namespace")
		}

		badPodID := newTestNAR(v1alpha1.DestinationSpec{
			CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})
		badPodID.Spec.SourcePod.PodID = "bad pod id"
		if _, err := ciliumB.Render(badPodID); err == nil {
			t.Error("expected direct Render to reject invalid PodID")
		}
	})

	t.Run("idempotency across all backends", func(t *testing.T) {
		narCIDR := newTestNAR(v1alpha1.DestinationSpec{
			CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})
		for _, bk := range backends {
			o1, err := bk.Render(narCIDR)
			if err != nil {
				t.Fatalf("Render 1 (%s): %v", bk.Kind(), err)
			}
			o2, err := bk.Render(narCIDR)
			if err != nil {
				t.Fatalf("Render 2 (%s): %v", bk.Kind(), err)
			}
			if o1.GetName() != o2.GetName() || o1.GetNamespace() != o2.GetNamespace() {
				t.Errorf("non-deterministic render for %s: %v vs %v", bk.Kind(), o1.GetName(), o2.GetName())
			}
		}
	})
}
