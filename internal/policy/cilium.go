package policy

import (
	"fmt"
	"strconv"
	"strings"

	ciliumio "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	ciliumapi "github.com/cilium/cilium/pkg/policy/api"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
)

type ciliumBackend struct {
	cfg *config.Config
}

func (b *ciliumBackend) Kind() v1alpha1.PolicyKind { return v1alpha1.PolicyKindCilium }
func (b *ciliumBackend) SupportsFQDN() bool        { return true }
func (b *ciliumBackend) Namespaced() bool          { return true }
func (b *ciliumBackend) EmptyObject() client.Object {
	return &ciliumv2.CiliumNetworkPolicy{}
}
func (b *ciliumBackend) EmptyList() client.ObjectList {
	return &ciliumv2.CiliumNetworkPolicyList{}
}

func (b *ciliumBackend) ChildPolicyRef(nar *v1alpha1.NetworkAccessRequest) v1alpha1.ChildPolicyRef {
	var ns string
	if nar != nil {
		ns = nar.Namespace
	}
	return v1alpha1.ChildPolicyRef{
		APIVersion: ciliumv2.SchemeGroupVersion.String(),
		Kind:       "CiliumNetworkPolicy",
		Name:       PolicyName(nar),
		Namespace:  ns,
	}
}

func (b *ciliumBackend) Render(nar *v1alpha1.NetworkAccessRequest) (client.Object, error) {
	if err := validateRenderInput(nar); err != nil {
		return nil, err
	}

	toPorts := buildCiliumPortRules(dedupPorts(nar.Spec.Ports))

	var egressRules []ciliumapi.EgressRule
	switch nar.Spec.Destination.Type() {
	case v1alpha1.DestinationTypeFQDN:
		hosts, err := dedupNormalizedHostnames(nar.Spec.Destination.FQDN.Hostnames)
		if err != nil {
			return nil, err
		}
		fqdns := make(ciliumapi.FQDNSelectorSlice, 0, len(hosts))
		for _, h := range hosts {
			fqdns = append(fqdns, toCiliumFQDNSelector(h))
		}
		egressRules = []ciliumapi.EgressRule{
			{
				ToFQDNs: fqdns,
				ToPorts: toPorts,
			},
			b.buildCompanionDNSRule(fqdns),
		}
	case v1alpha1.DestinationTypeCIDR:
		uniqueCIDRs, err := dedupCanonicalCIDRs(nar.Spec.Destination.CIDR.Prefixes)
		if err != nil {
			return nil, err
		}
		cidrs := make(ciliumapi.CIDRRuleSlice, 0, len(uniqueCIDRs))
		for _, cidr := range uniqueCIDRs {
			cidrs = append(cidrs, ciliumapi.CIDRRule{Cidr: ciliumapi.CIDR(cidr)})
		}
		egressRules = []ciliumapi.EgressRule{
			{
				EgressCommonRule: ciliumapi.EgressCommonRule{
					ToCIDRSet: cidrs,
				},
				ToPorts: toPorts,
			},
		}
	case v1alpha1.DestinationTypePod:
		endpoints := make([]ciliumapi.EndpointSelector, 0, len(nar.Spec.Destination.Pod.Targets))
		for i, target := range nar.Spec.Destination.Pod.Targets {
			nsSel, err := hardenedNamespaceSelector(b.cfg, target.NamespaceSelector)
			if err != nil {
				return nil, fmt.Errorf("destination.pod.targets[%d]: %w", i, err)
			}
			endpoints = append(endpoints, buildCiliumPodEndpointSelector(target.PodSelector, nsSel))
		}
		egressRules = []ciliumapi.EgressRule{
			{
				EgressCommonRule: ciliumapi.EgressCommonRule{
					ToEndpoints: endpoints,
				},
				ToPorts: toPorts,
			},
		}
	default:
		return nil, fmt.Errorf("unsupported destination type %q for cilium backend", nar.Spec.Destination.Type())
	}

	cnp := &ciliumv2.CiliumNetworkPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: ciliumv2.SchemeGroupVersion.String(),
			Kind:       "CiliumNetworkPolicy",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:            PolicyName(nar),
			Namespace:       nar.Namespace,
			Labels:          PolicyLabels(b.cfg, nar),
			OwnerReferences: BuildOwnerReferences(nar),
		},
		Spec: &ciliumapi.Rule{
			Description: fmt.Sprintf("KariNoKagi JIT egress grant for %s/%s", nar.Namespace, nar.Name),
			EndpointSelector: ciliumapi.NewESFromMatchRequirements(
				map[string]string{
					labels.LabelSourceK8sKeyPrefix + b.cfg.LabelKey(config.LabelPodIDSuffix): nar.Spec.SourcePod.PodID,
				},
				nil,
			),
			Egress: egressRules,
		},
	}

	// Sanitize a DeepCopy so upstream Cilium rule validation runs deterministically
	// without mutating wire-format selector keys or EnableDefaultDeny defaults.
	if err := cnp.Spec.DeepCopy().Sanitize(); err != nil {
		return nil, fmt.Errorf("cilium policy sanitize failed: %w", err)
	}

	return cnp, nil
}

func buildCiliumPortRules(ports []v1alpha1.PortSpec) ciliumapi.PortRules {
	pp := make([]ciliumapi.PortProtocol, 0, len(ports))
	for _, p := range ports {
		pp = append(pp, ciliumapi.PortProtocol{
			Port:     strconv.Itoa(int(p.Port)),
			Protocol: ciliumapi.L4Proto(p.Protocol),
		})
	}
	return ciliumapi.PortRules{{Ports: pp}}
}

func toCiliumFQDNSelector(host string) ciliumapi.FQDNSelector {
	if strings.HasPrefix(host, "*.") {
		return ciliumapi.FQDNSelector{MatchPattern: host}
	}
	return ciliumapi.FQDNSelector{MatchName: host}
}

func (b *ciliumBackend) buildCompanionDNSRule(fqdns ciliumapi.FQDNSelectorSlice) ciliumapi.EgressRule {
	var dnsRules ciliumapi.PortRulesDNS
	if b.cfg.CiliumDNSRuleMode == config.CiliumDNSRuleStrict {
		dnsRules = make(ciliumapi.PortRulesDNS, 0, len(fqdns))
		for _, sel := range fqdns {
			dnsRules = append(dnsRules, ciliumapi.PortRuleDNS(sel))
		}
	} else {
		dnsRules = ciliumapi.PortRulesDNS{{MatchPattern: "*"}}
	}

	dnsSelector := ciliumapi.NewESFromMatchRequirements(
		map[string]string{
			labels.LabelSourceK8sKeyPrefix + ciliumio.PodNamespaceLabel: "kube-system",
		},
		[]slim_metav1.LabelSelectorRequirement{
			{
				Key:      labels.LabelSourceK8sKeyPrefix + "k8s-app",
				Operator: slim_metav1.LabelSelectorOpIn,
				Values:   []string{"kube-dns", "coredns"},
			},
		},
	)

	return ciliumapi.EgressRule{
		EgressCommonRule: ciliumapi.EgressCommonRule{
			ToEndpoints: []ciliumapi.EndpointSelector{dnsSelector},
		},
		ToPorts: ciliumapi.PortRules{
			{
				Ports: []ciliumapi.PortProtocol{
					{
						Port:     "53",
						Protocol: ciliumapi.ProtoAny,
					},
				},
				Rules: &ciliumapi.L7Rules{
					DNS: dnsRules,
				},
			},
		},
	}
}

func buildCiliumPodEndpointSelector(podSel, nsSel metav1.LabelSelector) ciliumapi.EndpointSelector {
	matchLabels := make(map[string]string, len(podSel.MatchLabels)+len(nsSel.MatchLabels))
	matchExprs := make([]slim_metav1.LabelSelectorRequirement, 0, len(podSel.MatchExpressions)+len(nsSel.MatchExpressions))

	for k, v := range podSel.MatchLabels {
		matchLabels[labels.LabelSourceK8sKeyPrefix+k] = v
	}
	for _, req := range podSel.MatchExpressions {
		matchExprs = append(matchExprs, convertLabelSelectorReq(labels.LabelSourceK8sKeyPrefix+req.Key, req))
	}

	for k, v := range nsSel.MatchLabels {
		matchLabels[ciliumNamespaceLabelKey(k)] = v
	}
	for _, req := range nsSel.MatchExpressions {
		matchExprs = append(matchExprs, convertLabelSelectorReq(ciliumNamespaceLabelKey(req.Key), req))
	}

	return ciliumapi.NewESFromMatchRequirements(matchLabels, matchExprs)
}

func ciliumNamespaceLabelKey(key string) string {
	if key == ciliumio.LabelMetadataName {
		return labels.LabelSourceK8sKeyPrefix + ciliumio.PodNamespaceLabel
	}
	return labels.LabelSourceK8sKeyPrefix + ciliumio.PodNamespaceMetaLabelsPrefix + key
}

func convertLabelSelectorReq(key string, req metav1.LabelSelectorRequirement) slim_metav1.LabelSelectorRequirement {
	var vals []string
	if req.Values != nil {
		vals = make([]string, len(req.Values))
		copy(vals, req.Values)
	}
	return slim_metav1.LabelSelectorRequirement{
		Key:      key,
		Operator: slim_metav1.LabelSelectorOperator(req.Operator),
		Values:   vals,
	}
}
