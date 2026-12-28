package policy

import (
	"fmt"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	cnpv1alpha2 "sigs.k8s.io/network-policy-api/apis/v1alpha2"
	cnpv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
)

const (
	cnpKind            = "ClusterNetworkPolicy"
	cnpEgressRuleName  = "karinokagi-egress"
	cnpMaxItemsPerPeer = 25
)

type cnpBackend struct {
	cfg *config.Config
}

func (b *cnpBackend) Kind() v1alpha1.PolicyKind { return v1alpha1.PolicyKindKubeNetworkPolicies }
func (b *cnpBackend) SupportsFQDN() bool        { return true }
func (b *cnpBackend) Namespaced() bool          { return false }

func (b *cnpBackend) EmptyObject() client.Object {
	if b.cfg.CNPAPIVersion == config.CNPAPIVersionV1Alpha2 {
		return &cnpv1alpha2.ClusterNetworkPolicy{}
	}
	return &cnpv1beta1.ClusterNetworkPolicy{}
}

func (b *cnpBackend) EmptyList() client.ObjectList {
	if b.cfg.CNPAPIVersion == config.CNPAPIVersionV1Alpha2 {
		return &cnpv1alpha2.ClusterNetworkPolicyList{}
	}
	return &cnpv1beta1.ClusterNetworkPolicyList{}
}

func (b *cnpBackend) ChildPolicyRef(nar *v1alpha1.NetworkAccessRequest) v1alpha1.ChildPolicyRef {
	apiVersion := cnpv1beta1.GroupVersion.String()
	if b.cfg.CNPAPIVersion == config.CNPAPIVersionV1Alpha2 {
		apiVersion = cnpv1alpha2.GroupVersion.String()
	}
	return v1alpha1.ChildPolicyRef{
		APIVersion: apiVersion,
		Kind:       cnpKind,
		Name:       PolicyName(nar),
		Namespace:  "",
	}
}

type preparedCNPInputs struct {
	destType   v1alpha1.DestinationType
	hostnames  []string
	cidrs      []string
	podTargets []v1alpha1.PodTarget
	ports      []v1alpha1.PortSpec
}

func (b *cnpBackend) prepareInputs(nar *v1alpha1.NetworkAccessRequest) (*preparedCNPInputs, error) {
	out := &preparedCNPInputs{
		destType: nar.Spec.Destination.Type(),
		ports:    dedupPorts(nar.Spec.Ports),
	}
	switch out.destType {
	case v1alpha1.DestinationTypeFQDN:
		hosts, err := dedupNormalizedHostnames(nar.Spec.Destination.FQDN.Hostnames)
		if err != nil {
			return nil, err
		}
		out.hostnames = hosts
	case v1alpha1.DestinationTypeCIDR:
		cidrs, err := dedupCanonicalCIDRs(nar.Spec.Destination.CIDR.Prefixes)
		if err != nil {
			return nil, err
		}
		out.cidrs = cidrs
	case v1alpha1.DestinationTypePod:
		out.podTargets = make([]v1alpha1.PodTarget, 0, len(nar.Spec.Destination.Pod.Targets))
		for i, target := range nar.Spec.Destination.Pod.Targets {
			nsSel, err := hardenedNamespaceSelector(b.cfg, target.NamespaceSelector)
			if err != nil {
				return nil, fmt.Errorf("destination.pod.targets[%d]: %w", i, err)
			}
			out.podTargets = append(out.podTargets, v1alpha1.PodTarget{
				PodSelector:       *target.PodSelector.DeepCopy(),
				NamespaceSelector: nsSel,
			})
		}
	default:
		return nil, fmt.Errorf("unsupported destination type %q", out.destType)
	}
	return out, nil
}

func (b *cnpBackend) Render(nar *v1alpha1.NetworkAccessRequest) (client.Object, error) {
	if err := validateRenderInput(nar); err != nil {
		return nil, err
	}

	inputs, err := b.prepareInputs(nar)
	if err != nil {
		return nil, err
	}

	meta := metav1.ObjectMeta{
		Name:   PolicyName(nar),
		Labels: PolicyLabels(b.cfg, nar),
		// Cluster-scoped resources MUST NOT carry namespaced ownerReferences;
		// cleanup is driven by the reconciler and Pod-delete watcher via labels.
	}
	nsSelector := metav1.LabelSelector{
		MatchLabels: map[string]string{
			k8sMetadataNameKey: nar.Namespace,
		},
	}
	podSelector := metav1.LabelSelector{
		MatchLabels: map[string]string{
			b.cfg.LabelKey(config.LabelPodIDSuffix): nar.Spec.SourcePod.PodID,
		},
	}

	switch b.cfg.CNPAPIVersion {
	case config.CNPAPIVersionV1Beta1:
		return b.renderV1Beta1(meta, nsSelector, podSelector, inputs)
	case config.CNPAPIVersionV1Alpha2:
		return b.renderV1Alpha2(meta, nsSelector, podSelector, inputs)
	default:
		return nil, fmt.Errorf("unsupported CNP_API_VERSION %q", b.cfg.CNPAPIVersion)
	}
}

func (b *cnpBackend) renderV1Beta1(
	meta metav1.ObjectMeta,
	nsSelector, podSelector metav1.LabelSelector,
	inputs *preparedCNPInputs,
) (*cnpv1beta1.ClusterNetworkPolicy, error) {
	var peers []cnpv1beta1.ClusterNetworkPolicyEgressPeer
	switch inputs.destType {
	case v1alpha1.DestinationTypeFQDN:
		for chunk := range slices.Chunk(inputs.hostnames, cnpMaxItemsPerPeer) {
			domains := make([]cnpv1beta1.DomainName, 0, len(chunk))
			for _, h := range chunk {
				domains = append(domains, cnpv1beta1.DomainName(h))
			}
			peers = append(peers, cnpv1beta1.ClusterNetworkPolicyEgressPeer{DomainNames: domains})
		}
	case v1alpha1.DestinationTypeCIDR:
		for chunk := range slices.Chunk(inputs.cidrs, cnpMaxItemsPerPeer) {
			nets := make([]cnpv1beta1.CIDR, 0, len(chunk))
			for _, c := range chunk {
				nets = append(nets, cnpv1beta1.CIDR(c))
			}
			peers = append(peers, cnpv1beta1.ClusterNetworkPolicyEgressPeer{Networks: nets})
		}
	case v1alpha1.DestinationTypePod:
		peers = make([]cnpv1beta1.ClusterNetworkPolicyEgressPeer, 0, len(inputs.podTargets))
		for _, target := range inputs.podTargets {
			peers = append(peers, cnpv1beta1.ClusterNetworkPolicyEgressPeer{
				Pods: &cnpv1beta1.NamespacedPod{
					NamespaceSelector: target.NamespaceSelector,
					PodSelector:       target.PodSelector,
				},
			})
		}
	default:
		return nil, fmt.Errorf("unsupported destination type %q", inputs.destType)
	}

	protocols := make([]cnpv1beta1.ClusterNetworkPolicyProtocol, 0, len(inputs.ports))
	for _, p := range inputs.ports {
		port := &cnpv1beta1.Port{Number: p.Port}
		switch p.Protocol {
		case v1alpha1.ProtocolTCP:
			protocols = append(protocols, cnpv1beta1.ClusterNetworkPolicyProtocol{
				TCP: &cnpv1beta1.ClusterNetworkPolicyProtocolTCP{DestinationPort: port},
			})
		case v1alpha1.ProtocolUDP:
			protocols = append(protocols, cnpv1beta1.ClusterNetworkPolicyProtocol{
				UDP: &cnpv1beta1.ClusterNetworkPolicyProtocolUDP{DestinationPort: port},
			})
		default:
			return nil, fmt.Errorf("unsupported protocol %q", p.Protocol)
		}
	}

	return &cnpv1beta1.ClusterNetworkPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: cnpv1beta1.GroupVersion.String(),
			Kind:       cnpKind,
		},
		ObjectMeta: meta,
		Spec: cnpv1beta1.ClusterNetworkPolicySpec{
			Tier:     cnpv1beta1.Tier(b.cfg.CNPTier),
			Priority: b.cfg.CNPPriority,
			Subject: cnpv1beta1.ClusterNetworkPolicySubject{
				Pods: &cnpv1beta1.NamespacedPod{
					NamespaceSelector: nsSelector,
					PodSelector:       podSelector,
				},
			},
			Egress: []cnpv1beta1.ClusterNetworkPolicyEgressRule{
				{
					Name:      cnpEgressRuleName,
					Action:    cnpv1beta1.ClusterNetworkPolicyRuleActionAccept,
					To:        peers,
					Protocols: protocols,
				},
			},
		},
	}, nil
}

func (b *cnpBackend) renderV1Alpha2(
	meta metav1.ObjectMeta,
	nsSelector, podSelector metav1.LabelSelector,
	inputs *preparedCNPInputs,
) (*cnpv1alpha2.ClusterNetworkPolicy, error) {
	var peers []cnpv1alpha2.ClusterNetworkPolicyEgressPeer
	switch inputs.destType {
	case v1alpha1.DestinationTypeFQDN:
		for chunk := range slices.Chunk(inputs.hostnames, cnpMaxItemsPerPeer) {
			domains := make([]cnpv1alpha2.DomainName, 0, len(chunk))
			for _, h := range chunk {
				domains = append(domains, cnpv1alpha2.DomainName(h))
			}
			peers = append(peers, cnpv1alpha2.ClusterNetworkPolicyEgressPeer{DomainNames: domains})
		}
	case v1alpha1.DestinationTypeCIDR:
		for chunk := range slices.Chunk(inputs.cidrs, cnpMaxItemsPerPeer) {
			nets := make([]cnpv1alpha2.CIDR, 0, len(chunk))
			for _, c := range chunk {
				nets = append(nets, cnpv1alpha2.CIDR(c))
			}
			peers = append(peers, cnpv1alpha2.ClusterNetworkPolicyEgressPeer{Networks: nets})
		}
	case v1alpha1.DestinationTypePod:
		peers = make([]cnpv1alpha2.ClusterNetworkPolicyEgressPeer, 0, len(inputs.podTargets))
		for _, target := range inputs.podTargets {
			peers = append(peers, cnpv1alpha2.ClusterNetworkPolicyEgressPeer{
				Pods: &cnpv1alpha2.NamespacedPod{
					NamespaceSelector: target.NamespaceSelector,
					PodSelector:       target.PodSelector,
				},
			})
		}
	default:
		return nil, fmt.Errorf("unsupported destination type %q", inputs.destType)
	}

	protocols := make([]cnpv1alpha2.ClusterNetworkPolicyProtocol, 0, len(inputs.ports))
	for _, p := range inputs.ports {
		port := &cnpv1alpha2.Port{Number: p.Port}
		switch p.Protocol {
		case v1alpha1.ProtocolTCP:
			protocols = append(protocols, cnpv1alpha2.ClusterNetworkPolicyProtocol{
				TCP: &cnpv1alpha2.ClusterNetworkPolicyProtocolTCP{DestinationPort: port},
			})
		case v1alpha1.ProtocolUDP:
			protocols = append(protocols, cnpv1alpha2.ClusterNetworkPolicyProtocol{
				UDP: &cnpv1alpha2.ClusterNetworkPolicyProtocolUDP{DestinationPort: port},
			})
		default:
			return nil, fmt.Errorf("unsupported protocol %q", p.Protocol)
		}
	}

	return &cnpv1alpha2.ClusterNetworkPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: cnpv1alpha2.GroupVersion.String(),
			Kind:       cnpKind,
		},
		ObjectMeta: meta,
		Spec: cnpv1alpha2.ClusterNetworkPolicySpec{
			Tier:     cnpv1alpha2.Tier(b.cfg.CNPTier),
			Priority: b.cfg.CNPPriority,
			Subject: cnpv1alpha2.ClusterNetworkPolicySubject{
				Pods: &cnpv1alpha2.NamespacedPod{
					NamespaceSelector: nsSelector,
					PodSelector:       podSelector,
				},
			},
			Egress: []cnpv1alpha2.ClusterNetworkPolicyEgressRule{
				{
					Name:      cnpEgressRuleName,
					Action:    cnpv1alpha2.ClusterNetworkPolicyRuleActionAccept,
					To:        peers,
					Protocols: protocols,
				},
			},
		},
	}, nil
}
