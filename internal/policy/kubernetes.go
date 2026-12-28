package policy

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
)

type kubernetesBackend struct {
	cfg *config.Config
}

func (b *kubernetesBackend) Kind() v1alpha1.PolicyKind { return v1alpha1.PolicyKindKubernetes }
func (b *kubernetesBackend) SupportsFQDN() bool        { return false }
func (b *kubernetesBackend) Namespaced() bool          { return true }
func (b *kubernetesBackend) EmptyObject() client.Object {
	return &networkingv1.NetworkPolicy{}
}
func (b *kubernetesBackend) EmptyList() client.ObjectList {
	return &networkingv1.NetworkPolicyList{}
}

func (b *kubernetesBackend) ChildPolicyRef(nar *v1alpha1.NetworkAccessRequest) v1alpha1.ChildPolicyRef {
	var ns string
	if nar != nil {
		ns = nar.Namespace
	}
	return v1alpha1.ChildPolicyRef{
		APIVersion: networkingv1.SchemeGroupVersion.String(),
		Kind:       "NetworkPolicy",
		Name:       PolicyName(nar),
		Namespace:  ns,
	}
}

func (b *kubernetesBackend) Render(nar *v1alpha1.NetworkAccessRequest) (client.Object, error) {
	if nar != nil && nar.Spec.Destination.FQDN != nil {
		return nil, ErrFQDNNotSupported
	}
	if err := validateRenderInput(nar); err != nil {
		return nil, err
	}

	var peers []networkingv1.NetworkPolicyPeer
	switch nar.Spec.Destination.Type() {
	case v1alpha1.DestinationTypeCIDR:
		cidrs, err := dedupCanonicalCIDRs(nar.Spec.Destination.CIDR.Prefixes)
		if err != nil {
			return nil, err
		}
		peers = make([]networkingv1.NetworkPolicyPeer, 0, len(cidrs))
		for _, cidr := range cidrs {
			peers = append(peers, networkingv1.NetworkPolicyPeer{
				IPBlock: &networkingv1.IPBlock{CIDR: cidr},
			})
		}
	case v1alpha1.DestinationTypePod:
		peers = make([]networkingv1.NetworkPolicyPeer, 0, len(nar.Spec.Destination.Pod.Targets))
		for i, target := range nar.Spec.Destination.Pod.Targets {
			nsSel, err := hardenedNamespaceSelector(b.cfg, target.NamespaceSelector)
			if err != nil {
				return nil, fmt.Errorf("destination.pod.targets[%d]: %w", i, err)
			}
			peers = append(peers, networkingv1.NetworkPolicyPeer{
				PodSelector:       target.PodSelector.DeepCopy(),
				NamespaceSelector: &nsSel,
			})
		}
	default:
		return nil, fmt.Errorf("unsupported destination type %q for kubernetes backend", nar.Spec.Destination.Type())
	}

	uniquePorts := dedupPorts(nar.Spec.Ports)
	ports := make([]networkingv1.NetworkPolicyPort, 0, len(uniquePorts))
	for _, p := range uniquePorts {
		proto := corev1.Protocol(p.Protocol)
		port := intstr.FromInt32(p.Port)
		ports = append(ports, networkingv1.NetworkPolicyPort{
			Protocol: &proto,
			Port:     &port,
		})
	}

	return &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: networkingv1.SchemeGroupVersion.String(),
			Kind:       "NetworkPolicy",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:            PolicyName(nar),
			Namespace:       nar.Namespace,
			Labels:          PolicyLabels(b.cfg, nar),
			OwnerReferences: BuildOwnerReferences(nar),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					b.cfg.LabelKey(config.LabelPodIDSuffix): nar.Spec.SourcePod.PodID,
				},
			},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{
					To:    peers,
					Ports: ports,
				},
			},
		},
	}, nil
}
