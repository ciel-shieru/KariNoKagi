package human

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
)

// FormatDestination renders a human-readable summary of a DestinationSpec.
// Shared across the LLM prompt builder, HTML review card, and all 6 notification channels.
func FormatDestination(dst v1alpha1.DestinationSpec) string {
	switch dst.Type() {
	case v1alpha1.DestinationTypeFQDN:
		return "FQDN: " + strings.Join(dst.FQDN.Hostnames, ", ")
	case v1alpha1.DestinationTypeCIDR:
		return "CIDR: " + strings.Join(dst.CIDR.Prefixes, ", ")
	case v1alpha1.DestinationTypePod:
		parts := make([]string, 0, len(dst.Pod.Targets))
		for _, t := range dst.Pod.Targets {
			parts = append(parts, fmt.Sprintf("ns{%s} / pod{%s}",
				FormatLabelSelector(t.NamespaceSelector),
				FormatLabelSelector(t.PodSelector),
			))
		}
		return "Pod: " + strings.Join(parts, "; ")
	default:
		return "(invalid destination)"
	}
}

// FormatPorts renders a human-readable list of L4 port/protocol entries.
func FormatPorts(ports []v1alpha1.PortSpec) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(int(p.Port))+"/"+string(p.Protocol))
	}
	return strings.Join(parts, ", ")
}

// FormatLabelSelector renders a deterministic human-readable representation of
// a Kubernetes LabelSelector ("*" when empty).
func FormatLabelSelector(sel metav1.LabelSelector) string {
	parts := make([]string, 0, len(sel.MatchLabels)+len(sel.MatchExpressions))
	for _, k := range slices.Sorted(maps.Keys(sel.MatchLabels)) {
		parts = append(parts, k+"="+sel.MatchLabels[k])
	}
	for _, expr := range sel.MatchExpressions {
		parts = append(parts, fmt.Sprintf("%s %s [%s]", expr.Key, expr.Operator, strings.Join(expr.Values, ",")))
	}
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, ", ")
}
