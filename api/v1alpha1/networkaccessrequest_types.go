package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// PolicyKind identifies the active Kubernetes network policy backend that
// rendered or will render the grant for a NetworkAccessRequest.
type PolicyKind string

const (
	PolicyKindKubernetes          PolicyKind = "kubernetes"
	PolicyKindCilium              PolicyKind = "cilium"
	PolicyKindKubeNetworkPolicies PolicyKind = "kube-network-policies"
)

// ValidityMode specifies how an approved grant expires or is revoked.
type ValidityMode string

const (
	ValidityModeTTL     ValidityMode = "ttl"
	ValidityModeTurn    ValidityMode = "turn"
	ValidityModeSession ValidityMode = "session"
)

// DestinationType categorizes the single active destination type in a request.
type DestinationType string

const (
	DestinationTypeFQDN DestinationType = "fqdn"
	DestinationTypeCIDR DestinationType = "cidr"
	DestinationTypePod  DestinationType = "pod"
)

// Protocol is a permitted L4 transport protocol.
type Protocol string

const (
	ProtocolTCP Protocol = "TCP"
	ProtocolUDP Protocol = "UDP"
)

// RequestPhase represents the lifecycle state of a NetworkAccessRequest.
type RequestPhase string

const (
	PhasePendingReview RequestPhase = "PendingReview"
	PhaseApproved      RequestPhase = "Approved"
	PhaseDenied        RequestPhase = "Denied"
	PhaseExpired       RequestPhase = "Expired"
	PhaseRevoked       RequestPhase = "Revoked"
)

// TerminationReason records why an Approved grant ended.
type TerminationReason string

const (
	TerminationReasonTTLExpired    TerminationReason = "ttl_expired"
	TerminationReasonTurnEnded     TerminationReason = "turn_ended"
	TerminationReasonSessionEnded  TerminationReason = "session_ended"
	TerminationReasonAgentRevoked  TerminationReason = "agent_revoked"
	TerminationReasonAdminRevoked  TerminationReason = "admin_revoked"
	TerminationReasonPodTerminated TerminationReason = "pod_terminated"
)

// SourcePodRef records the server-verified identity of the requesting Pod.
// Values are populated exclusively from server-side TokenReview + Pod lookup.
type SourcePodRef struct {
	Name           string    `json:"name"`
	UID            types.UID `json:"uid"`
	PodID          string    `json:"podID"`
	ServiceAccount string    `json:"serviceAccount"`
	SessionID      string    `json:"sessionID,omitempty"`
}

// FQDNDestination specifies one or more exact or leading-wildcard DNS hostnames.
type FQDNDestination struct {
	Hostnames []string `json:"hostnames"`
}

// CIDRDestination specifies one or more canonical masked IPv4/IPv6 CIDR prefixes.
type CIDRDestination struct {
	Prefixes []string `json:"prefixes"`
}

// PodTarget selects destination Pods by paired Pod and Namespace label selectors.
type PodTarget struct {
	PodSelector       metav1.LabelSelector `json:"podSelector"`
	NamespaceSelector metav1.LabelSelector `json:"namespaceSelector"`
}

// PodDestination specifies one or more in-cluster Pod selector targets.
type PodDestination struct {
	Targets []PodTarget `json:"targets"`
}

// DestinationSpec holds exactly one L3 egress destination type (fqdn, cidr, or pod).
type DestinationSpec struct {
	FQDN *FQDNDestination `json:"fqdn,omitempty"`
	CIDR *CIDRDestination `json:"cidr,omitempty"`
	Pod  *PodDestination  `json:"pod,omitempty"`
}

// Type returns the DestinationType when exactly one destination branch is set,
// or "" if zero or multiple branches are set (fail-closed).
func (d DestinationSpec) Type() DestinationType {
	var kind DestinationType
	count := 0
	if d.FQDN != nil {
		kind = DestinationTypeFQDN
		count++
	}
	if d.CIDR != nil {
		kind = DestinationTypeCIDR
		count++
	}
	if d.Pod != nil {
		kind = DestinationTypePod
		count++
	}
	if count != 1 {
		return ""
	}
	return kind
}

// PortSpec specifies a destination L4 port and transport protocol.
type PortSpec struct {
	Port     int32    `json:"port"`
	Protocol Protocol `json:"protocol"`
}

// NetworkAccessRequestSpec defines the desired state of a JIT egress grant.
// Privacy invariant: user prompts are NEVER stored in this struct or CRD.
type NetworkAccessRequestSpec struct {
	SourcePod         SourcePodRef     `json:"sourcePod"`
	PolicyKind        PolicyKind       `json:"policyKind"`
	ValidityMode      ValidityMode     `json:"validityMode"`
	RequestedDuration *metav1.Duration `json:"requestedDuration,omitempty"`
	Justification     string           `json:"justification"`
	DestinationType   DestinationType  `json:"destinationType,omitempty"`
	Destination       DestinationSpec  `json:"destination"`
	Ports             []PortSpec       `json:"ports"`
}

// ChildPolicyRef identifies the concrete network policy object created for an
// approved NetworkAccessRequest.
type ChildPolicyRef struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
}

// NetworkAccessRequestStatus defines the observed lifecycle state of a
// NetworkAccessRequest.
type NetworkAccessRequestStatus struct {
	Phase               RequestPhase       `json:"phase,omitempty"`
	Reviewer            string             `json:"reviewer,omitempty"`
	DecisionReason      string             `json:"decisionReason,omitempty"`
	LLMEscalationReason string             `json:"llmEscalationReason,omitempty"`
	TerminationReason   TerminationReason  `json:"terminationReason,omitempty"`
	ChildPolicyRef      *ChildPolicyRef    `json:"childPolicyRef,omitempty"`
	PolicyApplied       bool               `json:"policyApplied,omitempty"`
	NotifiedAt          *metav1.Time       `json:"notifiedAt,omitempty"`
	GrantedAt           *metav1.Time       `json:"grantedAt,omitempty"`
	ExpiresAt           *metav1.Time       `json:"expiresAt,omitempty"`
	TerminatedAt        *metav1.Time       `json:"terminatedAt,omitempty"`
	CallbackTokenHash   string             `json:"callbackTokenHash,omitempty"`
	Conditions          []metav1.Condition `json:"conditions,omitempty"`
}

// IsTerminal reports whether the request phase is a terminal audit state.
func (p RequestPhase) IsTerminal() bool {
	return p == PhaseDenied || p == PhaseExpired || p == PhaseRevoked
}

// NetworkAccessRequest is the Schema for the networkaccessrequests API.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=nar,scope=Namespaced
type NetworkAccessRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   NetworkAccessRequestSpec   `json:"spec,omitempty"`
	Status NetworkAccessRequestStatus `json:"status,omitempty"`
}

// NetworkAccessRequestList contains a list of NetworkAccessRequest.
// +kubebuilder:object:root=true
type NetworkAccessRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NetworkAccessRequest `json:"items"`
}
