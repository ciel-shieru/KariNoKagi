// Code generated for karinokagi.jjgadgets.tech/v1alpha1 DeepCopy support.

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// DeepCopyInto copies all fields into out.
func (in *CIDRDestination) DeepCopyInto(out *CIDRDestination) {
	*out = *in
	if in.Prefixes != nil {
		in, out := &in.Prefixes, &out.Prefixes
		*out = make([]string, len(*in))
		copy(*out, *in)
	}
}

// DeepCopy creates a new CIDRDestination copy.
func (in *CIDRDestination) DeepCopy() *CIDRDestination {
	if in == nil {
		return nil
	}
	out := new(CIDRDestination)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copies all fields into out.
func (in *ChildPolicyRef) DeepCopyInto(out *ChildPolicyRef) {
	*out = *in
}

// DeepCopy creates a new ChildPolicyRef copy.
func (in *ChildPolicyRef) DeepCopy() *ChildPolicyRef {
	if in == nil {
		return nil
	}
	out := new(ChildPolicyRef)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copies all fields into out.
func (in *DestinationSpec) DeepCopyInto(out *DestinationSpec) {
	*out = *in
	if in.FQDN != nil {
		in, out := &in.FQDN, &out.FQDN
		*out = new(FQDNDestination)
		(*in).DeepCopyInto(*out)
	}
	if in.CIDR != nil {
		in, out := &in.CIDR, &out.CIDR
		*out = new(CIDRDestination)
		(*in).DeepCopyInto(*out)
	}
	if in.Pod != nil {
		in, out := &in.Pod, &out.Pod
		*out = new(PodDestination)
		(*in).DeepCopyInto(*out)
	}
}

// DeepCopy creates a new DestinationSpec copy.
func (in *DestinationSpec) DeepCopy() *DestinationSpec {
	if in == nil {
		return nil
	}
	out := new(DestinationSpec)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copies all fields into out.
func (in *FQDNDestination) DeepCopyInto(out *FQDNDestination) {
	*out = *in
	if in.Hostnames != nil {
		in, out := &in.Hostnames, &out.Hostnames
		*out = make([]string, len(*in))
		copy(*out, *in)
	}
}

// DeepCopy creates a new FQDNDestination copy.
func (in *FQDNDestination) DeepCopy() *FQDNDestination {
	if in == nil {
		return nil
	}
	out := new(FQDNDestination)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copies all fields into out.
func (in *NetworkAccessRequest) DeepCopyInto(out *NetworkAccessRequest) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}

// DeepCopy creates a new NetworkAccessRequest copy.
func (in *NetworkAccessRequest) DeepCopy() *NetworkAccessRequest {
	if in == nil {
		return nil
	}
	out := new(NetworkAccessRequest)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyObject implements runtime.Object.
func (in *NetworkAccessRequest) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	return in.DeepCopy()
}

// DeepCopyInto copies all fields into out.
func (in *NetworkAccessRequestList) DeepCopyInto(out *NetworkAccessRequestList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		in, out := &in.Items, &out.Items
		*out = make([]NetworkAccessRequest, len(*in))
		for i := range *in {
			(*in)[i].DeepCopyInto(&(*out)[i])
		}
	}
}

// DeepCopy creates a new NetworkAccessRequestList copy.
func (in *NetworkAccessRequestList) DeepCopy() *NetworkAccessRequestList {
	if in == nil {
		return nil
	}
	out := new(NetworkAccessRequestList)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyObject implements runtime.Object.
func (in *NetworkAccessRequestList) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	return in.DeepCopy()
}

// DeepCopyInto copies all fields into out.
func (in *NetworkAccessRequestSpec) DeepCopyInto(out *NetworkAccessRequestSpec) {
	*out = *in
	out.SourcePod = in.SourcePod
	if in.RequestedDuration != nil {
		in, out := &in.RequestedDuration, &out.RequestedDuration
		*out = new(metav1.Duration)
		**out = **in
	}
	in.Destination.DeepCopyInto(&out.Destination)
	if in.Ports != nil {
		in, out := &in.Ports, &out.Ports
		*out = make([]PortSpec, len(*in))
		copy(*out, *in)
	}
}

// DeepCopy creates a new NetworkAccessRequestSpec copy.
func (in *NetworkAccessRequestSpec) DeepCopy() *NetworkAccessRequestSpec {
	if in == nil {
		return nil
	}
	out := new(NetworkAccessRequestSpec)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copies all fields into out.
func (in *NetworkAccessRequestStatus) DeepCopyInto(out *NetworkAccessRequestStatus) {
	*out = *in
	if in.ChildPolicyRef != nil {
		in, out := &in.ChildPolicyRef, &out.ChildPolicyRef
		*out = new(ChildPolicyRef)
		**out = **in
	}
	if in.NotifiedAt != nil {
		in, out := &in.NotifiedAt, &out.NotifiedAt
		*out = (*in).DeepCopy()
	}
	if in.GrantedAt != nil {
		in, out := &in.GrantedAt, &out.GrantedAt
		*out = (*in).DeepCopy()
	}
	if in.ExpiresAt != nil {
		in, out := &in.ExpiresAt, &out.ExpiresAt
		*out = (*in).DeepCopy()
	}
	if in.TerminatedAt != nil {
		in, out := &in.TerminatedAt, &out.TerminatedAt
		*out = (*in).DeepCopy()
	}
	if in.Conditions != nil {
		in, out := &in.Conditions, &out.Conditions
		*out = make([]metav1.Condition, len(*in))
		for i := range *in {
			(*in)[i].DeepCopyInto(&(*out)[i])
		}
	}
}

// DeepCopy creates a new NetworkAccessRequestStatus copy.
func (in *NetworkAccessRequestStatus) DeepCopy() *NetworkAccessRequestStatus {
	if in == nil {
		return nil
	}
	out := new(NetworkAccessRequestStatus)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copies all fields into out.
func (in *PodDestination) DeepCopyInto(out *PodDestination) {
	*out = *in
	if in.Targets != nil {
		in, out := &in.Targets, &out.Targets
		*out = make([]PodTarget, len(*in))
		for i := range *in {
			(*in)[i].DeepCopyInto(&(*out)[i])
		}
	}
}

// DeepCopy creates a new PodDestination copy.
func (in *PodDestination) DeepCopy() *PodDestination {
	if in == nil {
		return nil
	}
	out := new(PodDestination)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copies all fields into out.
func (in *PodTarget) DeepCopyInto(out *PodTarget) {
	*out = *in
	in.PodSelector.DeepCopyInto(&out.PodSelector)
	in.NamespaceSelector.DeepCopyInto(&out.NamespaceSelector)
}

// DeepCopy creates a new PodTarget copy.
func (in *PodTarget) DeepCopy() *PodTarget {
	if in == nil {
		return nil
	}
	out := new(PodTarget)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copies all fields into out.
func (in *PortSpec) DeepCopyInto(out *PortSpec) {
	*out = *in
}

// DeepCopy creates a new PortSpec copy.
func (in *PortSpec) DeepCopy() *PortSpec {
	if in == nil {
		return nil
	}
	out := new(PortSpec)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto copies all fields into out.
func (in *SourcePodRef) DeepCopyInto(out *SourcePodRef) {
	*out = *in
}

// DeepCopy creates a new SourcePodRef copy.
func (in *SourcePodRef) DeepCopy() *SourcePodRef {
	if in == nil {
		return nil
	}
	out := new(SourcePodRef)
	in.DeepCopyInto(out)
	return out
}
