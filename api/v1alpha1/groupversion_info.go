// Package v1alpha1 contains API Schema definitions for the
// karinokagi.jjgadgets.tech v1alpha1 API group.
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	// GroupName is the canonical Kubernetes API group for KariNoKagi CRDs.
	GroupName = "karinokagi.jjgadgets.tech"
	// Version is the v1alpha1 API version.
	Version = "v1alpha1"
)

var (
	// GroupVersion is the group version used to register these objects.
	GroupVersion = schema.GroupVersion{Group: GroupName, Version: Version}

	// SchemeBuilder collects functions that add types to a runtime.Scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types in this group-version to the given scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion,
		&NetworkAccessRequest{},
		&NetworkAccessRequestList{},
	)
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
