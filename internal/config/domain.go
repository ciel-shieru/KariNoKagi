// Package config provides centralized domain constants, environment/CLI
// configuration loading (caarlos0/env/v11 + spf13/pflag), and fail-closed
// validation for KariNoKagi.
package config

import "strings"

const (
	// DefaultDomainPrefix is the canonical API group, label/annotation prefix,
	// and default ServiceAccount token audience for KariNoKagi.
	DefaultDomainPrefix = "karinokagi.jjgadgets.tech"

	// ManagedByLabelKey and ManagedByLabelValue identify all KariNoKagi-managed
	// Kubernetes objects independently of DOMAIN_PREFIX for domain migration.
	ManagedByLabelKey   = "app.kubernetes.io/managed-by"
	ManagedByLabelValue = "karinokagi"

	// Label suffixes combined with DOMAIN_PREFIX (and LEGACY_DOMAIN_PREFIXES).
	LabelEnabledSuffix      = "enabled"
	LabelEnrolledSuffix     = "enrolled"
	LabelPodIDSuffix        = "pod-id"
	LabelRequestUIDSuffix   = "request-uid"
	LabelRequestNameSuffix  = "request-name"
	LabelSourcePodUIDSuffix = "source-pod-uid"

	// Annotation suffixes combined with DOMAIN_PREFIX.
	AnnotationContainersSuffix     = "containers"
	AnnotationInitContainersSuffix = "init-containers"

	// Projected ServiceAccount token volume constants (PLAN.md §3.4).
	TokenVolumeName = "karinokagi-token"
	TokenMountPath  = "/var/run/secrets/karinokagi"
	TokenFileName   = "token"
)

// LabelKey returns "<domainPrefix>/<suffix>", falling back to DefaultDomainPrefix
// if domainPrefix is empty.
func LabelKey(domainPrefix, suffix string) string {
	prefix := strings.TrimSpace(domainPrefix)
	if prefix == "" {
		prefix = DefaultDomainPrefix
	}
	return prefix + "/" + suffix
}

// AnnotationKey returns "<domainPrefix>/<suffix>", falling back to
// DefaultDomainPrefix if domainPrefix is empty.
func AnnotationKey(domainPrefix, suffix string) string {
	return LabelKey(domainPrefix, suffix)
}

// AllDomainLabelKeys returns the deduplicated list of label keys for suffix
// starting with domainPrefix followed by each non-empty legacy prefix.
func AllDomainLabelKeys(domainPrefix string, legacyPrefixes []string, suffix string) []string {
	primary := LabelKey(domainPrefix, suffix)
	keys := make([]string, 0, 1+len(legacyPrefixes))
	seen := make(map[string]struct{}, 1+len(legacyPrefixes))
	keys = append(keys, primary)
	seen[primary] = struct{}{}

	for _, raw := range legacyPrefixes {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		k := p + "/" + suffix
		if _, exists := seen[k]; exists {
			continue
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	return keys
}

// ManagedByLabels returns a fresh map containing the domain-independent
// Kubernetes management label (app.kubernetes.io/managed-by: karinokagi).
func ManagedByLabels() map[string]string {
	return map[string]string{
		ManagedByLabelKey: ManagedByLabelValue,
	}
}
