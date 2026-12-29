// Package controller implements KariNoKagi's leader-elected NetworkAccessRequest
// reconciler, immediate child network policy lifecycle revoker, and periodic
// orphan/expiry/audit-retention sweeper across all supported policy backends.
package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	cnpv1alpha2 "sigs.k8s.io/network-policy-api/apis/v1alpha2"
	cnpv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/peer"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
)

const (
	defaultSweepInterval      = 30 * time.Second
	requeueConflictDelay      = 50 * time.Millisecond
	minRequeueDelay           = time.Millisecond
	deleteConfirmPollInterval = 25 * time.Millisecond
	deleteConfirmTimeout      = 5 * time.Second
	maxConflictRetries        = 5
	k8sMetadataNameKey        = "kubernetes.io/metadata.name"
)

// Sentinel errors returned by controller and lifecycle operations.
var (
	ErrForbidden                 = errors.New("forbidden: caller does not own this network access request")
	ErrRequestNotFound           = errors.New("network access request not found")
	ErrInvalidArgument           = errors.New("invalid argument")
	ErrInvalidSessionID          = errors.New("session_id must be non-empty")
	ErrInvalidValidityMode       = errors.New("validity mode must be turn or session")
	ErrInvalidTerminationReason  = errors.New("invalid termination reason for revocation")
)

// Notifier dispatches human review alerts and updates interactive chat messages
// once a NetworkAccessRequest reaches a decision, timeout, or revocation.
// Satisfied by *notifier.Dispatcher.
type Notifier interface {
	HasProviders() bool
	NotifyAll(ctx context.Context, alert notifier.Alert) error
	UpdateAll(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) error
}

// PromptCleaner retrieves or wipes in-memory verified user prompts across the
// local replica and sibling peers. Satisfied by *peer.Client.
type PromptCleaner interface {
	FetchPrompt(ctx context.Context, narUID types.UID) (string, bool)
	DeletePromptAll(ctx context.Context, narUID types.UID)
}

var (
	_ Notifier      = (*notifier.Dispatcher)(nil)
	_ PromptCleaner = (*peer.Client)(nil)
)

type commonOptions struct {
	logger        *slog.Logger
	now           func() time.Time
	notifier      Notifier
	prompts       PromptCleaner
	sweepInterval time.Duration
}

func defaultCommonOptions() commonOptions {
	return commonOptions{
		logger:        slog.Default(),
		now:           func() time.Time { return time.Now().UTC() },
		sweepInterval: defaultSweepInterval,
	}
}

// Option customizes NARReconciler, LifecycleManager, or Sweeper instances.
type Option func(*commonOptions)

// WithLogger injects a structured slog.Logger.
func WithLogger(l *slog.Logger) Option {
	return func(o *commonOptions) {
		if l != nil {
			o.logger = l
		}
	}
}

// WithClock injects a deterministic clock (primarily for testing).
func WithClock(fn func() time.Time) Option {
	return func(o *commonOptions) {
		if fn != nil {
			o.now = fn
		}
	}
}

// WithNotifier injects a human alert Notifier (nil-safe when unconfigured).
func WithNotifier(n Notifier) Option {
	return func(o *commonOptions) {
		o.notifier = n
	}
}

// WithPromptCleaner injects a RAM user_prompt cleaner (nil-safe when unconfigured).
func WithPromptCleaner(p PromptCleaner) Option {
	return func(o *commonOptions) {
		o.prompts = p
	}
}

// WithSweepInterval sets the periodic sweep interval for Sweeper.
func WithSweepInterval(d time.Duration) Option {
	return func(o *commonOptions) {
		if d > 0 {
			o.sweepInterval = d
		}
	}
}

func validateControllerDeps(cfg *config.Config, c client.Client, backend policy.Backend) error {
	if cfg == nil {
		return errors.New("config must not be nil")
	}
	if c == nil {
		return errors.New("kubernetes client must not be nil")
	}
	if backend == nil {
		return errors.New("policy backend must not be nil")
	}
	if backend.Kind() != v1alpha1.PolicyKind(cfg.NetworkPolicyKind) {
		return fmt.Errorf("policy backend kind %q does not match configured NETWORK_POLICY_KIND %q", backend.Kind(), cfg.NetworkPolicyKind)
	}
	return nil
}

// computeEffectiveTTL calculates the grant TTL ceiling for nar according to
// PLAN.md §7.2: min(requestedDuration ?? DefaultGrantTTL, MaxGrantTTL) in ttl
// mode, and MaxGrantTTL as a crash-safety ceiling in turn/session modes.
func computeEffectiveTTL(cfg *config.Config, nar *v1alpha1.NetworkAccessRequest) time.Duration {
	maxTTL := cfg.MaxGrantTTL
	if maxTTL <= 0 {
		return 0
	}
	switch nar.Spec.ValidityMode {
	case v1alpha1.ValidityModeTurn, v1alpha1.ValidityModeSession:
		return maxTTL
	default:
		base := cfg.DefaultGrantTTL
		if nar.Spec.RequestedDuration != nil && nar.Spec.RequestedDuration.Duration > 0 {
			base = nar.Spec.RequestedDuration.Duration
		}
		if base <= 0 {
			base = maxTTL
		}
		return min(base, maxTTL)
	}
}

// effectiveGrantWindow returns the normalized (grantedAt, expiresAt) window for
// an Approved NetworkAccessRequest, always enforcing grantedAt <= now and
// expiresAt <= grantedAt + MaxGrantTTL.
func effectiveGrantWindow(cfg *config.Config, nar *v1alpha1.NetworkAccessRequest, now time.Time) (grantedAt, expiresAt time.Time) {
	nowUTC := now.UTC()
	grantedAt = nowUTC
	if nar.Status.GrantedAt != nil && !nar.Status.GrantedAt.IsZero() {
		grantedAt = nar.Status.GrantedAt.UTC()
		if grantedAt.After(nowUTC) {
			grantedAt = nowUTC
		}
	}

	hardCeiling := grantedAt.Add(cfg.MaxGrantTTL)
	if nar.Status.ExpiresAt != nil && !nar.Status.ExpiresAt.IsZero() {
		expiresAt = nar.Status.ExpiresAt.UTC()
		if expiresAt.After(hardCeiling) {
			expiresAt = hardCeiling
		}
		return grantedAt, expiresAt
	}

	expiresAt = grantedAt.Add(computeEffectiveTTL(cfg, nar))
	if expiresAt.After(hardCeiling) {
		expiresAt = hardCeiling
	}
	return grantedAt, expiresAt
}

// effectiveTerminationTime returns the timestamp from which AUDIT_RETENTION is measured.
func effectiveTerminationTime(nar *v1alpha1.NetworkAccessRequest, fallbackNow time.Time) time.Time {
	if nar.Status.TerminatedAt != nil && !nar.Status.TerminatedAt.IsZero() {
		return nar.Status.TerminatedAt.UTC()
	}
	if !nar.CreationTimestamp.IsZero() {
		return nar.CreationTimestamp.UTC()
	}
	return fallbackNow.UTC()
}

// isPodTerminatedOrMismatched reports whether pod is missing, terminating,
// UID-mismatched, not PodRunning, not enrolled, or bound to a different pod-id.
func isPodTerminatedOrMismatched(cfg *config.Config, pod *corev1.Pod, expectedUID types.UID, expectedPodID string) bool {
	if cfg == nil || pod == nil || expectedUID == "" || expectedPodID == "" {
		return true
	}
	if pod.DeletionTimestamp != nil {
		return true
	}
	if pod.UID != expectedUID {
		return true
	}
	if pod.Status.Phase != corev1.PodRunning {
		return true
	}
	if pod.Labels == nil {
		return true
	}
	if pod.Labels[cfg.LabelKey(config.LabelEnrolledSuffix)] != "true" {
		return true
	}
	if pod.Labels[cfg.LabelKey(config.LabelPodIDSuffix)] != expectedPodID {
		return true
	}
	return false
}

func isManagedByKariNoKagi(obj client.Object) bool {
	if obj == nil {
		return false
	}
	lbls := obj.GetLabels()
	return lbls != nil && lbls[config.ManagedByLabelKey] == config.ManagedByLabelValue
}

// subjectNamespace extracts the bound source Pod namespace from a policy object.
// For namespaced policies this is obj.GetNamespace(); for cluster-scoped
// ClusterNetworkPolicies it is extracted from spec.subject.pods.namespaceSelector.
func subjectNamespace(obj client.Object, namespaced bool) string {
	if obj == nil {
		return ""
	}
	if namespaced {
		return obj.GetNamespace()
	}
	switch cnp := obj.(type) {
	case *cnpv1beta1.ClusterNetworkPolicy:
		if cnp.Spec.Subject.Pods != nil && cnp.Spec.Subject.Pods.NamespaceSelector.MatchLabels != nil {
			return cnp.Spec.Subject.Pods.NamespaceSelector.MatchLabels[k8sMetadataNameKey]
		}
	case *cnpv1alpha2.ClusterNetworkPolicy:
		if cnp.Spec.Subject.Pods != nil && cnp.Spec.Subject.Pods.NamespaceSelector.MatchLabels != nil {
			return cnp.Spec.Subject.Pods.NamespaceSelector.MatchLabels[k8sMetadataNameKey]
		}
	}
	return ""
}

// labelValueAcrossDomains returns the first non-empty label value on obj across
// primary DOMAIN_PREFIX and LEGACY_DOMAIN_PREFIXES for suffix.
func labelValueAcrossDomains(cfg *config.Config, obj client.Object, suffix string) string {
	if obj == nil {
		return ""
	}
	lbls := obj.GetLabels()
	if len(lbls) == 0 {
		return ""
	}
	for _, key := range cfg.AllDomainLabelKeys(suffix) {
		if val := strings.TrimSpace(lbls[key]); val != "" {
			return val
		}
	}
	return ""
}

// canonicalRequestNameLabelValue returns the exact label value that
// policy.PolicyLabels produces for nar.Name (handling >63-char truncation DRYly).
func canonicalRequestNameLabelValue(cfg *config.Config, namespace, name string) string {
	synthetic := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
		},
	}
	return policy.PolicyLabels(cfg, synthetic)[cfg.LabelKey(config.LabelRequestNameSuffix)]
}

func canonicalRequestUIDLabelValue(cfg *config.Config, uid types.UID) string {
	synthetic := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			UID: uid,
		},
	}
	return policy.PolicyLabels(cfg, synthetic)[cfg.LabelKey(config.LabelRequestUIDSuffix)]
}

// policyMatchesNAR reports whether a KariNoKagi-managed policy carries a
// matching request-uid or request-name label (across primary + legacy prefixes)
// and belongs to nar.Namespace.
func policyMatchesNAR(cfg *config.Config, backend policy.Backend, obj client.Object, nar *v1alpha1.NetworkAccessRequest) bool {
	if !isManagedByKariNoKagi(obj) || nar == nil {
		return false
	}
	if policyNS := subjectNamespace(obj, backend.Namespaced()); policyNS != "" && policyNS != nar.Namespace {
		return false
	}
	if obj.GetName() == policy.PolicyName(nar) {
		return true
	}
	if nar.UID != "" {
		uidVal := labelValueAcrossDomains(cfg, obj, config.LabelRequestUIDSuffix)
		if uidVal != "" && (uidVal == string(nar.UID) || uidVal == canonicalRequestUIDLabelValue(cfg, nar.UID)) {
			return true
		}
	}
	nameVal := labelValueAcrossDomains(cfg, obj, config.LabelRequestNameSuffix)
	if nameVal != "" && (nameVal == nar.Name || nameVal == canonicalRequestNameLabelValue(cfg, nar.Namespace, nar.Name)) {
		return true
	}
	return false
}

// deleteChildPolicyOnce issues Delete on the child policy associated with nar
// (and any verified KariNoKagi-managed alternate ChildPolicyRef) and performs
// an immediate Get check. It returns (true, nil) ONLY when all matching child
// policies are confirmed NotFound, or (false, nil) if deletion is still in
// progress (e.g., held by a finalizer) so Reconcile can requeue non-blockingly.
func deleteChildPolicyOnce(
	ctx context.Context,
	c client.Client,
	cfg *config.Config,
	backend policy.Backend,
	nar *v1alpha1.NetworkAccessRequest,
) (bool, error) {
	if nar == nil {
		return true, nil
	}
	ref := backend.ChildPolicyRef(nar)
	primaryKey := client.ObjectKey{Name: ref.Name, Namespace: ref.Namespace}
	deleted, err := deletePolicyKeyOnce(ctx, c, backend, primaryKey)
	if err != nil {
		return false, err
	}

	// Defense-in-depth: if status.childPolicyRef recorded an alternate policy
	// name, only delete it after verifying it is KariNoKagi-managed and owned
	// by this exact NAR (never trusting an arbitrary/tampered ref).
	if nar.Status.ChildPolicyRef != nil && nar.Status.ChildPolicyRef.Name != "" && nar.Status.ChildPolicyRef.Name != ref.Name {
		altNS := ""
		if backend.Namespaced() {
			altNS = nar.Namespace
		}
		altKey := client.ObjectKey{Name: nar.Status.ChildPolicyRef.Name, Namespace: altNS}
		existing := backend.EmptyObject()
		getErr := c.Get(ctx, altKey, existing)
		switch {
		case apierrors.IsNotFound(getErr):
			// Already gone.
		case getErr != nil:
			return false, fmt.Errorf("inspect alternate child policy %s: %w", altKey, getErr)
		case policyMatchesNAR(cfg, backend, existing, nar):
			altDeleted, altErr := deletePolicyKeyOnce(ctx, c, backend, altKey)
			if altErr != nil {
				return false, altErr
			}
			deleted = deleted && altDeleted
		}
	}
	return deleted, nil
}

func deletePolicyKeyOnce(
	ctx context.Context,
	c client.Client,
	backend policy.Backend,
	key client.ObjectKey,
) (bool, error) {
	target := backend.EmptyObject()
	target.SetName(key.Name)
	target.SetNamespace(key.Namespace)

	if err := c.Delete(ctx, target); err != nil && !apierrors.IsNotFound(err) {
		return false, fmt.Errorf("delete child policy %s: %w", key, err)
	}

	check := backend.EmptyObject()
	err := c.Get(ctx, key, check)
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("confirm child policy %s deletion: %w", key, err)
	}
	return false, nil
}

// deleteChildPolicy deletes the concrete network policy associated with nar
// and, when confirm is true, polls until Get confirms NotFound so callers only
// report PolicyApplied=false after deletion is verified.
func deleteChildPolicy(
	ctx context.Context,
	c client.Client,
	cfg *config.Config,
	backend policy.Backend,
	nar *v1alpha1.NetworkAccessRequest,
	confirm bool,
) error {
	if nar == nil {
		return nil
	}
	if !confirm {
		_, err := deleteChildPolicyOnce(ctx, c, cfg, backend, nar)
		return err
	}

	confirmCtx, cancel := context.WithTimeout(ctx, deleteConfirmTimeout)
	defer cancel()

	for {
		deleted, err := deleteChildPolicyOnce(confirmCtx, c, cfg, backend, nar)
		if err != nil {
			return err
		}
		if deleted {
			return nil
		}

		timer := time.NewTimer(deleteConfirmPollInterval)
		select {
		case <-confirmCtx.Done():
			timer.Stop()
			return fmt.Errorf("timed out waiting for child policy deletion for %s/%s: %w", nar.Namespace, nar.Name, confirmCtx.Err())
		case <-timer.C:
		}
	}
}

// syncPolicyObject compares labels, ownerReferences, and wire-format JSON spec
// between existing and desired, mutating existing in place only when drift is
// detected. Wire-format JSON comparison avoids false diffs from unexported
// library cache fields (such as Cilium's EndpointSelector cached string).
func syncPolicyObject(existing, desired client.Object) (bool, error) {
	changed := false

	if !maps.Equal(existing.GetLabels(), desired.GetLabels()) {
		existing.SetLabels(maps.Clone(desired.GetLabels()))
		changed = true
	}

	if !apiequality.Semantic.DeepEqual(existing.GetOwnerReferences(), desired.GetOwnerReferences()) {
		existing.SetOwnerReferences(slices.Clone(desired.GetOwnerReferences()))
		changed = true
	}

	switch e := existing.(type) {
	case *networkingv1.NetworkPolicy:
		d, ok := desired.(*networkingv1.NetworkPolicy)
		if !ok {
			return false, fmt.Errorf("policy type mismatch: existing %T, desired %T", existing, desired)
		}
		same, err := jsonSpecEqual(e.Spec, d.Spec)
		if err != nil {
			return false, err
		}
		if !same {
			e.Spec = *d.Spec.DeepCopy()
			changed = true
		}
	case *ciliumv2.CiliumNetworkPolicy:
		d, ok := desired.(*ciliumv2.CiliumNetworkPolicy)
		if !ok {
			return false, fmt.Errorf("policy type mismatch: existing %T, desired %T", existing, desired)
		}
		sameSpec, err := jsonSpecEqual(e.Spec, d.Spec)
		if err != nil {
			return false, err
		}
		sameSpecs, err := jsonSpecEqual(e.Specs, d.Specs)
		if err != nil {
			return false, err
		}
		if !sameSpec || !sameSpecs {
			e.Spec = d.Spec.DeepCopy()
			e.Specs = d.Specs.DeepCopy()
			changed = true
		}
	case *cnpv1beta1.ClusterNetworkPolicy:
		d, ok := desired.(*cnpv1beta1.ClusterNetworkPolicy)
		if !ok {
			return false, fmt.Errorf("policy type mismatch: existing %T, desired %T", existing, desired)
		}
		same, err := jsonSpecEqual(e.Spec, d.Spec)
		if err != nil {
			return false, err
		}
		if !same {
			e.Spec = *d.Spec.DeepCopy()
			changed = true
		}
	case *cnpv1alpha2.ClusterNetworkPolicy:
		d, ok := desired.(*cnpv1alpha2.ClusterNetworkPolicy)
		if !ok {
			return false, fmt.Errorf("policy type mismatch: existing %T, desired %T", existing, desired)
		}
		same, err := jsonSpecEqual(e.Spec, d.Spec)
		if err != nil {
			return false, err
		}
		if !same {
			e.Spec = *d.Spec.DeepCopy()
			changed = true
		}
	default:
		return false, fmt.Errorf("unsupported policy object type %T", existing)
	}

	return changed, nil
}

func jsonSpecEqual(a, b any) (bool, error) {
	ab, err := json.Marshal(a)
	if err != nil {
		return false, fmt.Errorf("marshal existing policy spec: %w", err)
	}
	bb, err := json.Marshal(b)
	if err != nil {
		return false, fmt.Errorf("marshal desired policy spec: %w", err)
	}
	return bytes.Equal(ab, bb), nil
}
