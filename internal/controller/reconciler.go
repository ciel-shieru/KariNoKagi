package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/review/human"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
)

// NARReconciler reconciles NetworkAccessRequest custom resources into concrete
// Kubernetes/Cilium/ClusterNetworkPolicy grants, dispatches human review alerts
// on the elected leader, enforces REVIEW_TIMEOUT and source-Pod liveness, and
// garbage-collects terminal audit CRs after AUDIT_RETENTION.
type NARReconciler struct {
	cfg      *config.Config
	client   client.Client
	backend  policy.Backend
	notifier Notifier
	prompts  PromptCleaner
	logger   *slog.Logger
	now      func() time.Time
}

// NewNARReconciler constructs a validated NARReconciler.
func NewNARReconciler(cfg *config.Config, c client.Client, backend policy.Backend, opts ...Option) (*NARReconciler, error) {
	if err := validateControllerDeps(cfg, c, backend); err != nil {
		return nil, fmt.Errorf("nar reconciler: %w", err)
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	return &NARReconciler{
		cfg:      cfg,
		client:   c,
		backend:  backend,
		notifier: co.notifier,
		prompts:  co.prompts,
		logger:   co.logger,
		now:      co.now,
	}, nil
}

// SetupWithManager registers the NetworkAccessRequest reconciler, child policy
// watch/ownership, and source Pod termination watch with mgr.
func (r *NARReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if mgr == nil {
		return errors.New("nar reconciler: manager must not be nil")
	}

	b := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.NetworkAccessRequest{}).
		Watches(
			&corev1.Pod{},
			handler.EnqueueRequestsFromMapFunc(r.mapPodToNARRequests),
			builder.WithPredicates(podTerminationPredicate()),
		)

	if r.backend.Namespaced() {
		b = b.Owns(r.backend.EmptyObject())
	} else {
		// Cluster-scoped ClusterNetworkPolicy cannot carry namespaced
		// OwnerReferences; watch KariNoKagi-managed CNPs for drift/deletion.
		b = b.Watches(
			r.backend.EmptyObject(),
			handler.EnqueueRequestsFromMapFunc(r.mapManagedCNPToNARRequests),
			builder.WithPredicates(managedPolicyPredicate()),
		)
	}

	return b.Complete(r)
}

// Reconcile drives a single NetworkAccessRequest toward its desired state.
func (r *NARReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var nar v1alpha1.NetworkAccessRequest
	if err := r.client.Get(ctx, req.NamespacedName, &nar); err != nil {
		if apierrors.IsNotFound(err) {
			if cleanErr := r.cleanupOrphanedPoliciesForRequest(ctx, req.Namespace, req.Name); cleanErr != nil {
				return ctrl.Result{}, cleanErr
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("fetch NetworkAccessRequest %s: %w", req.NamespacedName, err)
	}

	if nar.DeletionTimestamp != nil {
		return r.reconcileDeleting(ctx, &nar)
	}

	// Terminal CRs still undergo child-policy cleanup and AUDIT_RETENTION GC
	// even if NETWORK_POLICY_KIND changed after the decision.
	if nar.Status.Phase.IsTerminal() {
		return r.reconcileTerminal(ctx, &nar)
	}

	// Fail closed on backend kind mismatch: never render or notify for a
	// different NetworkPolicyKind than the active controller backend.
	if nar.Spec.PolicyKind != v1alpha1.PolicyKind(r.cfg.NetworkPolicyKind) {
		return r.failClosedPolicyKindMismatch(ctx, &nar)
	}

	switch nar.Status.Phase {
	case "":
		return r.reconcileEmptyPhase(ctx, &nar)
	case v1alpha1.PhasePendingReview:
		return r.reconcilePendingReview(ctx, &nar)
	case v1alpha1.PhaseApproved:
		return r.reconcileApproved(ctx, &nar)
	default:
		return r.failClosedUnknownPhase(ctx, &nar)
	}
}

func (r *NARReconciler) reconcileDeleting(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) (ctrl.Result, error) {
	deleted, err := deleteChildPolicyOnce(ctx, r.client, r.cfg, r.backend, nar)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !deleted {
		return ctrl.Result{RequeueAfter: deleteConfirmPollInterval}, nil
	}
	r.deletePrompt(ctx, nar.UID)
	r.updateNotifierBestEffort(ctx, nar)
	return ctrl.Result{}, nil
}

func (r *NARReconciler) reconcileEmptyPhase(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) (ctrl.Result, error) {
	// With +kubebuilder:subresource:status enabled, Create strips status until
	// the creator immediately calls Status().Update. Wait up to ReviewTimeout
	// before failing closed so legitimate creations never race with the reconciler.
	now := r.now().UTC()
	deadline := nar.CreationTimestamp.UTC().Add(r.cfg.ReviewTimeout)
	if nar.CreationTimestamp.IsZero() || !now.Before(deadline) {
		return r.transitionToTerminalAndCleanup(ctx, nar, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
			n.Status.Phase = v1alpha1.PhaseDenied
			n.Status.Reviewer = "timeout"
			n.Status.DecisionReason = "request denied: request phase was not initialized before review timeout"
			n.Status.TerminatedAt = &ts
		}, false)
	}
	return ctrl.Result{RequeueAfter: max(deadline.Sub(now), minRequeueDelay)}, nil
}

func (r *NARReconciler) failClosedUnknownPhase(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) (ctrl.Result, error) {
	r.logger.Warn("failing closed on unrecognized NetworkAccessRequest phase",
		slog.String("namespace", nar.Namespace),
		slog.String("request_name", nar.Name),
		slog.String("phase", string(nar.Status.Phase)),
	)
	return r.transitionToTerminalAndCleanup(ctx, nar, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
		n.Status.Phase = v1alpha1.PhaseDenied
		n.Status.Reviewer = "system"
		n.Status.DecisionReason = "request denied: unrecognized request phase"
		n.Status.TerminatedAt = &ts
	}, false)
}

func (r *NARReconciler) failClosedPolicyKindMismatch(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) (ctrl.Result, error) {
	r.logger.Warn("failing closed on policyKind mismatch",
		slog.String("namespace", nar.Namespace),
		slog.String("request_name", nar.Name),
		slog.String("spec_policy_kind", string(nar.Spec.PolicyKind)),
		slog.String("configured_policy_kind", string(r.cfg.NetworkPolicyKind)),
	)
	reason := fmt.Sprintf("policyKind %q does not match active controller backend %q", nar.Spec.PolicyKind, r.cfg.NetworkPolicyKind)
	if nar.Status.Phase == v1alpha1.PhaseApproved {
		return r.transitionToTerminalAndCleanup(ctx, nar, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
			n.Status.Phase = v1alpha1.PhaseRevoked
			n.Status.TerminationReason = v1alpha1.TerminationReasonAdminRevoked
			n.Status.DecisionReason = "request revoked: " + reason
			n.Status.TerminatedAt = &ts
		}, false)
	}
	return r.transitionToTerminalAndCleanup(ctx, nar, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
		n.Status.Phase = v1alpha1.PhaseDenied
		n.Status.Reviewer = "system"
		n.Status.DecisionReason = "request denied: " + reason
		n.Status.TerminatedAt = &ts
	}, nar.Status.NotifiedAt != nil)
}

func (r *NARReconciler) reconcilePendingReview(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) (ctrl.Result, error) {
	now := r.now().UTC()
	deadline := nar.CreationTimestamp.UTC().Add(r.cfg.ReviewTimeout)

	// Enforce REVIEW_TIMEOUT fail-closed.
	if nar.CreationTimestamp.IsZero() || !now.Before(deadline) {
		return r.transitionToTerminalAndCleanup(ctx, nar, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
			n.Status.Phase = v1alpha1.PhaseDenied
			n.Status.Reviewer = "timeout"
			n.Status.DecisionReason = "request denied: human review timed out"
			n.Status.TerminatedAt = &ts
		}, true)
	}

	if nar.Status.NotifiedAt == nil {
		if !r.hasNotifier() {
			return r.transitionToTerminalAndCleanup(ctx, nar, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
				n.Status.Phase = v1alpha1.PhaseDenied
				n.Status.Reviewer = "system"
				n.Status.DecisionReason = "request denied: no human notification providers configured"
				n.Status.TerminatedAt = &ts
			}, false)
		}

		// Generate single-use 256-bit callback token and persist ONLY its
		// SHA-256 hash BEFORE dispatching any signed URL/alert.
		rawToken, sha256Hex, err := human.GenerateCallbackToken()
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("generate human review callback token: %w", err)
		}

		nar.Status.CallbackTokenHash = sha256Hex
		if err := r.client.Status().Update(ctx, nar); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: requeueConflictDelay}, nil
			}
			return ctrl.Result{}, fmt.Errorf("persist callback token hash: %w", err)
		}

		// Privacy invariant: user_prompt is intentionally omitted from external
		// notifier.Alert payloads and stays in RAM for the HTML review card only.
		reviewCardURL := human.ReviewCardURL(r.cfg.PublicBaseURL, nar.Namespace, nar.Name, rawToken)
		alert := notifier.Alert{
			NAR:           nar.DeepCopy(),
			CallbackToken: logging.NewSecret(rawToken),
			ReviewCardURL: reviewCardURL,
			DecideAPIURL:  human.DecideAPIURL(r.cfg.PublicBaseURL, nar.Namespace, nar.Name),
			Presets:       slices.Clone(r.cfg.DenyReasonPresets),
			ExpiresAt:     deadline,
		}

		if err := r.notifier.NotifyAll(ctx, alert); err != nil {
			if errors.Is(err, notifier.ErrNoProvidersConfigured) {
				var latest v1alpha1.NetworkAccessRequest
				if getErr := r.client.Get(ctx, client.ObjectKeyFromObject(nar), &latest); getErr != nil {
					if apierrors.IsNotFound(getErr) {
						return ctrl.Result{}, nil
					}
					return ctrl.Result{}, getErr
				}
				if latest.Status.Phase == v1alpha1.PhasePendingReview {
					return r.transitionToTerminalAndCleanup(ctx, &latest, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
						n.Status.Phase = v1alpha1.PhaseDenied
						n.Status.Reviewer = "system"
						n.Status.DecisionReason = "request denied: no human notification providers configured"
						n.Status.TerminatedAt = &ts
					}, false)
				}
				return ctrl.Result{RequeueAfter: minRequeueDelay}, nil
			}
			r.logger.Warn("failed to dispatch human review alert",
				slog.String("namespace", nar.Namespace),
				slog.String("request_name", nar.Name),
			)
			return ctrl.Result{}, sanitizeNotifyError(err, rawToken, reviewCardURL)
		}

		// Persist NotifiedAt with bounded optimistic-concurrency retries so a
		// benign RV conflict never causes the next reconcile to rotate
		// CallbackTokenHash and re-send duplicate alerts.
		var lastConflict error
		for attempt := range maxConflictRetries {
			var latest v1alpha1.NetworkAccessRequest
			if err := r.client.Get(ctx, client.ObjectKeyFromObject(nar), &latest); err != nil {
				if apierrors.IsNotFound(err) {
					return ctrl.Result{}, nil
				}
				return ctrl.Result{}, fmt.Errorf("re-fetch NetworkAccessRequest after notify: %w", err)
			}
			if latest.Status.Phase != v1alpha1.PhasePendingReview {
				// Operator already decided while NotifyAll was in flight.
				return ctrl.Result{RequeueAfter: minRequeueDelay}, nil
			}
			if latest.Status.NotifiedAt != nil {
				lastConflict = nil
				break
			}
			notified := metav1.NewTime(r.now().UTC())
			latest.Status.NotifiedAt = &notified
			if err := r.client.Status().Update(ctx, &latest); err != nil {
				if apierrors.IsConflict(err) && attempt < maxConflictRetries-1 {
					lastConflict = err
					continue
				}
				return ctrl.Result{}, fmt.Errorf("persist notifiedAt: %w", err)
			}
			lastConflict = nil
			break
		}
		if lastConflict != nil {
			return ctrl.Result{}, fmt.Errorf("persist notifiedAt after retries: %w", lastConflict)
		}

		r.logger.Info("dispatched human review alert",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
		)
	}

	rem := deadline.Sub(r.now().UTC())
	return ctrl.Result{RequeueAfter: max(rem, minRequeueDelay)}, nil
}

// transitionToTerminalAndCleanup commits the terminal phase BEFORE deleting the
// child policy (preventing any concurrent reconcile from re-creating it), then
// deletes the child policy and confirms NotFound before ever clearing
// PolicyApplied=false. If the child policy is still present (e.g., held by a
// finalizer), PolicyApplied stays true and Reconcile requeues cleanly.
func (r *NARReconciler) transitionToTerminalAndCleanup(
	ctx context.Context,
	nar *v1alpha1.NetworkAccessRequest,
	mutate func(n *v1alpha1.NetworkAccessRequest, terminatedAt metav1.Time),
	notifyUpdate bool,
) (ctrl.Result, error) {
	now := r.now().UTC()
	terminated := metav1.NewTime(now)
	hadPolicyApplied := nar.Status.PolicyApplied

	mutate(nar, terminated)
	nar.Status.CallbackTokenHash = ""
	if nar.Status.TerminatedAt == nil || nar.Status.TerminatedAt.IsZero() {
		nar.Status.TerminatedAt = &terminated
	}
	// Preserve PolicyApplied=true until child policy deletion is confirmed NotFound.
	nar.Status.PolicyApplied = hadPolicyApplied

	if err := r.client.Status().Update(ctx, nar); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: requeueConflictDelay}, nil
		}
		return ctrl.Result{}, fmt.Errorf("transition NetworkAccessRequest to %s: %w", nar.Status.Phase, err)
	}

	r.deletePrompt(ctx, nar.UID)
	if notifyUpdate {
		r.updateNotifierBestEffort(ctx, nar)
	}

	deleted, err := deleteChildPolicyOnce(ctx, r.client, r.cfg, r.backend, nar)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !deleted {
		// Child policy still exists (e.g., finalizer); keep PolicyApplied as-is
		// and requeue until NotFound is confirmed in reconcileTerminal.
		return ctrl.Result{RequeueAfter: deleteConfirmPollInterval}, nil
	}

	if hadPolicyApplied {
		if err := r.clearPolicyAppliedConfirmed(ctx, client.ObjectKeyFromObject(nar)); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: requeueConflictDelay}, nil
			}
			return ctrl.Result{}, err
		}
	}

	r.logger.Info("transitioned NetworkAccessRequest to terminal phase",
		slog.String("namespace", nar.Namespace),
		slog.String("request_name", nar.Name),
		slog.String("phase", string(nar.Status.Phase)),
		slog.String("reviewer", nar.Status.Reviewer),
		slog.String("termination_reason", string(nar.Status.TerminationReason)),
	)
	return ctrl.Result{RequeueAfter: r.cfg.AuditRetention}, nil
}

func (r *NARReconciler) clearPolicyAppliedConfirmed(ctx context.Context, key client.ObjectKey) error {
	var lastConflict error
	for attempt := range maxConflictRetries {
		var latest v1alpha1.NetworkAccessRequest
		if err := r.client.Get(ctx, key, &latest); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("re-fetch NetworkAccessRequest %s to clear PolicyApplied: %w", key, err)
		}
		if !latest.Status.PolicyApplied && latest.Status.CallbackTokenHash == "" {
			return nil
		}
		latest.Status.PolicyApplied = false
		latest.Status.CallbackTokenHash = ""
		if err := r.client.Status().Update(ctx, &latest); err != nil {
			if apierrors.IsConflict(err) {
				lastConflict = err
				if attempt < maxConflictRetries-1 {
					continue
				}
				return err
			}
			return fmt.Errorf("clear PolicyApplied on %s: %w", key, err)
		}
		return nil
	}
	return lastConflict
}

func (r *NARReconciler) reconcileApproved(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) (ctrl.Result, error) {
	now := r.now().UTC()
	grantedAt, expiresAt := effectiveGrantWindow(r.cfg, nar, now)

	// 1. Verify source Pod is Running, enrolled, and matches both UID and pod-id.
	podDead, err := r.isSourcePodDead(ctx, nar)
	if err != nil {
		return ctrl.Result{}, err
	}
	if podDead {
		return r.transitionToTerminalAndCleanup(ctx, nar, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
			n.Status.Phase = v1alpha1.PhaseRevoked
			n.Status.TerminationReason = v1alpha1.TerminationReasonPodTerminated
			n.Status.TerminatedAt = &ts
		}, false)
	}

	// 2. Enforce hard grant TTL expiry ceiling.
	if !now.Before(expiresAt) {
		return r.transitionToTerminalAndCleanup(ctx, nar, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
			granted := metav1.NewTime(grantedAt)
			expires := metav1.NewTime(expiresAt)
			n.Status.Phase = v1alpha1.PhaseExpired
			n.Status.TerminationReason = v1alpha1.TerminationReasonTTLExpired
			if n.Status.GrantedAt == nil || n.Status.GrantedAt.IsZero() {
				n.Status.GrantedAt = &granted
			}
			if n.Status.ExpiresAt == nil || n.Status.ExpiresAt.IsZero() {
				n.Status.ExpiresAt = &expires
			}
			n.Status.TerminatedAt = &ts
		}, false)
	}

	// 3. Render and idempotently reconcile the child network policy.
	desired, renderErr := r.backend.Render(nar)
	if renderErr != nil {
		return r.transitionToTerminalAndCleanup(ctx, nar, func(n *v1alpha1.NetworkAccessRequest, ts metav1.Time) {
			n.Status.Phase = v1alpha1.PhaseRevoked
			n.Status.TerminationReason = v1alpha1.TerminationReasonAdminRevoked
			n.Status.DecisionReason = "request revoked: invalid policy specification: " + renderErr.Error()
			n.Status.TerminatedAt = &ts
		}, false)
	}
	if err := r.ensureChildPolicy(ctx, desired); err != nil {
		return ctrl.Result{}, err
	}

	// 4. Idempotently update status ONLY when fields actually changed.
	wantRef := r.backend.ChildPolicyRef(nar)
	statusChanged := !nar.Status.PolicyApplied ||
		nar.Status.ChildPolicyRef == nil ||
		*nar.Status.ChildPolicyRef != wantRef ||
		nar.Status.GrantedAt == nil ||
		!nar.Status.GrantedAt.UTC().Equal(grantedAt) ||
		nar.Status.ExpiresAt == nil ||
		!nar.Status.ExpiresAt.UTC().Equal(expiresAt) ||
		nar.Status.CallbackTokenHash != ""

	if statusChanged {
		granted := metav1.NewTime(grantedAt)
		expires := metav1.NewTime(expiresAt)
		nar.Status.PolicyApplied = true
		nar.Status.ChildPolicyRef = &wantRef
		nar.Status.GrantedAt = &granted
		nar.Status.ExpiresAt = &expires
		nar.Status.CallbackTokenHash = ""
		if err := r.client.Status().Update(ctx, nar); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: requeueConflictDelay}, nil
			}
			return ctrl.Result{}, fmt.Errorf("update Approved NetworkAccessRequest status: %w", err)
		}
	}

	// Wipe any lingering RAM prompt once approved.
	r.deletePrompt(ctx, nar.UID)

	rem := expiresAt.Sub(r.now().UTC())
	return ctrl.Result{RequeueAfter: max(rem, minRequeueDelay)}, nil
}

func (r *NARReconciler) isSourcePodDead(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) (bool, error) {
	if nar.Spec.SourcePod.Name == "" || nar.Spec.SourcePod.UID == "" || nar.Spec.SourcePod.PodID == "" {
		return true, nil
	}
	var pod corev1.Pod
	key := client.ObjectKey{Namespace: nar.Namespace, Name: nar.Spec.SourcePod.Name}
	if err := r.client.Get(ctx, key, &pod); err != nil {
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, fmt.Errorf("lookup source pod %s: %w", key, err)
	}
	return isPodTerminatedOrMismatched(r.cfg, &pod, nar.Spec.SourcePod.UID, nar.Spec.SourcePod.PodID), nil
}

func (r *NARReconciler) ensureChildPolicy(ctx context.Context, desired client.Object) error {
	key := client.ObjectKey{Name: desired.GetName(), Namespace: desired.GetNamespace()}
	existing := r.backend.EmptyObject()
	err := r.client.Get(ctx, key, existing)
	if apierrors.IsNotFound(err) {
		createErr := r.client.Create(ctx, desired)
		if createErr == nil {
			return nil
		}
		if !apierrors.IsAlreadyExists(createErr) {
			return fmt.Errorf("create child policy %s: %w", key, createErr)
		}
		// Lost create race: fetch existing object and fall through to drift sync.
		existing = r.backend.EmptyObject()
		if getErr := r.client.Get(ctx, key, existing); getErr != nil {
			return fmt.Errorf("fetch existing child policy %s after AlreadyExists: %w", key, getErr)
		}
	} else if err != nil {
		return fmt.Errorf("get child policy %s: %w", key, err)
	}

	changed, err := syncPolicyObject(existing, desired)
	if err != nil {
		return fmt.Errorf("sync child policy %s: %w", key, err)
	}
	if !changed {
		return nil
	}
	if err := r.client.Update(ctx, existing); err != nil {
		return fmt.Errorf("update drifted child policy %s: %w", key, err)
	}
	return nil
}

func (r *NARReconciler) reconcileTerminal(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) (ctrl.Result, error) {
	// Gate BOTH PolicyApplied=false AND AUDIT_RETENTION CR deletion on
	// confirmed NotFound of the child policy so a finalizer-held policy is
	// never orphaned or falsely reported as removed.
	deleted, err := deleteChildPolicyOnce(ctx, r.client, r.cfg, r.backend, nar)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !deleted {
		return ctrl.Result{RequeueAfter: deleteConfirmPollInterval}, nil
	}
	r.deletePrompt(ctx, nar.UID)

	if nar.Status.PolicyApplied || nar.Status.CallbackTokenHash != "" {
		nar.Status.PolicyApplied = false
		nar.Status.CallbackTokenHash = ""
		if err := r.client.Status().Update(ctx, nar); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: requeueConflictDelay}, nil
			}
			return ctrl.Result{}, fmt.Errorf("clear terminal NetworkAccessRequest status fields: %w", err)
		}
	}

	now := r.now().UTC()
	termAt := effectiveTerminationTime(nar, now)
	deleteAt := termAt.Add(r.cfg.AuditRetention)
	if !now.Before(deleteAt) {
		if err := client.IgnoreNotFound(r.client.Delete(ctx, nar)); err != nil {
			return ctrl.Result{}, fmt.Errorf("delete expired audit NetworkAccessRequest %s/%s: %w", nar.Namespace, nar.Name, err)
		}
		return ctrl.Result{}, nil
	}

	return ctrl.Result{RequeueAfter: max(deleteAt.Sub(now), minRequeueDelay)}, nil
}

// sanitizeNotifyError ensures raw callback tokens or signed review card URLs
// never leak into controller-runtime error logs even if a Notifier echoes them.
func sanitizeNotifyError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" && strings.Contains(msg, s) {
			return errors.New("dispatch human review alert failed (error redacted)")
		}
	}
	return fmt.Errorf("dispatch human review alert: %w", err)
}

// cleanupOrphanedPoliciesForRequest removes any KariNoKagi-managed child policy
// left behind after a NetworkAccessRequest CR was deleted (especially
// cluster-scoped ClusterNetworkPolicy objects without OwnerReferences),
// matching across primary DOMAIN_PREFIX and LEGACY_DOMAIN_PREFIXES while
// strictly isolating other namespaces.
func (r *NARReconciler) cleanupOrphanedPoliciesForRequest(ctx context.Context, namespace, name string) error {
	synthetic := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
		},
	}
	expectedPolicyName := policy.PolicyName(synthetic)
	canonicalNameLabel := canonicalRequestNameLabelValue(r.cfg, namespace, name)

	list := r.backend.EmptyList()
	listOpts := []client.ListOption{
		client.MatchingLabels(config.ManagedByLabels()),
	}
	if r.backend.Namespaced() && namespace != "" {
		listOpts = append(listOpts, client.InNamespace(namespace))
	}
	if err := r.client.List(ctx, list, listOpts...); err != nil {
		return fmt.Errorf("list managed policies for orphan cleanup %s/%s: %w", namespace, name, err)
	}

	items, err := meta.ExtractList(list)
	if err != nil {
		return fmt.Errorf("extract policy list for orphan cleanup: %w", err)
	}

	var errs []error
	for _, item := range items {
		obj, ok := item.(client.Object)
		if !ok || !isManagedByKariNoKagi(obj) {
			continue
		}

		// Strictly enforce namespace isolation so deleting ns-b/req-1 NEVER
		// deletes an active ClusterNetworkPolicy belonging to ns-a/req-1.
		policyNS := subjectNamespace(obj, r.backend.Namespaced())
		if policyNS != "" && namespace != "" && policyNS != namespace {
			continue
		}

		nameMatches := obj.GetName() == expectedPolicyName
		if !nameMatches {
			labelName := labelValueAcrossDomains(r.cfg, obj, config.LabelRequestNameSuffix)
			if labelName != "" && (labelName == name || labelName == canonicalNameLabel) {
				// For cluster-scoped policies whose Subject.Pods namespace was
				// missing/unparseable, require exact expectedPolicyName match
				// to avoid cross-namespace deletion.
				if r.backend.Namespaced() || policyNS == namespace {
					nameMatches = true
				}
			}
		}
		if !nameMatches {
			continue
		}

		if err := client.IgnoreNotFound(r.client.Delete(ctx, obj)); err != nil {
			errs = append(errs, fmt.Errorf("delete orphaned policy %s/%s: %w", obj.GetNamespace(), obj.GetName(), err))
		}
	}
	return errors.Join(errs...)
}

func (r *NARReconciler) hasNotifier() bool {
	return r.notifier != nil && r.notifier.HasProviders()
}

func (r *NARReconciler) deletePrompt(ctx context.Context, narUID types.UID) {
	if r.prompts != nil && narUID != "" {
		r.prompts.DeletePromptAll(ctx, narUID)
	}
}

func (r *NARReconciler) updateNotifierBestEffort(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) {
	if r.notifier == nil || nar == nil {
		return
	}
	if err := r.notifier.UpdateAll(ctx, nar.DeepCopy()); err != nil {
		r.logger.Warn("failed to update interactive review notification",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("phase", string(nar.Status.Phase)),
		)
	}
}

// mapPodToNARRequests maps Pod delete/terminating/inactive events to all active
// NetworkAccessRequest CRs in the Pod's namespace matching Spec.SourcePod.UID.
func (r *NARReconciler) mapPodToNARRequests(ctx context.Context, obj client.Object) []reconcile.Request {
	pod, ok := obj.(*corev1.Pod)
	if !ok || pod == nil || pod.UID == "" || pod.Namespace == "" {
		return nil
	}

	var list v1alpha1.NetworkAccessRequestList
	if err := r.client.List(ctx, &list, client.InNamespace(pod.Namespace)); err != nil {
		r.logger.Warn("failed to list NetworkAccessRequests for pod event",
			slog.String("namespace", pod.Namespace),
			slog.String("pod", pod.Name),
		)
		return nil
	}

	reqs := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		nar := &list.Items[i]
		if nar.Status.Phase != v1alpha1.PhaseApproved {
			continue
		}
		if nar.Spec.SourcePod.UID != pod.UID {
			continue
		}
		reqs = append(reqs, reconcile.Request{
			NamespacedName: types.NamespacedName{
				Namespace: nar.Namespace,
				Name:      nar.Name,
			},
		})
	}
	return reqs
}

func (r *NARReconciler) mapManagedCNPToNARRequests(_ context.Context, obj client.Object) []reconcile.Request {
	if !isManagedByKariNoKagi(obj) {
		return nil
	}
	ns := subjectNamespace(obj, false)
	name := labelValueAcrossDomains(r.cfg, obj, config.LabelRequestNameSuffix)
	if ns == "" || name == "" {
		return nil
	}
	return []reconcile.Request{
		{
			NamespacedName: types.NamespacedName{
				Namespace: ns,
				Name:      name,
			},
		},
	}
}

func isPodInactiveForGrant(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	return pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning
}

func podTerminationPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool {
			pod, ok := e.Object.(*corev1.Pod)
			return ok && isPodInactiveForGrant(pod)
		},
		UpdateFunc: func(e event.UpdateEvent) bool {
			newPod, ok := e.ObjectNew.(*corev1.Pod)
			return ok && isPodInactiveForGrant(newPod)
		},
		DeleteFunc: func(_ event.DeleteEvent) bool {
			return true
		},
		GenericFunc: func(_ event.GenericEvent) bool {
			return false
		},
	}
}

func managedPolicyPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(_ event.CreateEvent) bool {
			return false
		},
		UpdateFunc: func(e event.UpdateEvent) bool {
			return isManagedByKariNoKagi(e.ObjectNew)
		},
		DeleteFunc: func(e event.DeleteEvent) bool {
			return isManagedByKariNoKagi(e.Object)
		},
		GenericFunc: func(_ event.GenericEvent) bool {
			return false
		},
	}
}
