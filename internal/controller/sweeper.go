package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/policy"
)

// Sweeper is a leader-elected periodic background runnable that catches missed
// review timeouts, expired grants, terminated source Pods, AUDIT_RETENTION CR
// deletions, and orphaned KariNoKagi-managed network policies across both
// primary DOMAIN_PREFIX and LEGACY_DOMAIN_PREFIXES.
type Sweeper struct {
	cfg        *config.Config
	client     client.Client
	backend    policy.Backend
	reconciler *NARReconciler
	logger     *slog.Logger
	now        func() time.Time
	interval   time.Duration
}

var (
	_ manager.Runnable               = (*Sweeper)(nil)
	_ manager.LeaderElectionRunnable = (*Sweeper)(nil)
)

// NewSweeper constructs a validated leader-elected Sweeper.
func NewSweeper(
	cfg *config.Config,
	c client.Client,
	backend policy.Backend,
	reconciler *NARReconciler,
	opts ...Option,
) (*Sweeper, error) {
	if err := validateControllerDeps(cfg, c, backend); err != nil {
		return nil, fmt.Errorf("sweeper: %w", err)
	}
	if reconciler == nil {
		return nil, errors.New("sweeper: reconciler must not be nil")
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	return &Sweeper{
		cfg:        cfg,
		client:     c,
		backend:    backend,
		reconciler: reconciler,
		logger:     co.logger,
		now:        co.now,
		interval:   co.sweepInterval,
	}, nil
}

// NeedLeaderElection returns true so only the elected leader executes sweeps.
func (s *Sweeper) NeedLeaderElection() bool {
	return true
}

// Start runs an immediate sweep on leader startup and repeats every interval
// until ctx is canceled.
func (s *Sweeper) Start(ctx context.Context) error {
	if err := s.SweepOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
		s.logger.Warn("initial controller sweep completed with errors", slog.String("error", err.Error()))
	}

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := s.SweepOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
				s.logger.Warn("periodic controller sweep completed with errors", slog.String("error", err.Error()))
			}
		}
	}
}

// SweepOnce performs a single full pass over all NetworkAccessRequest CRs and
// all KariNoKagi-managed network policies across the active backend.
func (s *Sweeper) SweepOnce(ctx context.Context) error {
	var errs []error

	if err := s.sweepRequests(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := s.sweepOrphanedPolicies(ctx); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

func (s *Sweeper) sweepRequests(ctx context.Context) error {
	var list v1alpha1.NetworkAccessRequestList
	if err := s.client.List(ctx, &list); err != nil {
		return fmt.Errorf("sweep list NetworkAccessRequests: %w", err)
	}

	now := s.now().UTC()
	var errs []error
	for i := range list.Items {
		nar := &list.Items[i]
		if !s.needsReconcile(ctx, nar, now) {
			continue
		}
		req := ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: nar.Namespace,
				Name:      nar.Name,
			},
		}
		if _, err := s.reconciler.Reconcile(ctx, req); err != nil {
			errs = append(errs, fmt.Errorf("sweep reconcile %s/%s: %w", nar.Namespace, nar.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Sweeper) needsReconcile(ctx context.Context, nar *v1alpha1.NetworkAccessRequest, now time.Time) bool {
	if nar.DeletionTimestamp != nil {
		return true
	}
	if !nar.Status.Phase.IsTerminal() && nar.Spec.PolicyKind != v1alpha1.PolicyKind(s.cfg.NetworkPolicyKind) {
		return true
	}
	switch nar.Status.Phase {
	case "":
		deadline := nar.CreationTimestamp.UTC().Add(s.cfg.ReviewTimeout)
		return nar.CreationTimestamp.IsZero() || !now.Before(deadline)
	case v1alpha1.PhasePendingReview:
		if nar.Status.NotifiedAt == nil {
			return true
		}
		deadline := nar.CreationTimestamp.UTC().Add(s.cfg.ReviewTimeout)
		return nar.CreationTimestamp.IsZero() || !now.Before(deadline)
	case v1alpha1.PhaseApproved:
		_, expiresAt := effectiveGrantWindow(s.cfg, nar, now)
		if !now.Before(expiresAt) || !nar.Status.PolicyApplied {
			return true
		}
		podDead, err := s.reconciler.isSourcePodDead(ctx, nar)
		return err != nil || podDead
	default:
		if !nar.Status.Phase.IsTerminal() {
			return true
		}
		if nar.Status.PolicyApplied || nar.Status.CallbackTokenHash != "" {
			return true
		}
		termAt := effectiveTerminationTime(nar, now)
		return !now.Before(termAt.Add(s.cfg.AuditRetention))
	}
}

func (s *Sweeper) sweepOrphanedPolicies(ctx context.Context) error {
	var narList v1alpha1.NetworkAccessRequestList
	if err := s.client.List(ctx, &narList); err != nil {
		return fmt.Errorf("sweep list NetworkAccessRequests for orphan check: %w", err)
	}

	activeByUID := make(map[string]*v1alpha1.NetworkAccessRequest, len(narList.Items))
	activeByKey := make(map[client.ObjectKey]*v1alpha1.NetworkAccessRequest, len(narList.Items))
	activeByPolicyKey := make(map[client.ObjectKey]*v1alpha1.NetworkAccessRequest, len(narList.Items))

	for i := range narList.Items {
		nar := &narList.Items[i]
		if nar.DeletionTimestamp != nil || nar.Status.Phase != v1alpha1.PhaseApproved {
			continue
		}
		if nar.UID != "" {
			activeByUID[string(nar.UID)] = nar
			activeByUID[canonicalRequestUIDLabelValue(s.cfg, nar.UID)] = nar
		}
		activeByKey[client.ObjectKey{Namespace: nar.Namespace, Name: nar.Name}] = nar
		canonName := canonicalRequestNameLabelValue(s.cfg, nar.Namespace, nar.Name)
		activeByKey[client.ObjectKey{Namespace: nar.Namespace, Name: canonName}] = nar

		ref := s.backend.ChildPolicyRef(nar)
		activeByPolicyKey[client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}] = nar
	}

	polList := s.backend.EmptyList()
	if err := s.client.List(ctx, polList, client.MatchingLabels(config.ManagedByLabels())); err != nil {
		return fmt.Errorf("sweep list managed policies: %w", err)
	}

	items, err := meta.ExtractList(polList)
	if err != nil {
		return fmt.Errorf("sweep extract managed policy list: %w", err)
	}

	var errs []error
	for _, item := range items {
		obj, ok := item.(client.Object)
		if !ok || !isManagedByKariNoKagi(obj) {
			continue
		}

		if s.hasActiveOwner(ctx, obj, activeByUID, activeByKey, activeByPolicyKey) {
			continue
		}

		s.logger.Info("deleting orphaned KariNoKagi-managed network policy",
			slog.String("policy_namespace", obj.GetNamespace()),
			slog.String("policy_name", obj.GetName()),
		)
		if err := client.IgnoreNotFound(s.client.Delete(ctx, obj)); err != nil {
			errs = append(errs, fmt.Errorf("delete orphaned policy %s/%s: %w", obj.GetNamespace(), obj.GetName(), err))
		}
	}

	return errors.Join(errs...)
}

func (s *Sweeper) hasActiveOwner(
	ctx context.Context,
	obj client.Object,
	activeByUID map[string]*v1alpha1.NetworkAccessRequest,
	activeByKey map[client.ObjectKey]*v1alpha1.NetworkAccessRequest,
	activeByPolicyKey map[client.ObjectKey]*v1alpha1.NetworkAccessRequest,
) bool {
	reqUID := labelValueAcrossDomains(s.cfg, obj, config.LabelRequestUIDSuffix)
	reqName := labelValueAcrossDomains(s.cfg, obj, config.LabelRequestNameSuffix)
	policyNS := subjectNamespace(obj, s.backend.Namespaced())

	// 1. Check snapshot index by exact request UID (primary + legacy prefixes).
	if reqUID != "" {
		if nar, ok := activeByUID[reqUID]; ok {
			if policyNS == "" || nar.Namespace == policyNS {
				return true
			}
		}
	}

	// 2. Check snapshot index by (namespace, request-name) ONLY if policy has no
	// conflicting request-uid (guards against same-name NAR delete + recreate).
	if reqUID == "" && reqName != "" && policyNS != "" {
		if _, ok := activeByKey[client.ObjectKey{Namespace: policyNS, Name: reqName}]; ok {
			return true
		}
	}

	// 3. Check deterministic PolicyName match if policy has no conflicting UID.
	if nar, ok := activeByPolicyKey[client.ObjectKey{Namespace: obj.GetNamespace(), Name: obj.GetName()}]; ok {
		if reqUID == "" || reqUID == string(nar.UID) || reqUID == canonicalRequestUIDLabelValue(s.cfg, nar.UID) {
			return true
		}
	}

	// 4. Race-safety double-check against live API server before deleting in
	// case an Approved NAR + child policy were created concurrently between
	// listing NARs and listing policies.
	if reqName != "" && policyNS != "" {
		var live v1alpha1.NetworkAccessRequest
		err := s.client.Get(ctx, client.ObjectKey{Namespace: policyNS, Name: reqName}, &live)
		if err == nil {
			if live.DeletionTimestamp == nil && live.Status.Phase == v1alpha1.PhaseApproved {
				if reqUID == "" || reqUID == string(live.UID) || reqUID == canonicalRequestUIDLabelValue(s.cfg, live.UID) {
					return true
				}
			}
			return false
		}
		if !apierrors.IsNotFound(err) {
			// Fail safe on transient lookup error during double-check: skip
			// deleting this policy until the next sweep can confirm.
			return true
		}
	}

	return false
}
