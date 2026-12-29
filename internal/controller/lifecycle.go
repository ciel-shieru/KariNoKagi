package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/policy"
)

// LifecycleManager provides shared, idempotent, caller-scoped grant revocation
// used by both the MCP revoke_network_access tool and /api/v1/lifecycle/* hooks.
type LifecycleManager struct {
	cfg      *config.Config
	client   client.Client
	backend  policy.Backend
	notifier Notifier
	prompts  PromptCleaner
	logger   *slog.Logger
	now      func() time.Time
}

// NewLifecycleManager constructs a validated LifecycleManager.
func NewLifecycleManager(cfg *config.Config, c client.Client, backend policy.Backend, opts ...Option) (*LifecycleManager, error) {
	if err := validateControllerDeps(cfg, c, backend); err != nil {
		return nil, fmt.Errorf("lifecycle manager: %w", err)
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	return &LifecycleManager{
		cfg:      cfg,
		client:   c,
		backend:  backend,
		notifier: co.notifier,
		prompts:  co.prompts,
		logger:   co.logger,
		now:      co.now,
	}, nil
}

// RevokeRequest verifies strict ownership (namespace + sourcePod.UID),
// idempotently transitions PendingReview/Approved -> Revoked, immediately
// deletes and confirms removal of the child network policy so PolicyApplied is
// only cleared after deletion is verified, wipes RAM prompts, and updates
// interactive alerts when revoking a PendingReview request.
func (m *LifecycleManager) RevokeRequest(
	ctx context.Context,
	callerNamespace string,
	callerPodUID types.UID,
	requestName string,
	reason v1alpha1.TerminationReason,
) (*v1alpha1.NetworkAccessRequest, error) {
	if callerNamespace == "" || callerNamespace != strings.TrimSpace(callerNamespace) ||
		callerPodUID == "" || string(callerPodUID) != strings.TrimSpace(string(callerPodUID)) ||
		requestName == "" || requestName != strings.TrimSpace(requestName) {
		return nil, fmt.Errorf("%w: namespace, pod UID, and request name must be non-empty without surrounding whitespace", ErrInvalidArgument)
	}
	if !isValidRevocationReason(reason) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidTerminationReason, reason)
	}

	key := client.ObjectKey{Namespace: callerNamespace, Name: requestName}

	var (
		nar           v1alpha1.NetworkAccessRequest
		previousPhase v1alpha1.RequestPhase
		committed     bool
	)

	// Step 1: Atomically verify ownership and transition phase to Revoked BEFORE
	// deleting the child policy so the reconciler can never recreate it mid-revoke.
	for attempt := range maxConflictRetries {
		nar = v1alpha1.NetworkAccessRequest{}
		if err := m.client.Get(ctx, key, &nar); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, ErrRequestNotFound
			}
			return nil, fmt.Errorf("fetch NetworkAccessRequest %s: %w", key, err)
		}

		// Fail-closed strict caller Pod isolation.
		if nar.Namespace != callerNamespace || nar.Spec.SourcePod.UID != callerPodUID {
			return nil, ErrForbidden
		}

		previousPhase = nar.Status.Phase
		if nar.Status.Phase.IsTerminal() {
			committed = true
			break
		}

		now := m.now().UTC()
		terminated := metav1.NewTime(now)
		nar.Status.Phase = v1alpha1.PhaseRevoked
		nar.Status.TerminationReason = reason
		nar.Status.CallbackTokenHash = ""
		nar.Status.TerminatedAt = &terminated

		if err := m.client.Status().Update(ctx, &nar); err != nil {
			if apierrors.IsConflict(err) && attempt < maxConflictRetries-1 {
				continue
			}
			return nil, fmt.Errorf("mark NetworkAccessRequest %s revoked: %w", key, err)
		}
		committed = true
		break
	}
	if !committed {
		return nil, fmt.Errorf("mark NetworkAccessRequest %s revoked: exceeded conflict retries", key)
	}

	// Step 2: Immediately delete child policy and confirm NotFound before
	// ever reporting PolicyApplied == false.
	if err := deleteChildPolicy(ctx, m.client, m.cfg, m.backend, &nar, true); err != nil {
		return nil, err
	}

	// Step 3: Clear PolicyApplied and CallbackTokenHash once deletion is confirmed.
	if nar.Status.PolicyApplied || nar.Status.CallbackTokenHash != "" {
		for attempt := range maxConflictRetries {
			var latest v1alpha1.NetworkAccessRequest
			if err := m.client.Get(ctx, key, &latest); err != nil {
				if apierrors.IsNotFound(err) {
					break
				}
				return nil, fmt.Errorf("re-fetch NetworkAccessRequest %s after policy deletion: %w", key, err)
			}
			if !latest.Status.PolicyApplied && latest.Status.CallbackTokenHash == "" {
				nar = latest
				break
			}
			latest.Status.PolicyApplied = false
			latest.Status.CallbackTokenHash = ""
			if err := m.client.Status().Update(ctx, &latest); err != nil {
				if apierrors.IsConflict(err) && attempt < maxConflictRetries-1 {
					continue
				}
				return nil, fmt.Errorf("clear PolicyApplied on %s: %w", key, err)
			}
			nar = latest
			break
		}
	}

	// Step 4: Wipe RAM prompt across local + sibling peers.
	if m.prompts != nil && nar.UID != "" {
		m.prompts.DeletePromptAll(ctx, nar.UID)
	}

	// Step 5: If revoking a PendingReview request, update interactive alerts.
	if previousPhase == v1alpha1.PhasePendingReview && m.notifier != nil {
		if err := m.notifier.UpdateAll(ctx, nar.DeepCopy()); err != nil {
			m.logger.Warn("failed to update interactive notification after revocation",
				slog.String("namespace", nar.Namespace),
				slog.String("request_name", nar.Name),
			)
		}
	}

	m.logger.Info("revoked NetworkAccessRequest",
		slog.String("namespace", nar.Namespace),
		slog.String("request_name", nar.Name),
		slog.String("reason", string(nar.Status.TerminationReason)),
	)

	return nar.DeepCopy(), nil
}

// RevokeSession revokes ONLY non-terminal grants in callerNamespace matching
// exact (callerPodUID, sessionID, mode), strictly preserving sibling sessions
// in the same Pod, other validity modes, and other Pods.
func (m *LifecycleManager) RevokeSession(
	ctx context.Context,
	callerNamespace string,
	callerPodUID types.UID,
	sessionID string,
	mode v1alpha1.ValidityMode,
) (int, error) {
	if callerNamespace == "" || callerNamespace != strings.TrimSpace(callerNamespace) ||
		callerPodUID == "" || string(callerPodUID) != strings.TrimSpace(string(callerPodUID)) {
		return 0, fmt.Errorf("%w: namespace and pod UID must be non-empty without surrounding whitespace", ErrInvalidArgument)
	}
	if sessionID == "" || sessionID != strings.TrimSpace(sessionID) {
		return 0, ErrInvalidSessionID
	}

	var reason v1alpha1.TerminationReason
	switch mode {
	case v1alpha1.ValidityModeTurn:
		reason = v1alpha1.TerminationReasonTurnEnded
	case v1alpha1.ValidityModeSession:
		reason = v1alpha1.TerminationReasonSessionEnded
	default:
		return 0, fmt.Errorf("%w: %q", ErrInvalidValidityMode, mode)
	}

	var list v1alpha1.NetworkAccessRequestList
	if err := m.client.List(ctx, &list, client.InNamespace(callerNamespace)); err != nil {
		return 0, fmt.Errorf("list NetworkAccessRequests in %s: %w", callerNamespace, err)
	}

	revokedCount := 0
	var errs []error
	for i := range list.Items {
		nar := &list.Items[i]
		if nar.Status.Phase.IsTerminal() {
			continue
		}
		if nar.Spec.SourcePod.UID != callerPodUID {
			continue
		}
		if nar.Spec.SourcePod.SessionID != sessionID {
			continue
		}
		if nar.Spec.ValidityMode != mode {
			continue
		}

		updated, err := m.RevokeRequest(ctx, callerNamespace, callerPodUID, nar.Name, reason)
		if err != nil {
			if errors.Is(err, ErrRequestNotFound) {
				continue
			}
			errs = append(errs, fmt.Errorf("revoke %s/%s: %w", callerNamespace, nar.Name, err))
			continue
		}
		if updated != nil && updated.Status.Phase == v1alpha1.PhaseRevoked && updated.Status.TerminationReason == reason {
			revokedCount++
		}
	}

	return revokedCount, errors.Join(errs...)
}

func isValidRevocationReason(reason v1alpha1.TerminationReason) bool {
	switch reason {
	case v1alpha1.TerminationReasonAgentRevoked,
		v1alpha1.TerminationReasonAdminRevoked,
		v1alpha1.TerminationReasonTurnEnded,
		v1alpha1.TerminationReasonSessionEnded,
		v1alpha1.TerminationReasonPodTerminated:
		return true
	default:
		return false
	}
}
