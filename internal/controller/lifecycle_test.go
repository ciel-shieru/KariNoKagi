package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
)

func TestNewLifecycleManagerValidation(t *testing.T) {
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	k8sClient := newFakeClient(t, interceptor.Funcs{})

	if _, err := NewLifecycleManager(nil, k8sClient, backend); err == nil {
		t.Fatal("expected error for nil config")
	}
	if _, err := NewLifecycleManager(cfg, nil, backend); err == nil {
		t.Fatal("expected error for nil client")
	}
	if _, err := NewLifecycleManager(cfg, k8sClient, nil); err == nil {
		t.Fatal("expected error for nil backend")
	}
}

func TestLifecycleRevokeRequestCrossPodForbidden(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-pod-a", "nar-uid-a", "pod-a", "pod-uid-a", podID, "sess-a", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	nar.Status.PolicyApplied = true
	child, err := backend.Render(nar)
	if err != nil {
		t.Fatalf("Render() error: %v", err)
	}

	k8sClient := newFakeClient(t, interceptor.Funcs{}, nar, child)
	lm, err := NewLifecycleManager(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewLifecycleManager() error: %v", err)
	}

	// Pod B tries to revoke Pod A's grant -> MUST fail closed with ErrForbidden.
	if _, err := lm.RevokeRequest(t.Context(), "agent-ns", "pod-uid-b", "nar-pod-a", v1alpha1.TerminationReasonAgentRevoked); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden on cross-pod revocation, got %v", err)
	}

	// Cross-namespace attempt -> ErrRequestNotFound.
	if _, err := lm.RevokeRequest(t.Context(), "other-ns", "pod-uid-a", "nar-pod-a", v1alpha1.TerminationReasonAgentRevoked); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("expected ErrRequestNotFound on cross-namespace revocation, got %v", err)
	}

	// Verify Pod A's grant and policy are completely untouched.
	var live v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(nar), &live); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if live.Status.Phase != v1alpha1.PhaseApproved || !live.Status.PolicyApplied {
		t.Errorf("Pod A grant was unexpectedly mutated: phase=%q applied=%v", live.Status.Phase, live.Status.PolicyApplied)
	}
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(child), backend.EmptyObject()); err != nil {
		t.Fatalf("expected Pod A child policy to survive cross-pod attempt, got %v", err)
	}
}

func TestLifecycleRevokeRequestAllBackendsAndPendingReview(t *testing.T) {
	kinds := []config.NetworkPolicyKind{
		config.PolicyKindKubernetes,
		config.PolicyKindCilium,
		config.PolicyKindKubeNetworkPolicies,
	}

	for _, kind := range kinds {
		t.Run(string(kind)+"-approved", func(t *testing.T) {
			baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
			clk := newFakeClock(baseTime)
			cfg := newTestConfig(t, kind)
			backend := newTestBackend(t, cfg)
			podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

			nar := newTestNAR(v1alpha1.PolicyKind(kind), "agent-ns", "nar-rev", "nar-uid-rev", "pod-a", "pod-uid-a", podID, "sess-1", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
			nar.Status.PolicyApplied = true
			nar.Status.CallbackTokenHash = strings.Repeat("c", 64)
			child, err := backend.Render(nar)
			if err != nil {
				t.Fatalf("Render() error: %v", err)
			}

			k8sClient := newFakeClient(t, interceptor.Funcs{}, nar, child)
			fn := &fakeNotifier{hasProviders: true}
			prompts := newFakePromptCleaner()
			prompts.Set(nar.UID, "secret prompt")

			lm, err := NewLifecycleManager(cfg, k8sClient, backend,
				WithClock(clk.Now),
				WithLogger(discardLogger()),
				WithNotifier(fn),
				WithPromptCleaner(prompts),
			)
			if err != nil {
				t.Fatalf("NewLifecycleManager() error: %v", err)
			}

			got, err := lm.RevokeRequest(t.Context(), "agent-ns", "pod-uid-a", "nar-rev", v1alpha1.TerminationReasonAgentRevoked)
			if err != nil {
				t.Fatalf("RevokeRequest() error: %v", err)
			}
			if got.Status.Phase != v1alpha1.PhaseRevoked {
				t.Errorf("Phase = %q, want %q", got.Status.Phase, v1alpha1.PhaseRevoked)
			}
			if got.Status.TerminationReason != v1alpha1.TerminationReasonAgentRevoked {
				t.Errorf("TerminationReason = %q, want %q", got.Status.TerminationReason, v1alpha1.TerminationReasonAgentRevoked)
			}
			if got.Status.PolicyApplied {
				t.Error("expected PolicyApplied=false after confirmed policy deletion")
			}
			if got.Status.CallbackTokenHash != "" {
				t.Error("expected CallbackTokenHash cleared")
			}
			if !prompts.wasDeleted(nar.UID) {
				t.Error("expected RAM prompt wiped")
			}
			if fn.updateCount() != 0 {
				t.Errorf("expected no UpdateAll when revoking already-Approved grant, got %d", fn.updateCount())
			}

			// Child policy must be gone.
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(child), backend.EmptyObject()); !apierrors.IsNotFound(err) {
				t.Fatalf("expected child policy deleted, got err=%v", err)
			}

			// Second RevokeRequest call MUST be idempotent.
			got2, err := lm.RevokeRequest(t.Context(), "agent-ns", "pod-uid-a", "nar-rev", v1alpha1.TerminationReasonAgentRevoked)
			if err != nil {
				t.Fatalf("idempotent second RevokeRequest() error: %v", err)
			}
			if got2.Status.Phase != v1alpha1.PhaseRevoked || got2.Status.PolicyApplied {
				t.Errorf("unexpected second revoke state: phase=%q applied=%v", got2.Status.Phase, got2.Status.PolicyApplied)
			}
		})
	}

	t.Run("pending-review-triggers-update-all", func(t *testing.T) {
		baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
		clk := newFakeClock(baseTime)
		cfg := newTestConfig(t, config.PolicyKindCilium)
		backend := newTestBackend(t, cfg)
		podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

		nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-pend-rev", "nar-uid-pr", "pod-a", "pod-uid-a", podID, "sess-1", v1alpha1.ValidityModeTurn, baseTime, v1alpha1.PhasePendingReview)
		nar.Status.CallbackTokenHash = strings.Repeat("d", 64)

		k8sClient := newFakeClient(t, interceptor.Funcs{}, nar)
		fn := &fakeNotifier{hasProviders: true}
		prompts := newFakePromptCleaner()
		prompts.Set(nar.UID, "secret prompt")

		lm, err := NewLifecycleManager(cfg, k8sClient, backend,
			WithClock(clk.Now),
			WithLogger(discardLogger()),
			WithNotifier(fn),
			WithPromptCleaner(prompts),
		)
		if err != nil {
			t.Fatalf("NewLifecycleManager() error: %v", err)
		}

		got, err := lm.RevokeRequest(t.Context(), "agent-ns", "pod-uid-a", "nar-pend-rev", v1alpha1.TerminationReasonAgentRevoked)
		if err != nil {
			t.Fatalf("RevokeRequest() on PendingReview error: %v", err)
		}
		if got.Status.Phase != v1alpha1.PhaseRevoked || got.Status.CallbackTokenHash != "" {
			t.Errorf("unexpected state: phase=%q tokenHash=%q", got.Status.Phase, got.Status.CallbackTokenHash)
		}
		if !prompts.wasDeleted(nar.UID) {
			t.Error("expected RAM prompt wiped")
		}
		if fn.updateCount() != 1 {
			t.Errorf("expected notifier.UpdateAll called once when revoking PendingReview, got %d", fn.updateCount())
		}
	})
}

func TestLifecycleRevokeRequestDeleteFailureDoesNotClearPolicyApplied(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

	nar := newTestNAR(v1alpha1.PolicyKindKubernetes, "agent-ns", "nar-del-fail", "nar-uid-df", "pod-a", "pod-uid-a", podID, "sess-1", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	nar.Status.PolicyApplied = true
	child, err := backend.Render(nar)
	if err != nil {
		t.Fatalf("Render() error: %v", err)
	}

	failDelete := true
	deleteErr := errors.New("simulated apiserver delete failure")
	funcs := interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if failDelete {
				return deleteErr
			}
			return c.Delete(ctx, obj, opts...)
		},
	}

	k8sClient := newFakeClient(t, funcs, nar, child)
	lm, err := NewLifecycleManager(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewLifecycleManager() error: %v", err)
	}

	if _, err := lm.RevokeRequest(t.Context(), "agent-ns", "pod-uid-a", "nar-del-fail", v1alpha1.TerminationReasonAgentRevoked); !errors.Is(err, deleteErr) {
		t.Fatalf("expected deleteErr, got %v", err)
	}

	// Phase is Revoked (preventing reconciler recreation), but PolicyApplied MUST remain true until deletion succeeds!
	var live v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(nar), &live); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if live.Status.Phase != v1alpha1.PhaseRevoked {
		t.Errorf("Phase = %q, want %q", live.Status.Phase, v1alpha1.PhaseRevoked)
	}
	if !live.Status.PolicyApplied {
		t.Error("PolicyApplied MUST remain true when child policy deletion failed")
	}

	// Once the transient API error clears, retrying RevokeRequest MUST finish deleting the child policy and clear PolicyApplied.
	failDelete = false
	recovered, err := lm.RevokeRequest(t.Context(), "agent-ns", "pod-uid-a", "nar-del-fail", v1alpha1.TerminationReasonAgentRevoked)
	if err != nil {
		t.Fatalf("retry RevokeRequest() error: %v", err)
	}
	if recovered.Status.PolicyApplied {
		t.Error("expected PolicyApplied=false after retry confirmed policy deletion")
	}
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(child), backend.EmptyObject()); !apierrors.IsNotFound(err) {
		t.Fatalf("expected child policy deleted after retry, got %v", err)
	}
}

func TestLifecycleRevokeSessionStrictIsolation(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubeNetworkPolicies)
	backend := newTestBackend(t, cfg)
	podID1 := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	podID2 := "11111111-2222-4333-8444-555555555555"

	// Same Pod, sess-1, turn mode (SHOULD be revoked on turn-end for sess-1)
	narTurnS1 := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "agent-ns", "nar-turn-s1", "uid-1", "pod-a", "pod-uid-a", podID1, "sess-1", v1alpha1.ValidityModeTurn, baseTime, v1alpha1.PhaseApproved)
	narTurnS1.Status.PolicyApplied = true
	// Same Pod, sess-1, session mode (MUST survive turn-end; SHOULD be revoked on session-end for sess-1)
	narSessS1 := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "agent-ns", "nar-sess-s1", "uid-2", "pod-a", "pod-uid-a", podID1, "sess-1", v1alpha1.ValidityModeSession, baseTime, v1alpha1.PhaseApproved)
	narSessS1.Status.PolicyApplied = true
	// Same Pod, sess-1, ttl mode (MUST survive both turn-end and session-end!)
	narTTLS1 := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "agent-ns", "nar-ttl-s1", "uid-3", "pod-a", "pod-uid-a", podID1, "sess-1", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	narTTLS1.Status.PolicyApplied = true
	// Same Pod, sibling session sess-2, turn mode (MUST survive sess-1 turn-end!)
	narTurnS2 := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "agent-ns", "nar-turn-s2", "uid-4", "pod-a", "pod-uid-a", podID1, "sess-2", v1alpha1.ValidityModeTurn, baseTime, v1alpha1.PhaseApproved)
	narTurnS2.Status.PolicyApplied = true
	// Different Pod, SAME session ID sess-1, turn mode (MUST survive pod-a turn-end!)
	narOtherPod := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "agent-ns", "nar-other-pod", "uid-5", "pod-b", "pod-uid-b", podID2, "sess-1", v1alpha1.ValidityModeTurn, baseTime, v1alpha1.PhaseApproved)
	narOtherPod.Status.PolicyApplied = true

	allNARs := []*v1alpha1.NetworkAccessRequest{narTurnS1, narSessS1, narTTLS1, narTurnS2, narOtherPod}
	objs := make([]client.Object, 0, len(allNARs)*2)
	children := make(map[string]client.Object, len(allNARs))
	for _, n := range allNARs {
		c, err := backend.Render(n)
		if err != nil {
			t.Fatalf("Render(%s) error: %v", n.Name, err)
		}
		children[n.Name] = c
		objs = append(objs, n, c)
	}

	k8sClient := newFakeClient(t, interceptor.Funcs{}, objs...)
	lm, err := NewLifecycleManager(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewLifecycleManager() error: %v", err)
	}

	// Fail closed on invalid inputs.
	if _, err := lm.RevokeSession(t.Context(), "agent-ns", "pod-uid-a", "", v1alpha1.ValidityModeTurn); !errors.Is(err, ErrInvalidSessionID) {
		t.Fatalf("expected ErrInvalidSessionID for empty sessionID, got %v", err)
	}
	if _, err := lm.RevokeSession(t.Context(), "agent-ns", "pod-uid-a", "sess-1", v1alpha1.ValidityModeTTL); !errors.Is(err, ErrInvalidValidityMode) {
		t.Fatalf("expected ErrInvalidValidityMode for ttl mode, got %v", err)
	}

	// 1. Revoke turn grants for (pod-uid-a, sess-1).
	nRevoked, err := lm.RevokeSession(t.Context(), "agent-ns", "pod-uid-a", "sess-1", v1alpha1.ValidityModeTurn)
	if err != nil {
		t.Fatalf("RevokeSession(turn) error: %v", err)
	}
	if nRevoked != 1 {
		t.Fatalf("RevokeSession(turn) count = %d, want 1", nRevoked)
	}

	// Verify narTurnS1 is revoked with TerminationReasonTurnEnded and its CNP deleted.
	var gotTurnS1 v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(narTurnS1), &gotTurnS1); err != nil {
		t.Fatalf("Get narTurnS1 error: %v", err)
	}
	if gotTurnS1.Status.Phase != v1alpha1.PhaseRevoked || gotTurnS1.Status.TerminationReason != v1alpha1.TerminationReasonTurnEnded || gotTurnS1.Status.PolicyApplied {
		t.Errorf("narTurnS1 unexpected status: %+v", gotTurnS1.Status)
	}
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(children["nar-turn-s1"]), backend.EmptyObject()); !apierrors.IsNotFound(err) {
		t.Errorf("expected nar-turn-s1 CNP deleted, got err=%v", err)
	}

	// Verify all other 4 grants & CNPs are completely untouched!
	for _, survivor := range []string{"nar-sess-s1", "nar-ttl-s1", "nar-turn-s2", "nar-other-pod"} {
		var s v1alpha1.NetworkAccessRequest
		if err := k8sClient.Get(t.Context(), client.ObjectKey{Namespace: "agent-ns", Name: survivor}, &s); err != nil {
			t.Fatalf("Get %s error: %v", survivor, err)
		}
		if s.Status.Phase != v1alpha1.PhaseApproved || !s.Status.PolicyApplied {
			t.Errorf("survivor %s was wrongly modified: phase=%q applied=%v", survivor, s.Status.Phase, s.Status.PolicyApplied)
		}
		if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(children[survivor]), backend.EmptyObject()); err != nil {
			t.Errorf("survivor %s CNP was wrongly deleted: %v", survivor, err)
		}
	}

	// 2. Revoke session grants for (pod-uid-a, sess-1).
	nRevoked2, err := lm.RevokeSession(t.Context(), "agent-ns", "pod-uid-a", "sess-1", v1alpha1.ValidityModeSession)
	if err != nil {
		t.Fatalf("RevokeSession(session) error: %v", err)
	}
	if nRevoked2 != 1 {
		t.Fatalf("RevokeSession(session) count = %d, want 1", nRevoked2)
	}
	var gotSessS1 v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(narSessS1), &gotSessS1); err != nil {
		t.Fatalf("Get narSessS1 error: %v", err)
	}
	if gotSessS1.Status.Phase != v1alpha1.PhaseRevoked || gotSessS1.Status.TerminationReason != v1alpha1.TerminationReasonSessionEnded {
		t.Errorf("narSessS1 unexpected status: %+v", gotSessS1.Status)
	}
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(children["nar-sess-s1"]), backend.EmptyObject()); !apierrors.IsNotFound(err) {
		t.Errorf("expected nar-sess-s1 CNP deleted, got err=%v", err)
	}

	// TTL, sibling session, and other Pod MUST still survive.
	for _, survivor := range []string{"nar-ttl-s1", "nar-turn-s2", "nar-other-pod"} {
		if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(children[survivor]), backend.EmptyObject()); err != nil {
			t.Errorf("survivor %s CNP should still exist: %v", survivor, err)
		}
	}
}

func TestLifecycleRejectsSurroundingWhitespaceFailClosed(t *testing.T) {
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	k8sClient := newFakeClient(t, interceptor.Funcs{})
	lm, err := NewLifecycleManager(cfg, k8sClient, backend, WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewLifecycleManager() error: %v", err)
	}

	if _, err := lm.RevokeRequest(t.Context(), " agent-ns", "pod-uid-a", "nar-1", v1alpha1.TerminationReasonAgentRevoked); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("expected ErrInvalidArgument for padded namespace, got %v", err)
	}
	if _, err := lm.RevokeRequest(t.Context(), "agent-ns", "pod-uid-a ", "nar-1", v1alpha1.TerminationReasonAgentRevoked); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("expected ErrInvalidArgument for padded podUID, got %v", err)
	}
	if _, err := lm.RevokeRequest(t.Context(), "agent-ns", "pod-uid-a", " nar-1 ", v1alpha1.TerminationReasonAgentRevoked); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("expected ErrInvalidArgument for padded requestName, got %v", err)
	}

	if _, err := lm.RevokeSession(t.Context(), "agent-ns ", "pod-uid-a", "sess-1", v1alpha1.ValidityModeTurn); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("expected ErrInvalidArgument for padded session namespace, got %v", err)
	}
	if _, err := lm.RevokeSession(t.Context(), "agent-ns", " pod-uid-a", "sess-1", v1alpha1.ValidityModeTurn); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("expected ErrInvalidArgument for padded session podUID, got %v", err)
	}
	if _, err := lm.RevokeSession(t.Context(), "agent-ns", "pod-uid-a", " sess-1", v1alpha1.ValidityModeTurn); !errors.Is(err, ErrInvalidSessionID) {
		t.Errorf("expected ErrInvalidSessionID for padded sessionID, got %v", err)
	}
}

