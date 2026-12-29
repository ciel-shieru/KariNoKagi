package controller

import (
	"context"
	"testing"
	"time"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	cnpv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/policy"
)

func TestSweeperNeedLeaderElectionAndValidation(t *testing.T) {
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	k8sClient := newFakeClient(t, interceptor.Funcs{})
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	if _, err := NewSweeper(nil, k8sClient, backend, rec); err == nil {
		t.Fatal("expected error for nil config")
	}
	if _, err := NewSweeper(cfg, nil, backend, rec); err == nil {
		t.Fatal("expected error for nil client")
	}
	if _, err := NewSweeper(cfg, k8sClient, nil, rec); err == nil {
		t.Fatal("expected error for nil backend")
	}
	if _, err := NewSweeper(cfg, k8sClient, backend, nil); err == nil {
		t.Fatal("expected error for nil reconciler")
	}

	sw, err := NewSweeper(cfg, k8sClient, backend, rec)
	if err != nil {
		t.Fatalf("NewSweeper() error: %v", err)
	}
	if !sw.NeedLeaderElection() {
		t.Fatal("Sweeper MUST require leader election")
	}
}

func TestSweeperSweepOnceHandlesTimeoutsExpiryPodDeathRetentionAndOrphans(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	nowTime := baseTime.Add(25 * time.Hour)
	clk := newFakeClock(nowTime)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

	backends := []config.NetworkPolicyKind{
		config.PolicyKindKubernetes,
		config.PolicyKindCilium,
		config.PolicyKindKubeNetworkPolicies,
	}

	for _, kind := range backends {
		t.Run(string(kind), func(t *testing.T) {
			cfg := newTestConfig(t, kind)
			backend := newTestBackend(t, cfg)

			// 1. Live running Pod + healthy Approved grant (MUST survive!)
			livePod := newRunningPod(cfg, "agent-ns", "live-pod", "pod-uid-live", podID)
			narLive := newTestNAR(v1alpha1.PolicyKind(kind), "agent-ns", "nar-live", "uid-live", livePod.Name, livePod.UID, podID, "", v1alpha1.ValidityModeTTL, nowTime.Add(-2*time.Minute), v1alpha1.PhaseApproved)
			liveGranted := metav1.NewTime(nowTime.Add(-2 * time.Minute))
			liveExpires := metav1.NewTime(nowTime.Add(13 * time.Minute))
			narLive.Status.GrantedAt = &liveGranted
			narLive.Status.ExpiresAt = &liveExpires
			narLive.Status.PolicyApplied = true
			livePolicy, err := backend.Render(narLive)
			if err != nil {
				t.Fatalf("Render(narLive) error: %v", err)
			}

			// 2. Missed REVIEW_TIMEOUT PendingReview CR (MUST auto-deny + wipe prompt + UpdateAll)
			narTimedOut := newTestNAR(v1alpha1.PolicyKind(kind), "agent-ns", "nar-timedout", "uid-timedout", livePod.Name, livePod.UID, podID, "", v1alpha1.ValidityModeTTL, nowTime.Add(-10*time.Minute), v1alpha1.PhasePendingReview)

			// 3. Missed TTL expiry Approved CR + policy (MUST delete policy + PhaseExpired)
			narExpired := newTestNAR(v1alpha1.PolicyKind(kind), "agent-ns", "nar-expired", "uid-expired", livePod.Name, livePod.UID, podID, "", v1alpha1.ValidityModeTTL, nowTime.Add(-30*time.Minute), v1alpha1.PhaseApproved)
			expGranted := metav1.NewTime(nowTime.Add(-30 * time.Minute))
			expAt := metav1.NewTime(nowTime.Add(-5 * time.Minute))
			narExpired.Status.GrantedAt = &expGranted
			narExpired.Status.ExpiresAt = &expAt
			narExpired.Status.PolicyApplied = true
			expiredPolicy, err := backend.Render(narExpired)
			if err != nil {
				t.Fatalf("Render(narExpired) error: %v", err)
			}

			// 4. Missed dead-Pod Approved CR + policy (MUST delete policy + PhaseRevoked PodTerminated)
			narDeadPod := newTestNAR(v1alpha1.PolicyKind(kind), "agent-ns", "nar-deadpod", "uid-deadpod", "gone-pod", "pod-uid-gone", podID, "", v1alpha1.ValidityModeSession, nowTime.Add(-2*time.Minute), v1alpha1.PhaseApproved)
			narDeadPod.Status.PolicyApplied = true
			deadPodPolicy, err := backend.Render(narDeadPod)
			if err != nil {
				t.Fatalf("Render(narDeadPod) error: %v", err)
			}

			// 5. Old terminal CR past AUDIT_RETENTION (MUST be deleted)
			narOldTerminal := newTestNAR(v1alpha1.PolicyKind(kind), "agent-ns", "nar-old-audit", "uid-old", livePod.Name, livePod.UID, podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseDenied)
			oldTerm := metav1.NewTime(baseTime)
			narOldTerminal.Status.TerminatedAt = &oldTerm

			// 6. Recent terminal CR within AUDIT_RETENTION (MUST remain, but any lingering orphan policy deleted)
			narRecentTerminal := newTestNAR(v1alpha1.PolicyKind(kind), "agent-ns", "nar-recent-audit", "uid-recent", livePod.Name, livePod.UID, podID, "", v1alpha1.ValidityModeTTL, nowTime.Add(-1*time.Hour), v1alpha1.PhaseRevoked)
			recTerm := metav1.NewTime(nowTime.Add(-1 * time.Hour))
			narRecentTerminal.Status.TerminatedAt = &recTerm
			recentOrphanPolicy, err := backend.Render(narRecentTerminal)
			if err != nil {
				t.Fatalf("Render(narRecentTerminal) error: %v", err)
			}

			// 7. Orphan policy whose owning NAR does not exist (using LEGACY_DOMAIN_PREFIXES!)
			narMissing := newTestNAR(v1alpha1.PolicyKind(kind), "agent-ns", "nar-missing-legacy", "uid-missing-legacy", livePod.Name, livePod.UID, podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
			legacyOrphanPolicy, err := backend.Render(narMissing)
			if err != nil {
				t.Fatalf("Render(narMissing) error: %v", err)
			}
			legacyOrphanPolicy.SetLabels(map[string]string{
				config.ManagedByLabelKey:                config.ManagedByLabelValue,
				"legacy.karinokagi.test/request-uid":    "uid-missing-legacy",
				"legacy.karinokagi.test/request-name":   "nar-missing-legacy",
				"legacy.karinokagi.test/source-pod-uid": "pod-uid-live",
			})

			// 8. Unmanaged static cluster policy (no managed-by label — MUST NEVER be touched!)
			unmanagedPolicy := newUnmanagedPolicy(kind, "agent-ns", "static-default-deny")

			k8sClient := newFakeClient(t, interceptor.Funcs{},
				livePod,
				narLive, livePolicy,
				narTimedOut,
				narExpired, expiredPolicy,
				narDeadPod, deadPodPolicy,
				narOldTerminal,
				narRecentTerminal, recentOrphanPolicy,
				legacyOrphanPolicy,
				unmanagedPolicy,
			)

			fn := &fakeNotifier{hasProviders: true}
			prompts := newFakePromptCleaner()
			prompts.Set(narTimedOut.UID, "secret prompt")

			rec, err := NewNARReconciler(cfg, k8sClient, backend,
				WithClock(clk.Now),
				WithLogger(discardLogger()),
				WithNotifier(fn),
				WithPromptCleaner(prompts),
			)
			if err != nil {
				t.Fatalf("NewNARReconciler() error: %v", err)
			}

			sw, err := NewSweeper(cfg, k8sClient, backend, rec, WithClock(clk.Now), WithLogger(discardLogger()))
			if err != nil {
				t.Fatalf("NewSweeper() error: %v", err)
			}

			if err := sw.SweepOnce(t.Context()); err != nil {
				t.Fatalf("SweepOnce() error: %v", err)
			}

			// Assert live grant & policy survived untouched.
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(livePolicy), backend.EmptyObject()); err != nil {
				t.Errorf("expected livePolicy to survive sweep, got %v", err)
			}
			// Assert unmanaged policy survived untouched.
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(unmanagedPolicy), backend.EmptyObject()); err != nil {
				t.Errorf("expected unmanagedPolicy to survive sweep, got %v", err)
			}

			// Assert timed-out PendingReview became Denied + prompt wiped + UpdateAll called.
			var gotTO v1alpha1.NetworkAccessRequest
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(narTimedOut), &gotTO); err != nil {
				t.Fatalf("Get narTimedOut error: %v", err)
			}
			if gotTO.Status.Phase != v1alpha1.PhaseDenied || gotTO.Status.Reviewer != "timeout" {
				t.Errorf("narTimedOut unexpected status: phase=%q reviewer=%q", gotTO.Status.Phase, gotTO.Status.Reviewer)
			}
			if !prompts.wasDeleted(narTimedOut.UID) {
				t.Error("expected narTimedOut prompt deleted")
			}
			if fn.updateCount() != 1 {
				t.Errorf("expected notifier.UpdateAll called once for timed-out NAR, got %d", fn.updateCount())
			}

			// Assert expired grant transitioned and its policy deleted.
			var gotExp v1alpha1.NetworkAccessRequest
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(narExpired), &gotExp); err != nil {
				t.Fatalf("Get narExpired error: %v", err)
			}
			if gotExp.Status.Phase != v1alpha1.PhaseExpired || gotExp.Status.PolicyApplied {
				t.Errorf("narExpired unexpected status: %+v", gotExp.Status)
			}
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(expiredPolicy), backend.EmptyObject()); !apierrors.IsNotFound(err) {
				t.Errorf("expected expiredPolicy deleted, got %v", err)
			}

			// Assert dead-pod grant transitioned and its policy deleted.
			var gotDead v1alpha1.NetworkAccessRequest
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(narDeadPod), &gotDead); err != nil {
				t.Fatalf("Get narDeadPod error: %v", err)
			}
			if gotDead.Status.Phase != v1alpha1.PhaseRevoked || gotDead.Status.TerminationReason != v1alpha1.TerminationReasonPodTerminated {
				t.Errorf("narDeadPod unexpected status: %+v", gotDead.Status)
			}
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(deadPodPolicy), backend.EmptyObject()); !apierrors.IsNotFound(err) {
				t.Errorf("expected deadPodPolicy deleted, got %v", err)
			}

			// Assert old terminal CR deleted.
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(narOldTerminal), &v1alpha1.NetworkAccessRequest{}); !apierrors.IsNotFound(err) {
				t.Errorf("expected narOldTerminal deleted past AUDIT_RETENTION, got %v", err)
			}

			// Assert recent terminal CR retained, but its lingering orphan policy deleted.
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(narRecentTerminal), &v1alpha1.NetworkAccessRequest{}); err != nil {
				t.Errorf("expected narRecentTerminal retained within AUDIT_RETENTION, got %v", err)
			}
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(recentOrphanPolicy), backend.EmptyObject()); !apierrors.IsNotFound(err) {
				t.Errorf("expected recentOrphanPolicy deleted, got %v", err)
			}

			// Assert legacy-domain orphan policy deleted.
			if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(legacyOrphanPolicy), backend.EmptyObject()); !apierrors.IsNotFound(err) {
				t.Errorf("expected legacyOrphanPolicy deleted, got %v", err)
			}
		})
	}
}

func TestSweeperStartAndCleanStop(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)

	// Orphan policy that should be cleaned on initial sweep inside Start().
	orphan := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      policy.PolicyName(&v1alpha1.NetworkAccessRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "agent-ns", Name: "gone"}}),
			Namespace: "agent-ns",
			Labels: map[string]string{
				config.ManagedByLabelKey:                       config.ManagedByLabelValue,
				cfg.LabelKey(config.LabelRequestUIDSuffix):     "gone-uid",
				cfg.LabelKey(config.LabelRequestNameSuffix):    "gone",
				cfg.LabelKey(config.LabelSourcePodUIDSuffix):   "gone-pod-uid",
			},
		},
	}

	k8sClient := newFakeClient(t, interceptor.Funcs{}, orphan)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}
	sw, err := NewSweeper(cfg, k8sClient, backend, rec,
		WithClock(clk.Now),
		WithLogger(discardLogger()),
		WithSweepInterval(10*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("NewSweeper() error: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- sw.Start(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(orphan), &networkingv1.NetworkPolicy{})
		if apierrors.IsNotFound(err) {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("timed out waiting for Start() sweep to delete orphan policy")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start() returned unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start() did not exit after context cancellation")
	}
}

func newUnmanagedPolicy(kind config.NetworkPolicyKind, ns, name string) client.Object {
	switch kind {
	case config.PolicyKindKubernetes:
		return &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: ns,
			},
		}
	case config.PolicyKindCilium:
		return &ciliumv2.CiliumNetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: ns,
			},
		}
	default:
		return &cnpv1beta1.ClusterNetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: name,
			},
		}
	}
}

func TestSweeperFailsClosedOnUnknownNonTerminalPhase(t *testing.T) {
	nowTime := time.Date(2026, 12, 29, 10, 0, 1, 0, time.UTC)
	clk := newFakeClock(nowTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

	// Created only 1s ago (well before AUDIT_RETENTION), with bogus non-terminal phase.
	narBogus := newTestNAR(
		v1alpha1.PolicyKindKubernetes,
		"agent-ns",
		"nar-bogus-phase",
		"uid-bogus",
		"live-pod",
		"pod-uid-live",
		podID,
		"",
		v1alpha1.ValidityModeTTL,
		nowTime.Add(-time.Second),
		v1alpha1.RequestPhase("BogusUnknownPhase"),
	)

	k8sClient := newFakeClient(t, interceptor.Funcs{}, narBogus)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}
	sw, err := NewSweeper(cfg, k8sClient, backend, rec, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewSweeper() error: %v", err)
	}

	if err := sw.SweepOnce(t.Context()); err != nil {
		t.Fatalf("SweepOnce() error: %v", err)
	}

	var got v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(narBogus), &got); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseDenied || got.Status.Reviewer != "system" {
		t.Errorf("expected unknown phase immediately failed closed to Denied/system, got phase=%q reviewer=%q", got.Status.Phase, got.Status.Reviewer)
	}
}

