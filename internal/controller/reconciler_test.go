package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	cnpv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/review/human"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fakeNotifier struct {
	mu           sync.Mutex
	hasProviders bool
	notifyErr    error
	updateErr    error
	alerts       []notifier.Alert
	updates      []*v1alpha1.NetworkAccessRequest
	onNotify     func(ctx context.Context, alert notifier.Alert) error
}

func (f *fakeNotifier) HasProviders() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hasProviders
}

func (f *fakeNotifier) NotifyAll(ctx context.Context, alert notifier.Alert) error {
	f.mu.Lock()
	f.alerts = append(f.alerts, alert)
	hook := f.onNotify
	err := f.notifyErr
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, alert)
	}
	return err
}

func (f *fakeNotifier) UpdateAll(_ context.Context, nar *v1alpha1.NetworkAccessRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if nar != nil {
		f.updates = append(f.updates, nar.DeepCopy())
	}
	return f.updateErr
}

func (f *fakeNotifier) alertCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.alerts)
}

func (f *fakeNotifier) updateCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.updates)
}

type fakePromptCleaner struct {
	mu      sync.Mutex
	prompts map[types.UID]string
	deleted []types.UID
}

func newFakePromptCleaner() *fakePromptCleaner {
	return &fakePromptCleaner{prompts: make(map[types.UID]string)}
}

func (f *fakePromptCleaner) Set(uid types.UID, prompt string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prompts[uid] = prompt
}

func (f *fakePromptCleaner) FetchPrompt(_ context.Context, narUID types.UID) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.prompts[narUID]
	return p, ok
}

func (f *fakePromptCleaner) DeletePromptAll(_ context.Context, narUID types.UID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.prompts, narUID)
	f.deleted = append(f.deleted, narUID)
}

func (f *fakePromptCleaner) wasDeleted(uid types.UID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.deleted {
		if d == uid {
			return true
		}
	}
	return false
}

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := policy.AddToScheme(s); err != nil {
		t.Fatalf("policy.AddToScheme() error: %v", err)
	}
	return s
}

func newTestConfig(t *testing.T, kind config.NetworkPolicyKind) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.NetworkPolicyKind = kind
	cfg.AuthorizedSubjectsRaw = []string{"agent-ns:default"}
	cfg.PublicBaseURL = "https://karinokagi.example.test"
	cfg.LegacyDomainPrefixes = []string{"legacy.karinokagi.test"}
	cfg.DefaultGrantTTL = 15 * time.Minute
	cfg.MaxGrantTTL = 1 * time.Hour
	cfg.ReviewTimeout = 5 * time.Minute
	cfg.AuditRetention = 24 * time.Hour
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() error: %v", err)
	}
	return cfg
}

func newTestBackend(t *testing.T, cfg *config.Config) policy.Backend {
	t.Helper()
	b, err := policy.NewBackend(cfg)
	if err != nil {
		t.Fatalf("policy.NewBackend() error: %v", err)
	}
	return b
}

func newRunningPod(cfg *config.Config, ns, name string, uid types.UID, podID string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			UID:       uid,
			Labels: map[string]string{
				cfg.LabelKey(config.LabelEnrolledSuffix): "true",
				cfg.LabelKey(config.LabelPodIDSuffix):    podID,
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
		},
	}
}

func newTestNAR(
	kind v1alpha1.PolicyKind,
	ns, name string,
	narUID types.UID,
	podName string,
	podUID types.UID,
	podID string,
	sessionID string,
	mode v1alpha1.ValidityMode,
	createdAt time.Time,
	phase v1alpha1.RequestPhase,
) *v1alpha1.NetworkAccessRequest {
	dest := v1alpha1.DestinationSpec{
		CIDR: &v1alpha1.CIDRDestination{
			Prefixes: []string{"1.1.1.1/32"},
		},
	}
	if kind != v1alpha1.PolicyKindKubernetes {
		dest = v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{
				Hostnames: []string{"api.example.com"},
			},
		}
	}
	return &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         ns,
			UID:               narUID,
			CreationTimestamp: metav1.NewTime(createdAt.UTC()),
		},
		Spec: v1alpha1.NetworkAccessRequestSpec{
			SourcePod: v1alpha1.SourcePodRef{
				Name:           podName,
				UID:            podUID,
				PodID:          podID,
				ServiceAccount: "default",
				SessionID:      sessionID,
			},
			PolicyKind:      kind,
			ValidityMode:    mode,
			Justification:   "fetch upstream documentation",
			DestinationType: dest.Type(),
			Destination:     dest,
			Ports: []v1alpha1.PortSpec{
				{Port: 443, Protocol: v1alpha1.ProtocolTCP},
			},
		},
		Status: v1alpha1.NetworkAccessRequestStatus{
			Phase: phase,
		},
	}
}

func newFakeClient(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) client.Client {
	t.Helper()
	b := fake.NewClientBuilder().
		WithScheme(newTestScheme(t)).
		WithStatusSubresource(&v1alpha1.NetworkAccessRequest{}).
		WithObjects(objs...)
	if funcs.Create != nil || funcs.Update != nil || funcs.Delete != nil || funcs.Get != nil || funcs.SubResourceUpdate != nil {
		b = b.WithInterceptorFuncs(funcs)
	}
	return b.Build()
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func TestNewNARReconcilerValidation(t *testing.T) {
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	k8sClient := newFakeClient(t, interceptor.Funcs{})

	if _, err := NewNARReconciler(nil, k8sClient, backend); err == nil {
		t.Fatal("expected error for nil config")
	}
	if _, err := NewNARReconciler(cfg, nil, backend); err == nil {
		t.Fatal("expected error for nil client")
	}
	if _, err := NewNARReconciler(cfg, k8sClient, nil); err == nil {
		t.Fatal("expected error for nil backend")
	}

	k8sCfg := newTestConfig(t, config.PolicyKindKubernetes)
	if _, err := NewNARReconciler(k8sCfg, k8sClient, backend); err == nil {
		t.Fatal("expected error for mismatched config/backend PolicyKind")
	}
}

func TestReconcileApprovedAllBackendsAndIdempotency(t *testing.T) {
	backends := []struct {
		name       string
		kind       config.NetworkPolicyKind
		cnpVersion config.CNPAPIVersion
	}{
		{name: "kubernetes", kind: config.PolicyKindKubernetes},
		{name: "cilium", kind: config.PolicyKindCilium},
		{name: "kube-network-policies-v1beta1", kind: config.PolicyKindKubeNetworkPolicies, cnpVersion: config.CNPAPIVersionV1Beta1},
		{name: "kube-network-policies-v1alpha2", kind: config.PolicyKindKubeNetworkPolicies, cnpVersion: config.CNPAPIVersionV1Alpha2},
	}

	for _, tc := range backends {
		t.Run(tc.name, func(t *testing.T) {
			baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
			clk := newFakeClock(baseTime)

			cfg := newTestConfig(t, tc.kind)
			if tc.cnpVersion != "" {
				cfg.CNPAPIVersion = tc.cnpVersion
				if err := cfg.Validate(); err != nil {
					t.Fatalf("cfg.Validate() error: %v", err)
				}
			}
			backend := newTestBackend(t, cfg)
			podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
			pod := newRunningPod(cfg, "agent-ns", "agent-pod-0", "pod-uid-1", podID)
			nar := newTestNAR(
				v1alpha1.PolicyKind(tc.kind),
				"agent-ns",
				"nar-01",
				"nar-uid-1",
				pod.Name,
				pod.UID,
				podID,
				"sess-1",
				v1alpha1.ValidityModeTTL,
				baseTime,
				v1alpha1.PhaseApproved,
			)
			nar.Status.CallbackTokenHash = strings.Repeat("a", 64)

			var createCalls, updateCalls, statusUpdates int
			funcs := interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					createCalls++
					return c.Create(ctx, obj, opts...)
				},
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					updateCalls++
					return c.Update(ctx, obj, opts...)
				},
				SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
					statusUpdates++
					return c.Status().Update(ctx, obj, opts...)
				},
			}

			k8sClient := newFakeClient(t, funcs, pod, nar)
			prompts := newFakePromptCleaner()
			prompts.Set(nar.UID, "secret user prompt")

			rec, err := NewNARReconciler(cfg, k8sClient, backend,
				WithClock(clk.Now),
				WithLogger(discardLogger()),
				WithPromptCleaner(prompts),
			)
			if err != nil {
				t.Fatalf("NewNARReconciler() error: %v", err)
			}

			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
			res, err := rec.Reconcile(t.Context(), req)
			if err != nil {
				t.Fatalf("first Reconcile() error: %v", err)
			}
			if res.RequeueAfter != cfg.DefaultGrantTTL {
				t.Errorf("RequeueAfter = %v, want %v", res.RequeueAfter, cfg.DefaultGrantTTL)
			}
			if createCalls != 1 || updateCalls != 0 || statusUpdates != 1 {
				t.Errorf("first reconcile writes: creates=%d updates=%d statusUpdates=%d, want 1/0/1", createCalls, updateCalls, statusUpdates)
			}
			if !prompts.wasDeleted(nar.UID) {
				t.Error("expected RAM prompt to be deleted on Approved reconcile")
			}

			// Verify child policy exists and NAR status is populated.
			var updatedNAR v1alpha1.NetworkAccessRequest
			if err := k8sClient.Get(t.Context(), req.NamespacedName, &updatedNAR); err != nil {
				t.Fatalf("Get NAR error: %v", err)
			}
			if !updatedNAR.Status.PolicyApplied {
				t.Error("expected PolicyApplied=true")
			}
			if updatedNAR.Status.CallbackTokenHash != "" {
				t.Error("expected CallbackTokenHash to be cleared")
			}
			wantRef := backend.ChildPolicyRef(&updatedNAR)
			if updatedNAR.Status.ChildPolicyRef == nil || *updatedNAR.Status.ChildPolicyRef != wantRef {
				t.Errorf("ChildPolicyRef = %+v, want %+v", updatedNAR.Status.ChildPolicyRef, wantRef)
			}
			if updatedNAR.Status.GrantedAt == nil || !updatedNAR.Status.GrantedAt.Time.Equal(baseTime) {
				t.Errorf("GrantedAt = %v, want %v", updatedNAR.Status.GrantedAt, baseTime)
			}
			if updatedNAR.Status.ExpiresAt == nil || !updatedNAR.Status.ExpiresAt.Time.Equal(baseTime.Add(cfg.DefaultGrantTTL)) {
				t.Errorf("ExpiresAt = %v, want %v", updatedNAR.Status.ExpiresAt, baseTime.Add(cfg.DefaultGrantTTL))
			}

			childObj := backend.EmptyObject()
			childKey := client.ObjectKey{Name: wantRef.Name, Namespace: wantRef.Namespace}
			if err := k8sClient.Get(t.Context(), childKey, childObj); err != nil {
				t.Fatalf("Get child policy %s error: %v", childKey, err)
			}

			// Simulate Kubernetes JSON round-trip (zeroes unexported fields like Cilium's cachedLabelSelectorString).
			if cnp, ok := childObj.(*ciliumv2.CiliumNetworkPolicy); ok {
				raw, mErr := json.Marshal(cnp)
				if mErr != nil {
					t.Fatalf("marshal cilium policy: %v", mErr)
				}
				var roundTripped ciliumv2.CiliumNetworkPolicy
				if uErr := json.Unmarshal(raw, &roundTripped); uErr != nil {
					t.Fatalf("unmarshal cilium policy: %v", uErr)
				}
				if uErr := k8sClient.Update(t.Context(), &roundTripped); uErr != nil {
					t.Fatalf("update roundTripped cilium policy: %v", uErr)
				}
				updateCalls = 0
			}

			// Second reconcile MUST be completely idempotent (zero policy writes, zero status writes).
			clk.Advance(2 * time.Minute)
			res2, err := rec.Reconcile(t.Context(), req)
			if err != nil {
				t.Fatalf("second Reconcile() error: %v", err)
			}
			if createCalls != 1 || updateCalls != 0 || statusUpdates != 1 {
				t.Errorf("second reconcile should be no-op: creates=%d updates=%d statusUpdates=%d, want 1/0/1", createCalls, updateCalls, statusUpdates)
			}
			wantRem := cfg.DefaultGrantTTL - 2*time.Minute
			if res2.RequeueAfter != wantRem {
				t.Errorf("second RequeueAfter = %v, want %v", res2.RequeueAfter, wantRem)
			}
		})
	}
}

func TestReconcileDriftRepairAndAlreadyExistsRace(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	pod := newRunningPod(cfg, "agent-ns", "agent-pod-0", "pod-uid-1", podID)
	nar := newTestNAR(v1alpha1.PolicyKindKubernetes, "agent-ns", "nar-drift", "nar-uid-drift", pod.Name, pod.UID, podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)

	// Pre-create a drifted policy and simulate a Get->NotFound followed by Create->AlreadyExists race on first call.
	desired, err := backend.Render(nar)
	if err != nil {
		t.Fatalf("Render() error: %v", err)
	}
	drifted := desired.(*networkingv1.NetworkPolicy).DeepCopy()
	drifted.Spec.Egress = nil
	drifted.Labels["tampered"] = "true"

	firstGet := true
	funcs := interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, isNP := obj.(*networkingv1.NetworkPolicy); isNP && firstGet {
				firstGet = false
				return apierrors.NewNotFound(networkingv1.Resource("networkpolicies"), key.Name)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}

	k8sClient := newFakeClient(t, funcs, pod, nar, drifted)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
	if _, err := rec.Reconcile(t.Context(), req); err != nil {
		t.Fatalf("Reconcile() error on AlreadyExists + drift: %v", err)
	}

	var repaired networkingv1.NetworkPolicy
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(drifted), &repaired); err != nil {
		t.Fatalf("Get repaired NetworkPolicy error: %v", err)
	}
	if len(repaired.Spec.Egress) != 1 {
		t.Errorf("expected repaired egress rules, got %d", len(repaired.Spec.Egress))
	}
	if _, exists := repaired.Labels["tampered"]; exists {
		t.Error("expected tampered label to be removed during drift repair")
	}
}

func TestReconcilePolicyKindMismatchFailClosed(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	pod := newRunningPod(cfg, "agent-ns", "agent-pod-0", "pod-uid-1", podID)
	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-mismatch", "nar-uid-mismatch", pod.Name, pod.UID, podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)

	k8sClient := newFakeClient(t, interceptor.Funcs{}, pod, nar)
	prompts := newFakePromptCleaner()
	prompts.Set(nar.UID, "secret prompt")
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()), WithPromptCleaner(prompts))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
	if _, err := rec.Reconcile(t.Context(), req); err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}

	var npList networkingv1.NetworkPolicyList
	if err := k8sClient.List(t.Context(), &npList); err != nil {
		t.Fatalf("List NetworkPolicy error: %v", err)
	}
	if len(npList.Items) != 0 {
		t.Fatalf("expected 0 policies rendered on PolicyKind mismatch, got %d", len(npList.Items))
	}

	var updated v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &updated); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if updated.Status.Phase != v1alpha1.PhaseRevoked {
		t.Errorf("Phase = %q, want %q", updated.Status.Phase, v1alpha1.PhaseRevoked)
	}
	if updated.Status.PolicyApplied {
		t.Error("expected PolicyApplied=false")
	}
	if !prompts.wasDeleted(nar.UID) {
		t.Error("expected prompt to be wiped on fail-closed mismatch")
	}
}

func TestReconcilePendingReviewAlertOrderingAndRedaction(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-pending", "nar-uid-pending", "agent-pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhasePendingReview)

	k8sClient := newFakeClient(t, interceptor.Funcs{}, nar)
	var logBuf bytes.Buffer
	logger := logging.NewLogger(&logBuf, slog.LevelDebug)

	var observedHashBeforeNotify string
	var capturedAlert notifier.Alert
	fn := &fakeNotifier{
		hasProviders: true,
		onNotify: func(ctx context.Context, alert notifier.Alert) error {
			capturedAlert = alert
			// Verify CallbackTokenHash was ALREADY persisted to etcd BEFORE NotifyAll ran!
			var live v1alpha1.NetworkAccessRequest
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(nar), &live); err != nil {
				return err
			}
			observedHashBeforeNotify = live.Status.CallbackTokenHash
			if live.Status.NotifiedAt != nil {
				t.Error("NotifiedAt should NOT be persisted before NotifyAll completes")
			}
			return nil
		},
	}

	rec, err := NewNARReconciler(cfg, k8sClient, backend,
		WithClock(clk.Now),
		WithLogger(logger),
		WithNotifier(fn),
	)
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
	res, err := rec.Reconcile(t.Context(), req)
	if err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}
	if fn.alertCount() != 1 {
		t.Fatalf("alertCount = %d, want 1", fn.alertCount())
	}
	rawTok := capturedAlert.CallbackToken.Value()
	if rawTok == "" {
		t.Fatal("expected non-empty CallbackToken in Alert")
	}
	wantHash := human.HashCallbackToken(rawTok)
	if observedHashBeforeNotify != wantHash {
		t.Errorf("CallbackTokenHash committed before NotifyAll = %q, want %q", observedHashBeforeNotify, wantHash)
	}
	if wantURL := human.ReviewCardURL(cfg.PublicBaseURL, nar.Namespace, nar.Name, rawTok); capturedAlert.ReviewCardURL != wantURL {
		t.Errorf("ReviewCardURL = %q, want %q", capturedAlert.ReviewCardURL, wantURL)
	}
	if wantAPI := human.DecideAPIURL(cfg.PublicBaseURL, nar.Namespace, nar.Name); capturedAlert.DecideAPIURL != wantAPI {
		t.Errorf("DecideAPIURL = %q, want %q", capturedAlert.DecideAPIURL, wantAPI)
	}
	if !capturedAlert.ExpiresAt.Equal(baseTime.Add(cfg.ReviewTimeout)) {
		t.Errorf("Alert.ExpiresAt = %v, want %v", capturedAlert.ExpiresAt, baseTime.Add(cfg.ReviewTimeout))
	}
	if res.RequeueAfter != cfg.ReviewTimeout {
		t.Errorf("RequeueAfter = %v, want %v", res.RequeueAfter, cfg.ReviewTimeout)
	}

	var updated v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &updated); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if updated.Status.NotifiedAt == nil {
		t.Fatal("expected NotifiedAt to be set after NotifyAll")
	}
	if updated.Status.CallbackTokenHash != wantHash {
		t.Errorf("persisted CallbackTokenHash = %q, want %q", updated.Status.CallbackTokenHash, wantHash)
	}

	// Logs MUST NEVER contain raw callback token.
	if strings.Contains(logBuf.String(), rawTok) {
		t.Fatal("raw callback token leaked into structured logs!")
	}

	// Reconciling again before timeout must NOT re-send alert.
	clk.Advance(1 * time.Minute)
	res2, err := rec.Reconcile(t.Context(), req)
	if err != nil {
		t.Fatalf("second Reconcile() error: %v", err)
	}
	if fn.alertCount() != 1 {
		t.Errorf("expected alertCount to stay 1 on re-reconcile, got %d", fn.alertCount())
	}
	if res2.RequeueAfter != cfg.ReviewTimeout-time.Minute {
		t.Errorf("second RequeueAfter = %v, want %v", res2.RequeueAfter, cfg.ReviewTimeout-time.Minute)
	}
}

func TestReconcilePendingReviewConflictBeforeNotifyDoesNotSend(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-conflict", "nar-uid-conflict", "agent-pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhasePendingReview)

	funcs := interceptor.Funcs{
		SubResourceUpdate: func(_ context.Context, _ client.Client, _ string, obj client.Object, _ ...client.SubResourceUpdateOption) error {
			return apierrors.NewConflict(v1alpha1.GroupVersion.WithResource("networkaccessrequests").GroupResource(), obj.GetName(), errors.New("stale RV"))
		},
	}
	k8sClient := newFakeClient(t, funcs, nar)
	fn := &fakeNotifier{hasProviders: true}
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()), WithNotifier(fn))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	res, err := rec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)})
	if err != nil {
		t.Fatalf("Reconcile() unexpected error on conflict: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Error("expected requeue after conflict")
	}
	if fn.alertCount() != 0 {
		t.Fatalf("NotifyAll MUST NOT be called when CallbackTokenHash commit conflicts, got %d", fn.alertCount())
	}
}

func TestReconcilePendingReviewNoNotifierFailsClosed(t *testing.T) {
	cases := []struct {
		name     string
		notifier Notifier
	}{
		{name: "nil-notifier", notifier: nil},
		{name: "zero-providers", notifier: &fakeNotifier{hasProviders: false}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
			clk := newFakeClock(baseTime)
			cfg := newTestConfig(t, config.PolicyKindCilium)
			backend := newTestBackend(t, cfg)
			nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-nonotif", "nar-uid-nonotif", "agent-pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhasePendingReview)

			k8sClient := newFakeClient(t, interceptor.Funcs{}, nar)
			prompts := newFakePromptCleaner()
			prompts.Set(nar.UID, "secret prompt")

			rec, err := NewNARReconciler(cfg, k8sClient, backend,
				WithClock(clk.Now),
				WithLogger(discardLogger()),
				WithNotifier(tc.notifier),
				WithPromptCleaner(prompts),
			)
			if err != nil {
				t.Fatalf("NewNARReconciler() error: %v", err)
			}

			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
			if _, err := rec.Reconcile(t.Context(), req); err != nil {
				t.Fatalf("Reconcile() error: %v", err)
			}

			var updated v1alpha1.NetworkAccessRequest
			if err := k8sClient.Get(t.Context(), req.NamespacedName, &updated); err != nil {
				t.Fatalf("Get NAR error: %v", err)
			}
			if updated.Status.Phase != v1alpha1.PhaseDenied {
				t.Errorf("Phase = %q, want %q", updated.Status.Phase, v1alpha1.PhaseDenied)
			}
			if updated.Status.Reviewer != "system" {
				t.Errorf("Reviewer = %q, want system", updated.Status.Reviewer)
			}
			if !strings.Contains(updated.Status.DecisionReason, "no human notification providers configured") {
				t.Errorf("DecisionReason = %q, want no human notification providers configured", updated.Status.DecisionReason)
			}
			if updated.Status.CallbackTokenHash != "" {
				t.Error("expected empty CallbackTokenHash")
			}
			if updated.Status.TerminatedAt == nil {
				t.Error("expected TerminatedAt to be set")
			}
			if !prompts.wasDeleted(nar.UID) {
				t.Error("expected prompt to be wiped on no-notifier fail-close")
			}
		})
	}
}

func TestReconcilePendingReviewTimeoutAutoDeny(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime.Add(5 * time.Minute)) // exactly at ReviewTimeout deadline
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-timeout", "nar-uid-timeout", "agent-pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhasePendingReview)
	notified := metav1.NewTime(baseTime.Add(time.Second))
	nar.Status.NotifiedAt = &notified
	nar.Status.CallbackTokenHash = strings.Repeat("b", 64)

	k8sClient := newFakeClient(t, interceptor.Funcs{}, nar)
	fn := &fakeNotifier{hasProviders: true}
	prompts := newFakePromptCleaner()
	prompts.Set(nar.UID, "secret prompt")

	rec, err := NewNARReconciler(cfg, k8sClient, backend,
		WithClock(clk.Now),
		WithLogger(discardLogger()),
		WithNotifier(fn),
		WithPromptCleaner(prompts),
	)
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
	res, err := rec.Reconcile(t.Context(), req)
	if err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}
	if res.RequeueAfter != cfg.AuditRetention {
		t.Errorf("RequeueAfter = %v, want %v", res.RequeueAfter, cfg.AuditRetention)
	}

	var updated v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &updated); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if updated.Status.Phase != v1alpha1.PhaseDenied {
		t.Errorf("Phase = %q, want %q", updated.Status.Phase, v1alpha1.PhaseDenied)
	}
	if updated.Status.Reviewer != "timeout" {
		t.Errorf("Reviewer = %q, want timeout", updated.Status.Reviewer)
	}
	if updated.Status.DecisionReason != "request denied: human review timed out" {
		t.Errorf("DecisionReason = %q", updated.Status.DecisionReason)
	}
	if updated.Status.CallbackTokenHash != "" {
		t.Error("expected CallbackTokenHash to be cleared on timeout")
	}
	if updated.Status.TerminatedAt == nil {
		t.Error("expected TerminatedAt to be set on timeout")
	}
	if !prompts.wasDeleted(nar.UID) {
		t.Error("expected RAM prompt to be deleted on timeout")
	}
	if fn.updateCount() != 1 {
		t.Errorf("expected notifier.UpdateAll to be called once on timeout, got %d", fn.updateCount())
	}
}

func TestReconcileTTLExpiryAndClamping(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	pod := newRunningPod(cfg, "agent-ns", "agent-pod-0", "pod-uid-1", podID)

	// Request 5h > MaxGrantTTL (1h) -> must clamp to 1h.
	nar := newTestNAR(v1alpha1.PolicyKindKubernetes, "agent-ns", "nar-ttl", "nar-uid-ttl", pod.Name, pod.UID, podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	nar.Spec.RequestedDuration = &metav1.Duration{Duration: 5 * time.Hour}

	k8sClient := newFakeClient(t, interceptor.Funcs{}, pod, nar)
	prompts := newFakePromptCleaner()
	prompts.Set(nar.UID, "secret prompt")
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()), WithPromptCleaner(prompts))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
	if _, err := rec.Reconcile(t.Context(), req); err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}

	var active v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &active); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if !active.Status.ExpiresAt.Time.Equal(baseTime.Add(cfg.MaxGrantTTL)) {
		t.Fatalf("ExpiresAt = %v, want clamped %v", active.Status.ExpiresAt.Time, baseTime.Add(cfg.MaxGrantTTL))
	}

	// Advance clock to expiry -> child policy MUST be deleted immediately, NAR transitions to Expired.
	clk.Advance(cfg.MaxGrantTTL)
	res, err := rec.Reconcile(t.Context(), req)
	if err != nil {
		t.Fatalf("Reconcile() at expiry error: %v", err)
	}
	if res.RequeueAfter != cfg.AuditRetention {
		t.Errorf("RequeueAfter = %v, want %v", res.RequeueAfter, cfg.AuditRetention)
	}

	var expired v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &expired); err != nil {
		t.Fatalf("Get expired NAR error: %v", err)
	}
	if expired.Status.Phase != v1alpha1.PhaseExpired {
		t.Errorf("Phase = %q, want %q", expired.Status.Phase, v1alpha1.PhaseExpired)
	}
	if expired.Status.TerminationReason != v1alpha1.TerminationReasonTTLExpired {
		t.Errorf("TerminationReason = %q, want %q", expired.Status.TerminationReason, v1alpha1.TerminationReasonTTLExpired)
	}
	if expired.Status.PolicyApplied {
		t.Error("expected PolicyApplied=false after expiry")
	}

	ref := backend.ChildPolicyRef(&expired)
	err = k8sClient.Get(t.Context(), client.ObjectKey{Name: ref.Name, Namespace: ref.Namespace}, backend.EmptyObject())
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected child policy to be deleted immediately on expiry, got err=%v", err)
	}

	// Advance clock past AUDIT_RETENTION -> CR itself is deleted.
	clk.Advance(cfg.AuditRetention)
	if _, err := rec.Reconcile(t.Context(), req); err != nil {
		t.Fatalf("Reconcile() after AuditRetention error: %v", err)
	}
	err = k8sClient.Get(t.Context(), req.NamespacedName, &v1alpha1.NetworkAccessRequest{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected NAR CR to be deleted after AuditRetention, got err=%v", err)
	}
}

func TestReconcileSourcePodTerminationCleanupIncludingClusterNetworkPolicy(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

	cases := []struct {
		name      string
		kind      config.NetworkPolicyKind
		mutatePod func(*corev1.Pod) *corev1.Pod // return nil to omit Pod
	}{
		{
			name:      "cnp-missing-pod",
			kind:      config.PolicyKindKubeNetworkPolicies,
			mutatePod: func(_ *corev1.Pod) *corev1.Pod { return nil },
		},
		{
			name: "cnp-terminating-pod",
			kind: config.PolicyKindKubeNetworkPolicies,
			mutatePod: func(p *corev1.Pod) *corev1.Pod {
				now := metav1.NewTime(baseTime)
				p.DeletionTimestamp = &now
				p.Finalizers = []string{"test.finalizer/hold"}
				return p
			},
		},
		{
			name: "cilium-uid-mismatch-pod",
			kind: config.PolicyKindCilium,
			mutatePod: func(p *corev1.Pod) *corev1.Pod {
				p.UID = "different-pod-uid"
				return p
			},
		},
		{
			name: "kubernetes-succeeded-pod",
			kind: config.PolicyKindKubernetes,
			mutatePod: func(p *corev1.Pod) *corev1.Pod {
				p.Status.Phase = corev1.PodSucceeded
				return p
			},
		},
		{
			name: "kubernetes-failed-pod",
			kind: config.PolicyKindKubernetes,
			mutatePod: func(p *corev1.Pod) *corev1.Pod {
				p.Status.Phase = corev1.PodFailed
				return p
			},
		},
		{
			name: "kubernetes-unknown-phase-pod",
			kind: config.PolicyKindKubernetes,
			mutatePod: func(p *corev1.Pod) *corev1.Pod {
				p.Status.Phase = corev1.PodUnknown
				return p
			},
		},
		{
			name: "cilium-unenrolled-pod",
			kind: config.PolicyKindCilium,
			mutatePod: func(p *corev1.Pod) *corev1.Pod {
				p.Labels[config.LabelKey(config.DefaultDomainPrefix, config.LabelEnrolledSuffix)] = "false"
				return p
			},
		},
		{
			name: "cnp-pod-id-mismatch",
			kind: config.PolicyKindKubeNetworkPolicies,
			mutatePod: func(p *corev1.Pod) *corev1.Pod {
				p.Labels[config.LabelKey(config.DefaultDomainPrefix, config.LabelPodIDSuffix)] = "00000000-0000-4000-8000-000000000000"
				return p
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := newFakeClock(baseTime)
			cfg := newTestConfig(t, tc.kind)
			backend := newTestBackend(t, cfg)
			nar := newTestNAR(v1alpha1.PolicyKind(tc.kind), "agent-ns", "nar-poddead", "nar-uid-poddead", "agent-pod-0", "pod-uid-orig", podID, "", v1alpha1.ValidityModeSession, baseTime, v1alpha1.PhaseApproved)

			existingPolicy, err := backend.Render(nar)
			if err != nil {
				t.Fatalf("Render() error: %v", err)
			}
			nar.Status.PolicyApplied = true

			objs := []client.Object{nar, existingPolicy}
			if pod := tc.mutatePod(newRunningPod(cfg, "agent-ns", "agent-pod-0", "pod-uid-orig", podID)); pod != nil {
				objs = append(objs, pod)
			}

			k8sClient := newFakeClient(t, interceptor.Funcs{}, objs...)
			rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
			if err != nil {
				t.Fatalf("NewNARReconciler() error: %v", err)
			}

			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
			if _, err := rec.Reconcile(t.Context(), req); err != nil {
				t.Fatalf("Reconcile() error: %v", err)
			}

			// Child policy MUST be deleted immediately.
			err = k8sClient.Get(t.Context(), client.ObjectKeyFromObject(existingPolicy), backend.EmptyObject())
			if !apierrors.IsNotFound(err) {
				t.Fatalf("expected child policy deleted on pod termination, got err=%v", err)
			}

			var updated v1alpha1.NetworkAccessRequest
			if err := k8sClient.Get(t.Context(), req.NamespacedName, &updated); err != nil {
				t.Fatalf("Get NAR error: %v", err)
			}
			if updated.Status.Phase != v1alpha1.PhaseRevoked {
				t.Errorf("Phase = %q, want %q", updated.Status.Phase, v1alpha1.PhaseRevoked)
			}
			if updated.Status.TerminationReason != v1alpha1.TerminationReasonPodTerminated {
				t.Errorf("TerminationReason = %q, want %q", updated.Status.TerminationReason, v1alpha1.TerminationReasonPodTerminated)
			}
			if updated.Status.PolicyApplied {
				t.Error("expected PolicyApplied=false")
			}
		})
	}
}

func TestReconcileNotFoundOrphanClusterNetworkPolicyCleanupRespectsNamespaceAndLegacyDomain(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubeNetworkPolicies)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

	// Deleted NAR was in ns-deleted with name "shared-nar".
	deletedNAR := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "ns-deleted", "shared-nar", "uid-deleted", "pod-del", "pod-uid-del", podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	orphanCurrent, err := backend.Render(deletedNAR)
	if err != nil {
		t.Fatalf("Render() error: %v", err)
	}

	// Legacy-domain orphan CNP for the same deleted NAR.
	orphanLegacy := orphanCurrent.(*cnpv1beta1.ClusterNetworkPolicy).DeepCopy()
	orphanLegacy.Name = "karinokagi-legacy-orphan-cnp"
	orphanLegacy.Labels = map[string]string{
		config.ManagedByLabelKey:                       config.ManagedByLabelValue,
		"legacy.karinokagi.test/request-name":          "shared-nar",
		"legacy.karinokagi.test/request-uid":           "uid-legacy",
		"legacy.karinokagi.test/source-pod-uid":        "pod-uid-del",
	}

	// Active NAR in a DIFFERENT namespace ("ns-active") with the EXACT SAME name "shared-nar"!
	activeNAR := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "ns-active", "shared-nar", "uid-active", "pod-act", "pod-uid-act", podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	activeCNP, err := backend.Render(activeNAR)
	if err != nil {
		t.Fatalf("Render() active error: %v", err)
	}

	// Note: deletedNAR is NOT in fake client (simulating kubectl delete nar).
	k8sClient := newFakeClient(t, interceptor.Funcs{}, orphanCurrent, orphanLegacy, activeNAR, activeCNP)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns-deleted", Name: "shared-nar"}}
	if _, err := rec.Reconcile(t.Context(), req); err != nil {
		t.Fatalf("Reconcile() on NotFound error: %v", err)
	}

	// Both current and legacy orphans for ns-deleted/shared-nar MUST be deleted.
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(orphanCurrent), &cnpv1beta1.ClusterNetworkPolicy{}); !apierrors.IsNotFound(err) {
		t.Errorf("expected orphanCurrent CNP deleted, got err=%v", err)
	}
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(orphanLegacy), &cnpv1beta1.ClusterNetworkPolicy{}); !apierrors.IsNotFound(err) {
		t.Errorf("expected orphanLegacy CNP deleted, got err=%v", err)
	}

	// Active CNP in ns-active MUST remain untouched!
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(activeCNP), &cnpv1beta1.ClusterNetworkPolicy{}); err != nil {
		t.Fatalf("expected active CNP in ns-active to survive, got err=%v", err)
	}
}

func TestReconcileDeletionTimestampCleansUpPolicyPromptAndNotifier(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-deleting", "nar-uid-deleting", "agent-pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	now := metav1.NewTime(baseTime)
	nar.DeletionTimestamp = &now
	nar.Finalizers = []string{"external.test/keep"}

	existingPolicy, err := backend.Render(nar)
	if err != nil {
		t.Fatalf("Render() error: %v", err)
	}

	k8sClient := newFakeClient(t, interceptor.Funcs{}, nar, existingPolicy)
	fn := &fakeNotifier{hasProviders: true}
	prompts := newFakePromptCleaner()
	prompts.Set(nar.UID, "secret prompt")

	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()), WithNotifier(fn), WithPromptCleaner(prompts))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	if _, err := rec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}); err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(existingPolicy), backend.EmptyObject()); !apierrors.IsNotFound(err) {
		t.Errorf("expected child policy deleted on DeletionTimestamp, got err=%v", err)
	}
	if !prompts.wasDeleted(nar.UID) {
		t.Error("expected prompt wiped on DeletionTimestamp")
	}
	if fn.updateCount() != 1 {
		t.Errorf("expected notifier.UpdateAll called once on DeletionTimestamp, got %d", fn.updateCount())
	}
}

func TestPodWatchMapperAndPredicate(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	cfg := newTestConfig(t, config.PolicyKindKubeNetworkPolicies)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

	targetPod := newRunningPod(cfg, "agent-ns", "agent-pod-0", "pod-uid-1", podID)
	narApproved := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "agent-ns", "nar-active", "uid-1", targetPod.Name, targetPod.UID, podID, "", v1alpha1.ValidityModeSession, baseTime, v1alpha1.PhaseApproved)
	narTerminal := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "agent-ns", "nar-done", "uid-2", targetPod.Name, targetPod.UID, podID, "", v1alpha1.ValidityModeSession, baseTime, v1alpha1.PhaseRevoked)
	narOtherPod := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "agent-ns", "nar-other-pod", "uid-3", "other-pod", "pod-uid-2", podID, "", v1alpha1.ValidityModeSession, baseTime, v1alpha1.PhaseApproved)
	narOtherNS := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "other-ns", "nar-other-ns", "uid-4", targetPod.Name, targetPod.UID, podID, "", v1alpha1.ValidityModeSession, baseTime, v1alpha1.PhaseApproved)

	k8sClient := newFakeClient(t, interceptor.Funcs{}, narApproved, narTerminal, narOtherPod, narOtherNS)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	reqs := rec.mapPodToNARRequests(t.Context(), targetPod)
	if len(reqs) != 1 || reqs[0].Namespace != "agent-ns" || reqs[0].Name != "nar-active" {
		t.Fatalf("mapPodToNARRequests = %+v, want single [agent-ns/nar-active]", reqs)
	}

	pred := podTerminationPredicate()
	if !pred.Delete(event.DeleteEvent{Object: targetPod}) {
		t.Error("expected Delete event to pass predicate")
	}
	runningCopy := targetPod.DeepCopy()
	if pred.Update(event.UpdateEvent{ObjectOld: targetPod, ObjectNew: runningCopy}) {
		t.Error("expected healthy Running->Running Pod update to be ignored")
	}
	failedCopy := targetPod.DeepCopy()
	failedCopy.Status.Phase = corev1.PodFailed
	if !pred.Update(event.UpdateEvent{ObjectOld: targetPod, ObjectNew: failedCopy}) {
		t.Error("expected Running->Failed Pod update to pass predicate")
	}
	termCopy := targetPod.DeepCopy()
	now := metav1.NewTime(baseTime)
	termCopy.DeletionTimestamp = &now
	if !pred.Update(event.UpdateEvent{ObjectOld: targetPod, ObjectNew: termCopy}) {
		t.Error("expected Running->Terminating Pod update to pass predicate")
	}
}

func TestReconcileEmptyPhaseStatusSubresourceRace(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-empty-phase", "uid-empty", "agent-pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, baseTime, "")

	k8sClient := newFakeClient(t, interceptor.Funcs{}, nar)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	// Fresh CR with empty status (race between Create and Status().Update) must NOT be prematurely denied.
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
	res, err := rec.Reconcile(t.Context(), req)
	if err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Error("expected RequeueAfter > 0 while waiting for initial status")
	}
	var stillEmpty v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &stillEmpty); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if stillEmpty.Status.Phase != "" {
		t.Fatalf("expected phase to remain empty before ReviewTimeout, got %q", stillEmpty.Status.Phase)
	}

	// Once ReviewTimeout elapses with status still empty, fail closed to Denied.
	clk.Advance(cfg.ReviewTimeout)
	if _, err := rec.Reconcile(t.Context(), req); err != nil {
		t.Fatalf("Reconcile() after ReviewTimeout error: %v", err)
	}
	var denied v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &denied); err != nil {
		t.Fatalf("Get denied NAR error: %v", err)
	}
	if denied.Status.Phase != v1alpha1.PhaseDenied {
		t.Errorf("Phase = %q, want %q", denied.Status.Phase, v1alpha1.PhaseDenied)
	}
}

func TestReconcileConcurrentDecisionDuringNotifyAllPreservesDecision(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-race", "uid-race", "agent-pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhasePendingReview)

	k8sClient := newFakeClient(t, interceptor.Funcs{}, nar)
	fn := &fakeNotifier{
		hasProviders: true,
		onNotify: func(ctx context.Context, alert notifier.Alert) error {
			// Operator approves via Discord/HTML card WHILE NotifyAll is still executing!
			var live v1alpha1.NetworkAccessRequest
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(nar), &live); err != nil {
				return err
			}
			live.Status.Phase = v1alpha1.PhaseApproved
			live.Status.Reviewer = "human:discord"
			live.Status.CallbackTokenHash = ""
			return k8sClient.Status().Update(ctx, &live)
		},
	}

	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()), WithNotifier(fn))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	res, err := rec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)})
	if err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}
	if res.RequeueAfter != minRequeueDelay {
		t.Errorf("expected prompt requeue %v after concurrent decision, got %v", minRequeueDelay, res.RequeueAfter)
	}

	var got v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(nar), &got); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseApproved || got.Status.Reviewer != "human:discord" {
		t.Errorf("concurrent operator decision was overwritten: phase=%q reviewer=%q", got.Status.Phase, got.Status.Reviewer)
	}
}

func TestReconcileClampsTamperedFutureGrantedAtAndExpiresAt(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	pod := newRunningPod(cfg, "agent-ns", "agent-pod-0", "pod-uid-1", podID)
	nar := newTestNAR(v1alpha1.PolicyKindKubernetes, "agent-ns", "nar-tampered-time", "uid-tt", pod.Name, pod.UID, podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)

	// Tampered timestamps far in the future.
	futureGrant := metav1.NewTime(baseTime.Add(24 * time.Hour))
	futureExp := metav1.NewTime(baseTime.Add(48 * time.Hour))
	nar.Status.GrantedAt = &futureGrant
	nar.Status.ExpiresAt = &futureExp

	k8sClient := newFakeClient(t, interceptor.Funcs{}, pod, nar)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	if _, err := rec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}); err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}

	var got v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(nar), &got); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if !got.Status.GrantedAt.Equal(&metav1.Time{Time: baseTime}) {
		t.Errorf("GrantedAt = %v, want clamped %v", got.Status.GrantedAt, baseTime)
	}
	if !got.Status.ExpiresAt.Equal(&metav1.Time{Time: baseTime.Add(cfg.MaxGrantTTL)}) {
		t.Errorf("ExpiresAt = %v, want clamped %v", got.Status.ExpiresAt, baseTime.Add(cfg.MaxGrantTTL))
	}
}

func TestReconcileTamperedChildPolicyRefNeverDeletesUnmanagedPolicy(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

	unmanaged := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "static-default-deny",
			Namespace: "agent-ns",
		},
	}
	nar := newTestNAR(v1alpha1.PolicyKindKubernetes, "agent-ns", "nar-tampered-ref", "uid-tref", "agent-pod-0", "pod-uid-1", podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseRevoked)
	nar.Status.PolicyApplied = true
	nar.Status.ChildPolicyRef = &v1alpha1.ChildPolicyRef{
		APIVersion: networkingv1.SchemeGroupVersion.String(),
		Kind:       "NetworkPolicy",
		Name:       "static-default-deny",
		Namespace:  "agent-ns",
	}

	k8sClient := newFakeClient(t, interceptor.Funcs{}, unmanaged, nar)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	if _, err := rec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}); err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}

	// Static unmanaged default-deny policy MUST NEVER be deleted!
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(unmanaged), &networkingv1.NetworkPolicy{}); err != nil {
		t.Fatalf("unmanaged policy was wrongly deleted via tampered ChildPolicyRef: %v", err)
	}
}

func TestReconcileDeterministicRenderErrorFailsClosed(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	pod := newRunningPod(cfg, "agent-ns", "agent-pod-0", "pod-uid-1", podID)

	// Invalid FQDN destination on kubernetes backend -> deterministic Render failure.
	nar := newTestNAR(v1alpha1.PolicyKindKubernetes, "agent-ns", "nar-bad-fqdn", "uid-bad", pod.Name, pod.UID, podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	nar.Spec.Destination = v1alpha1.DestinationSpec{
		FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.example.com"}},
	}

	k8sClient := newFakeClient(t, interceptor.Funcs{}, pod, nar)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	if _, err := rec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}); err != nil {
		t.Fatalf("expected fail-closed transition without retry error, got %v", err)
	}

	var got v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(nar), &got); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseRevoked || got.Status.PolicyApplied {
		t.Errorf("expected fail-closed Revoked + PolicyApplied=false, got phase=%q applied=%v", got.Status.Phase, got.Status.PolicyApplied)
	}
}

func TestManagedCNPPredicateAndMapperAndSetupValidation(t *testing.T) {
	cfg := newTestConfig(t, config.PolicyKindKubeNetworkPolicies)
	backend := newTestBackend(t, cfg)
	k8sClient := newFakeClient(t, interceptor.Funcs{})
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}
	if err := rec.SetupWithManager(nil); err == nil {
		t.Fatal("expected error for SetupWithManager(nil)")
	}

	nar := newTestNAR(v1alpha1.PolicyKindKubeNetworkPolicies, "agent-ns", "nar-cnp-map", "uid-cm", "pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, time.Now(), v1alpha1.PhaseApproved)
	cnpObj, err := backend.Render(nar)
	if err != nil {
		t.Fatalf("Render() error: %v", err)
	}

	reqs := rec.mapManagedCNPToNARRequests(t.Context(), cnpObj)
	if len(reqs) != 1 || reqs[0].Namespace != "agent-ns" || reqs[0].Name != "nar-cnp-map" {
		t.Fatalf("mapManagedCNPToNARRequests = %+v, want [agent-ns/nar-cnp-map]", reqs)
	}

	pred := managedPolicyPredicate()
	if !pred.Delete(event.DeleteEvent{Object: cnpObj}) {
		t.Error("expected Delete of managed CNP to pass predicate")
	}
	if !pred.Update(event.UpdateEvent{ObjectOld: cnpObj, ObjectNew: cnpObj}) {
		t.Error("expected Update of managed CNP to pass predicate")
	}
	unmanaged := &cnpv1beta1.ClusterNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "unmanaged"}}
	if pred.Delete(event.DeleteEvent{Object: unmanaged}) {
		t.Error("expected unmanaged CNP Delete to be ignored by predicate")
	}
	if got := rec.mapManagedCNPToNARRequests(t.Context(), unmanaged); len(got) != 0 {
		t.Errorf("expected unmanaged CNP to map to 0 requests, got %+v", got)
	}
}

func TestReconcileFinalizerHeldChildPolicyBlocksPolicyAppliedClearAndAuditDeletion(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	pod := newRunningPod(cfg, "agent-ns", "agent-pod-0", "pod-uid-1", podID)

	nar := newTestNAR(v1alpha1.PolicyKindKubernetes, "agent-ns", "nar-fin", "uid-fin", pod.Name, pod.UID, podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	granted := metav1.NewTime(baseTime)
	expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
	nar.Status.GrantedAt = &granted
	nar.Status.ExpiresAt = &expires
	nar.Status.PolicyApplied = true

	childObj, err := backend.Render(nar)
	if err != nil {
		t.Fatalf("Render() error: %v", err)
	}
	childNP := childObj.(*networkingv1.NetworkPolicy)
	childNP.Finalizers = []string{"test.finalizer/hold-policy"}

	k8sClient := newFakeClient(t, interceptor.Funcs{}, pod, nar, childNP)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}

	// 1. Advance to TTL expiry while child policy carries a finalizer.
	clk.Advance(15 * time.Minute)
	res, err := rec.Reconcile(t.Context(), req)
	if err != nil {
		t.Fatalf("Reconcile() at expiry error: %v", err)
	}
	if res.RequeueAfter != deleteConfirmPollInterval {
		t.Errorf("expected RequeueAfter=%v while finalizer holds child policy, got %v", deleteConfirmPollInterval, res.RequeueAfter)
	}

	var got v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &got); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseExpired {
		t.Fatalf("Phase = %q, want %q", got.Status.Phase, v1alpha1.PhaseExpired)
	}
	if !got.Status.PolicyApplied {
		t.Fatal("PolicyApplied MUST remain true while child policy is still held by finalizer")
	}

	// 2. Advance past AUDIT_RETENTION while finalizer STILL holds child policy:
	//    NEITHER PolicyApplied=false NOR CR deletion may occur!
	clk.Advance(cfg.AuditRetention + time.Hour)
	res2, err := rec.Reconcile(t.Context(), req)
	if err != nil {
		t.Fatalf("Reconcile() past AuditRetention with finalizer error: %v", err)
	}
	if res2.RequeueAfter != deleteConfirmPollInterval {
		t.Errorf("expected RequeueAfter=%v while finalizer still holds child policy, got %v", deleteConfirmPollInterval, res2.RequeueAfter)
	}

	var stillHeld v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &stillHeld); err != nil {
		t.Fatalf("NAR CR MUST NOT be deleted past AUDIT_RETENTION while child policy still exists: %v", err)
	}
	if !stillHeld.Status.PolicyApplied {
		t.Fatal("PolicyApplied MUST remain true until child policy is confirmed NotFound")
	}

	// 3. Release finalizer from child policy and reconcile: child policy is now
	//    confirmed NotFound -> PolicyApplied clears and expired CR is deleted.
	var heldNP networkingv1.NetworkPolicy
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(childNP), &heldNP); err != nil {
		t.Fatalf("Get finalizer-held child policy error: %v", err)
	}
	heldNP.Finalizers = nil
	if err := k8sClient.Update(t.Context(), &heldNP); err != nil {
		t.Fatalf("clear finalizer on child policy error: %v", err)
	}

	if _, err := rec.Reconcile(t.Context(), req); err != nil {
		t.Fatalf("Reconcile() after finalizer release error: %v", err)
	}
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(childNP), &networkingv1.NetworkPolicy{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected child policy confirmed NotFound, got %v", err)
	}
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &v1alpha1.NetworkAccessRequest{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected expired NAR CR deleted once child policy is confirmed NotFound, got %v", err)
	}
}

func TestReconcilePolicyKindMismatchDeletesStrayChildPolicy(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindKubernetes)
	backend := newTestBackend(t, cfg)
	podID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"

	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-mismatch-stray", "uid-ms", "pod-0", "pod-uid-1", podID, "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhaseApproved)
	nar.Status.PolicyApplied = true

	// Stray NetworkPolicy under the active kubernetes backend with deterministic name.
	stray := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      backend.ChildPolicyRef(nar).Name,
			Namespace: nar.Namespace,
			Labels: map[string]string{
				config.ManagedByLabelKey: config.ManagedByLabelValue,
			},
		},
	}

	k8sClient := newFakeClient(t, interceptor.Funcs{}, nar, stray)
	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	if _, err := rec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}); err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}

	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(stray), &networkingv1.NetworkPolicy{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stray child policy deleted on PolicyKind mismatch, got %v", err)
	}
	var got v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(nar), &got); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseRevoked || got.Status.PolicyApplied {
		t.Errorf("expected Revoked + PolicyApplied=false after stray deletion, got phase=%q applied=%v", got.Status.Phase, got.Status.PolicyApplied)
	}
}

func TestReconcilePendingReviewNotifiedAtConflictRetriesWithoutDuplicateNotify(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-notify-conflict", "uid-nc", "agent-pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhasePendingReview)

	statusUpdateCount := 0
	injectedConflict := false
	funcs := interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			statusUpdateCount++
			// First Status().Update commits CallbackTokenHash; second is NotifiedAt -> inject one Conflict!
			if statusUpdateCount == 2 && !injectedConflict {
				injectedConflict = true
				return apierrors.NewConflict(v1alpha1.GroupVersion.WithResource("networkaccessrequests").GroupResource(), obj.GetName(), errors.New("concurrent metadata bump"))
			}
			return c.Status().Update(ctx, obj, opts...)
		},
	}

	k8sClient := newFakeClient(t, funcs, nar)
	var firstTokenHash string
	fn := &fakeNotifier{
		hasProviders: true,
		onNotify: func(_ context.Context, alert notifier.Alert) error {
			firstTokenHash = human.HashCallbackToken(alert.CallbackToken.Value())
			return nil
		},
	}

	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()), WithNotifier(fn))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)}
	if _, err := rec.Reconcile(t.Context(), req); err != nil {
		t.Fatalf("Reconcile() error: %v", err)
	}
	if !injectedConflict {
		t.Fatal("expected NotifiedAt conflict to have been injected")
	}
	if fn.alertCount() != 1 {
		t.Fatalf("expected exactly 1 NotifyAll call despite NotifiedAt conflict, got %d", fn.alertCount())
	}

	var updated v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), req.NamespacedName, &updated); err != nil {
		t.Fatalf("Get NAR error: %v", err)
	}
	if updated.Status.NotifiedAt == nil {
		t.Fatal("expected NotifiedAt to be persisted after internal conflict retry")
	}
	if updated.Status.CallbackTokenHash != firstTokenHash {
		t.Errorf("CallbackTokenHash was rotated! got %q, want %q", updated.Status.CallbackTokenHash, firstTokenHash)
	}

	// Subsequent reconcile must remain a no-op with zero duplicate alerts.
	if _, err := rec.Reconcile(t.Context(), req); err != nil {
		t.Fatalf("second Reconcile() error: %v", err)
	}
	if fn.alertCount() != 1 {
		t.Fatalf("expected alertCount to stay 1 on subsequent reconcile, got %d", fn.alertCount())
	}
}

func TestReconcilePendingReviewNotifyErrorScrubsRawToken(t *testing.T) {
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(baseTime)
	cfg := newTestConfig(t, config.PolicyKindCilium)
	backend := newTestBackend(t, cfg)
	nar := newTestNAR(v1alpha1.PolicyKindCilium, "agent-ns", "nar-leaky-err", "uid-le", "agent-pod-0", "pod-uid-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "", v1alpha1.ValidityModeTTL, baseTime, v1alpha1.PhasePendingReview)

	k8sClient := newFakeClient(t, interceptor.Funcs{}, nar)
	var leakedRawToken, leakedURL string
	fn := &fakeNotifier{
		hasProviders: true,
		onNotify: func(_ context.Context, alert notifier.Alert) error {
			leakedRawToken = alert.CallbackToken.Value()
			leakedURL = alert.ReviewCardURL
			return errors.New("upstream failed for url=" + leakedURL + " token=" + leakedRawToken)
		},
	}

	rec, err := NewNARReconciler(cfg, k8sClient, backend, WithClock(clk.Now), WithLogger(discardLogger()), WithNotifier(fn))
	if err != nil {
		t.Fatalf("NewNARReconciler() error: %v", err)
	}

	_, err = rec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(nar)})
	if err == nil {
		t.Fatal("expected error when NotifyAll fails")
	}
	if leakedRawToken == "" || leakedURL == "" {
		t.Fatal("expected rawToken and reviewCardURL to be populated")
	}
	if strings.Contains(err.Error(), leakedRawToken) {
		t.Fatalf("raw callback token leaked in Reconcile error: %v", err)
	}
	if strings.Contains(err.Error(), leakedURL) {
		t.Fatalf("signed review card URL leaked in Reconcile error: %v", err)
	}
}


