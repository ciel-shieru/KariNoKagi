package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admission/v1"
	authv1 "k8s.io/api/authentication/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	cnpv1alpha2 "sigs.k8s.io/network-policy-api/apis/v1alpha2"
	cnpv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/controller"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/mcpserver"
	"karinokagi.jjgadgets.tech/internal/peer"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/review/human"
	"karinokagi.jjgadgets.tech/internal/validation"
)

func TestNewScheme(t *testing.T) {
	s, err := NewScheme()
	if err != nil {
		t.Fatalf("NewScheme() error = %v", err)
	}

	expectedGVKs := []schema.GroupVersionKind{
		v1alpha1.GroupVersion.WithKind("NetworkAccessRequest"),
		networkingv1.SchemeGroupVersion.WithKind("NetworkPolicy"),
		ciliumv2.SchemeGroupVersion.WithKind("CiliumNetworkPolicy"),
		{Group: cnpv1beta1.GroupVersion.Group, Version: cnpv1beta1.GroupVersion.Version, Kind: "ClusterNetworkPolicy"},
		{Group: cnpv1alpha2.GroupVersion.Group, Version: cnpv1alpha2.GroupVersion.Version, Kind: "ClusterNetworkPolicy"},
		corev1.SchemeGroupVersion.WithKind("Pod"),
		corev1.SchemeGroupVersion.WithKind("Namespace"),
		discoveryv1.SchemeGroupVersion.WithKind("EndpointSlice"),
		authv1.SchemeGroupVersion.WithKind("TokenReview"),
		admissionv1.SchemeGroupVersion.WithKind("AdmissionReview"),
		coordinationv1.SchemeGroupVersion.WithKind("Lease"),
	}

	for _, gvk := range expectedGVKs {
		if !s.Recognizes(gvk) {
			t.Errorf("scheme does not recognize expected GVK %s", gvk.String())
		}
	}
}

func TestParseListenAddr(t *testing.T) {
	tests := []struct {
		name     string
		addr     string
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{name: "wildcard port", addr: ":8443", wantHost: "", wantPort: 8443},
		{name: "ipv4 host and port", addr: "127.0.0.1:9443", wantHost: "127.0.0.1", wantPort: 9443},
		{name: "ipv6 host and port", addr: "[::1]:8080", wantHost: "::1", wantPort: 8080},
		{name: "all zeros host", addr: "0.0.0.0:8444", wantHost: "0.0.0.0", wantPort: 8444},
		{name: "trimmed spaces", addr: "  :8080  ", wantHost: "", wantPort: 8080},
		{name: "empty", addr: "", wantErr: true},
		{name: "missing colon", addr: "8443", wantErr: true},
		{name: "zero port rejected", addr: ":0", wantErr: true},
		{name: "negative port rejected", addr: ":-1", wantErr: true},
		{name: "port above max rejected", addr: ":65536", wantErr: true},
		{name: "non-numeric port rejected", addr: ":https", wantErr: true},
		{name: "missing port", addr: "127.0.0.1:", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host, port, err := parseListenAddr(tc.addr)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseListenAddr(%q) expected error, got (%q, %d)", tc.addr, host, port)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseListenAddr(%q) unexpected error: %v", tc.addr, err)
			}
			if host != tc.wantHost || port != tc.wantPort {
				t.Fatalf("parseListenAddr(%q) = (%q, %d), want (%q, %d)", tc.addr, host, port, tc.wantHost, tc.wantPort)
			}
		})
	}
}

func TestBuildWebhookServer(t *testing.T) {
	t.Run("nil config fails closed", func(t *testing.T) {
		if _, err := buildWebhookServer(nil); err == nil {
			t.Fatal("expected error for nil config")
		}
	})

	t.Run("missing TLS cert directory fails closed", func(t *testing.T) {
		cfg := validTestConfig(t, t.TempDir())
		cfg.WebhookCertDir = filepath.Join(t.TempDir(), "missing")
		if _, err := buildWebhookServer(cfg); err == nil {
			t.Fatal("expected error for missing webhook TLS certs")
		}
	})

	t.Run("invalid listen address fails closed", func(t *testing.T) {
		certDir := writeTestCertBundle(t)
		cfg := validTestConfig(t, certDir)
		cfg.WebhookListenAddr = "not-a-host-port"
		if _, err := buildWebhookServer(cfg); err == nil {
			t.Fatal("expected error for invalid webhook listen address")
		}
	})

	t.Run("valid certs and address succeeds", func(t *testing.T) {
		certDir := writeTestCertBundle(t)
		cfg := validTestConfig(t, certDir)
		cfg.WebhookListenAddr = "127.0.0.1:9443"
		srv, err := buildWebhookServer(cfg)
		if err != nil {
			t.Fatalf("buildWebhookServer() error = %v", err)
		}
		if srv == nil {
			t.Fatal("expected non-nil webhook.Server")
		}
		if srv.NeedLeaderElection() {
			t.Fatal("webhook server must not require leader election")
		}
	})
}

func TestBuildManagerOptions(t *testing.T) {
	certDir := writeTestCertBundle(t)
	cfg := validTestConfig(t, certDir)
	scheme, err := NewScheme()
	if err != nil {
		t.Fatalf("NewScheme() error = %v", err)
	}
	whSrv, err := buildWebhookServer(cfg)
	if err != nil {
		t.Fatalf("buildWebhookServer() error = %v", err)
	}

	opts, err := BuildManagerOptions(cfg, scheme, whSrv)
	if err != nil {
		t.Fatalf("BuildManagerOptions() error = %v", err)
	}
	if opts.Scheme != scheme {
		t.Error("ManagerOptions.Scheme mismatch")
	}
	if opts.Metrics.BindAddress != cfg.MetricsListenAddr {
		t.Errorf("Metrics.BindAddress = %q, want %q", opts.Metrics.BindAddress, cfg.MetricsListenAddr)
	}
	if opts.HealthProbeBindAddress != cfg.HealthProbeAddr {
		t.Errorf("HealthProbeBindAddress = %q, want %q", opts.HealthProbeBindAddress, cfg.HealthProbeAddr)
	}
	if opts.LeaderElection != cfg.LeaderElectionEnabled {
		t.Errorf("LeaderElection = %v, want %v", opts.LeaderElection, cfg.LeaderElectionEnabled)
	}
	if opts.LeaderElectionID != cfg.LeaderElectionID {
		t.Errorf("LeaderElectionID = %q, want %q", opts.LeaderElectionID, cfg.LeaderElectionID)
	}
	if opts.LeaderElectionNamespace != cfg.PodNamespace {
		t.Errorf("LeaderElectionNamespace = %q, want %q", opts.LeaderElectionNamespace, cfg.PodNamespace)
	}
	if opts.WebhookServer != whSrv {
		t.Error("WebhookServer mismatch")
	}
	if len(opts.Cache.DefaultNamespaces) != 0 {
		t.Errorf("Cache.DefaultNamespaces = %v, want empty (cluster-wide default for non-EndpointSlice resources)", opts.Cache.DefaultNamespaces)
	}
	assertEndpointSliceCacheNamespace(t, opts.Cache, cfg.PodNamespace)

	t.Run("trims PodNamespace for leader election and EndpointSlice cache", func(t *testing.T) {
		trimmedCfg := validTestConfig(t, certDir)
		trimmedCfg.PodNamespace = "  karinokagi-ha  "
		got, err := BuildManagerOptions(trimmedCfg, scheme, whSrv)
		if err != nil {
			t.Fatalf("BuildManagerOptions(trimmed PodNamespace) error = %v", err)
		}
		if got.LeaderElectionNamespace != "karinokagi-ha" {
			t.Errorf("LeaderElectionNamespace = %q, want %q", got.LeaderElectionNamespace, "karinokagi-ha")
		}
		assertEndpointSliceCacheNamespace(t, got.Cache, "karinokagi-ha")
	})

	t.Run("empty or whitespace PodNamespace fails closed", func(t *testing.T) {
		for _, ns := range []string{"", "   \t\n "} {
			badCfg := validTestConfig(t, certDir)
			badCfg.PodNamespace = ns
			if _, err := BuildManagerOptions(badCfg, scheme, whSrv); err == nil {
				t.Errorf("BuildManagerOptions(PodNamespace=%q) = nil error, want fail-closed error", ns)
			}
		}
	})

	if _, err := BuildManagerOptions(nil, scheme, whSrv); err == nil {
		t.Error("expected error for nil cfg")
	}
	if _, err := BuildManagerOptions(cfg, nil, whSrv); err == nil {
		t.Error("expected error for nil scheme")
	}
	if _, err := BuildManagerOptions(cfg, scheme, nil); err == nil {
		t.Error("expected error for nil webhookServer")
	}
}

func assertEndpointSliceCacheNamespace(t *testing.T, cacheOpts cache.Options, wantNamespace string) {
	t.Helper()
	var (
		found bool
		byObj cache.ByObject
	)
	for obj, cfg := range cacheOpts.ByObject {
		if _, ok := obj.(*discoveryv1.EndpointSlice); ok {
			if found {
				t.Fatal("Cache.ByObject contains duplicate *discoveryv1.EndpointSlice entries")
			}
			found = true
			byObj = cfg
		}
	}
	if !found {
		t.Fatalf("Cache.ByObject missing *discoveryv1.EndpointSlice entry: %#v", cacheOpts.ByObject)
	}
	if _, hasAll := byObj.Namespaces[cache.AllNamespaces]; hasAll {
		t.Fatalf("EndpointSlice cache must not watch cache.AllNamespaces (%q): %#v", cache.AllNamespaces, byObj.Namespaces)
	}
	if len(byObj.Namespaces) != 1 {
		t.Fatalf("EndpointSlice Cache.ByObject.Namespaces len = %d (%#v), want strictly 1 namespace (%q)", len(byObj.Namespaces), byObj.Namespaces, wantNamespace)
	}
	if _, ok := byObj.Namespaces[wantNamespace]; !ok {
		t.Fatalf("EndpointSlice Cache.ByObject.Namespaces = %#v, want key %q", byObj.Namespaces, wantNamespace)
	}
}

func TestBuildHTTPMux(t *testing.T) {
	certDir := writeTestCertBundle(t)
	cfg := validTestConfig(t, certDir)
	scheme, err := NewScheme()
	if err != nil {
		t.Fatalf("NewScheme() error = %v", err)
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	logger := logging.NewLogger(io.Discard, slog.LevelError)

	attestStore := attest.NewMemoryStore(cfg.AttestationTTL)
	promptStore := attest.NewPromptStore()
	tokenReviewer := peer.NewControllerRuntimeTokenReviewer(fakeClient)
	attestor, err := identity.NewOutOfBandHookAttestor(cfg, tokenReviewer, fakeClient, fakeClient, attestStore, identity.WithLogger(logger))
	if err != nil {
		t.Fatalf("NewOutOfBandHookAttestor() error = %v", err)
	}
	backend, err := policy.NewBackend(cfg)
	if err != nil {
		t.Fatalf("NewBackend() error = %v", err)
	}
	validator, err := validation.NewValidator(cfg, backend, fakeClient)
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}
	lifecycleMgr, err := controller.NewLifecycleManager(cfg, fakeClient, backend, controller.WithLogger(logger))
	if err != nil {
		t.Fatalf("NewLifecycleManager() error = %v", err)
	}
	mcpSrv, err := mcpserver.NewServer(mcpserver.Dependencies{
		Config:      cfg,
		K8sClient:   fakeClient,
		Resolver:    attestor,
		Validator:   validator,
		PromptStore: promptStore,
		Revoker:     lifecycleMgr,
		Logger:      logger,
	})
	if err != nil {
		t.Fatalf("mcpserver.NewServer() error = %v", err)
	}
	humanCoord, err := human.NewCoordinator(cfg, fakeClient, nil, human.WithLogger(logger))
	if err != nil {
		t.Fatalf("human.NewCoordinator() error = %v", err)
	}

	if _, err := BuildHTTPMux(nil, attestor, humanCoord); err == nil {
		t.Fatal("expected error for nil mcpSrv")
	}
	if _, err := BuildHTTPMux(mcpSrv, nil, humanCoord); err == nil {
		t.Fatal("expected error for nil attestor")
	}
	if _, err := BuildHTTPMux(mcpSrv, attestor, nil); err == nil {
		t.Fatal("expected error for nil humanCoord")
	}

	mux, err := BuildHTTPMux(mcpSrv, attestor, humanCoord)
	if err != nil {
		t.Fatalf("BuildHTTPMux() error = %v", err)
	}

	tests := []struct {
		name           string
		method         string
		target         string
		wantNotStatus  int
		wantExactState int // 0 means check != wantNotStatus
	}{
		{name: "mcp mounted", method: http.MethodPost, target: "/mcp", wantNotStatus: http.StatusNotFound},
		{name: "attest mounted requires auth", method: http.MethodPost, target: "/api/v1/attest", wantExactState: http.StatusUnauthorized},
		{name: "attest rejects GET", method: http.MethodGet, target: "/api/v1/attest", wantExactState: http.StatusMethodNotAllowed},
		{name: "turn-end mounted requires auth", method: http.MethodPost, target: "/api/v1/lifecycle/turn-end", wantExactState: http.StatusUnauthorized},
		{name: "session-end mounted requires auth", method: http.MethodPost, target: "/api/v1/lifecycle/session-end", wantExactState: http.StatusUnauthorized},
		{name: "review card mounted", method: http.MethodGet, target: "/review/agents/nar-123", wantExactState: http.StatusForbidden},
		{name: "decide mounted", method: http.MethodPost, target: "/api/v1/reviews/agents/nar-123/decide", wantNotStatus: http.StatusNotFound},
		{name: "unknown path returns 404", method: http.MethodGet, target: "/does-not-exist", wantExactState: http.StatusNotFound},
		{name: "unknown api path returns 404", method: http.MethodPost, target: "/api/v1/does-not-exist", wantExactState: http.StatusNotFound},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, bytes.NewReader([]byte(`{}`)))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if tc.wantExactState != 0 {
				if rec.Code != tc.wantExactState {
					t.Errorf("%s %s status = %d, want %d", tc.method, tc.target, rec.Code, tc.wantExactState)
				}
			} else if rec.Code == tc.wantNotStatus {
				t.Errorf("%s %s unexpectedly returned %d", tc.method, tc.target, rec.Code)
			}
		})
	}
}

func TestNewHTTPServerAndGracefulShutdown(t *testing.T) {
	if _, err := NewHTTPServer("invalid", http.NewServeMux()); err == nil {
		t.Fatal("expected error for invalid addr")
	}
	if _, err := NewHTTPServer(":8080", nil); err == nil {
		t.Fatal("expected error for nil handler")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong"))
	})

	srv, err := NewHTTPServer(":8080", mux)
	if err != nil {
		t.Fatalf("NewHTTPServer() error = %v", err)
	}
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Errorf("ReadHeaderTimeout = %v, want 10s", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout != 120*time.Second {
		t.Errorf("IdleTimeout = %v, want 120s", srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes != 1<<20 {
		t.Errorf("MaxHeaderBytes = %d, want %d", srv.MaxHeaderBytes, 1<<20)
	}
	if srv.WriteTimeout != 0 {
		t.Errorf("WriteTimeout = %v, want 0 (SSE /mcp streams must stay open for REVIEW_TIMEOUT)", srv.WriteTimeout)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	trackingLn := &trackingListener{Listener: ln}
	ready := &atomic.Bool{}
	readyCheck := httpReadyChecker(ready)

	// Before serving: /readyz HTTP check must report not ready.
	if err := readyCheck(nil); err == nil {
		t.Fatal("expected httpReadyChecker to return error before server starts")
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- serveHTTPWithListener(ctx, srv, trackingLn, ready, logging.NewLogger(io.Discard, slog.LevelError))
	}()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String()+"/ping", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /ping failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ping status = %d, want 200", resp.StatusCode)
	}

	// While serving: /readyz HTTP check must report ready.
	if err := readyCheck(nil); err != nil {
		t.Fatalf("expected httpReadyChecker to return nil while serving, got %v", err)
	}

	cancel()
	select {
	case serveErr := <-done:
		if serveErr != nil {
			t.Fatalf("serveHTTPWithListener shutdown error = %v", serveErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful HTTP server shutdown")
	}

	if !trackingLn.closed.Load() {
		t.Fatal("expected listener to be closed before serveHTTPWithListener returned")
	}
	// After shutdown: /readyz HTTP check must report not ready again.
	if err := readyCheck(nil); err == nil {
		t.Fatal("expected httpReadyChecker to return error after shutdown")
	}
}

func TestHTTPServerGracefulShutdownCancelsActiveSSEStream(t *testing.T) {
	handlerStarted := make(chan struct{})
	handlerExited := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /mcp-sse", func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerExited)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: open\ndata: ready\n\n"))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		close(handlerStarted)
		<-r.Context().Done()
	})

	srv, err := NewHTTPServer(":8080", mux)
	if err != nil {
		t.Fatalf("NewHTTPServer() error = %v", err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ready := &atomic.Bool{}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- serveHTTPWithListener(ctx, srv, ln, ready, logging.NewLogger(io.Discard, slog.LevelError))
	}()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String()+"/mcp-sse", nil)
	if err != nil {
		t.Fatalf("new SSE request: %v", err)
	}
	httpClient := &http.Client{}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	// Read first SSE line to confirm the streaming connection is open and active.
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "event: open") {
		t.Fatalf("unexpected SSE initial line %q, err=%v", line, err)
	}
	<-handlerStarted

	start := time.Now()
	cancel()

	select {
	case serveErr := <-done:
		if serveErr != nil {
			t.Fatalf("expected clean nil shutdown error with active SSE stream, got %v", serveErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("graceful shutdown stalled on active SSE stream")
	}

	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Errorf("shutdown took too long (%v); BaseContext cancellation did not unwind SSE handler", elapsed)
	}

	select {
	case <-handlerExited:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE handler goroutine leaked after server shutdown")
	}
	if ready.Load() {
		t.Fatal("expected HTTP readiness flag to be false after shutdown")
	}
}

type slowPromptCleaner struct {
	started chan struct{}
	expired atomic.Bool
}

func (s *slowPromptCleaner) DeletePromptAll(ctx context.Context, _ types.UID) {
	close(s.started)
	<-ctx.Done()
	s.expired.Store(true)
}

type fastDecisionUpdater struct {
	called   atomic.Bool
	gotErr   atomic.Bool
	finished chan struct{}
}

func (f *fastDecisionUpdater) UpdateAll(ctx context.Context, _ *v1alpha1.NetworkAccessRequest) error {
	defer close(f.finished)
	f.called.Store(true)
	if ctx.Err() != nil {
		f.gotErr.Store(true)
		return ctx.Err()
	}
	return nil
}

func TestNewDecisionObserverIndependentTimeouts(t *testing.T) {
	slowCleaner := &slowPromptCleaner{started: make(chan struct{})}
	fastUpdater := &fastDecisionUpdater{finished: make(chan struct{})}

	obs := newDecisionObserver(slowCleaner, fastUpdater, 150*time.Millisecond, logging.NewLogger(io.Discard, slog.LevelError))

	// Even if the caller HTTP request context is already canceled, observer uses
	// context.WithoutCancel with independent per-operation deadlines.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	nar := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "agents",
			Name:      "nar-obs-1",
			UID:       types.UID("uid-obs-1"),
		},
	}

	obsDone := make(chan struct{})
	go func() {
		defer close(obsDone)
		obs(canceledCtx, nar)
	}()

	// fastUpdater must complete immediately without waiting for slowCleaner to time out.
	select {
	case <-fastUpdater.finished:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("UpdateAll was starved/blocked by slow DeletePromptAll")
	}
	if !fastUpdater.called.Load() || fastUpdater.gotErr.Load() {
		t.Fatalf("UpdateAll called=%v gotErr=%v, want called=true gotErr=false", fastUpdater.called.Load(), fastUpdater.gotErr.Load())
	}

	<-obsDone
	if !slowCleaner.expired.Load() {
		t.Fatal("expected slow DeletePromptAll context to expire cleanly at observer timeout")
	}
}

func TestValidatePeerTokenFile(t *testing.T) {
	dir := t.TempDir()

	if err := validatePeerTokenFile(""); err == nil {
		t.Error("expected error for empty path")
	}
	if err := validatePeerTokenFile(filepath.Join(dir, "missing-token")); err == nil {
		t.Error("expected error for missing file")
	}
	if err := validatePeerTokenFile(dir); err == nil {
		t.Error("expected error for directory path")
	}

	emptyPath := filepath.Join(dir, "empty-token")
	if err := os.WriteFile(emptyPath, []byte("   \n\t "), 0o600); err != nil {
		t.Fatalf("write empty token: %v", err)
	}
	if err := validatePeerTokenFile(emptyPath); err == nil {
		t.Error("expected error for whitespace-only token file")
	}

	realToken := filepath.Join(dir, "real-token")
	if err := os.WriteFile(realToken, []byte("eyJhbGciOiJSUzI1NiJ9.payload.sig\n"), 0o600); err != nil {
		t.Fatalf("write real token: %v", err)
	}
	if err := validatePeerTokenFile(realToken); err != nil {
		t.Fatalf("validatePeerTokenFile(regular) unexpected error: %v", err)
	}

	// Kubernetes projected volumes mount tokens as symlinks; os.Stat follows them.
	linkToken := filepath.Join(dir, "symlink-token")
	if err := os.Symlink(realToken, linkToken); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if err := validatePeerTokenFile(linkToken); err != nil {
		t.Fatalf("validatePeerTokenFile(symlink) unexpected error: %v", err)
	}
}

func TestLeaderElectionRunnables(t *testing.T) {
	var nonLeaderCalled, leaderCalled bool

	nlr := nonLeaderRunnable(func(context.Context) error {
		nonLeaderCalled = true
		return nil
	})
	lr := leaderRunnable(func(context.Context) error {
		leaderCalled = true
		return nil
	})

	var _ manager.LeaderElectionRunnable = nlr
	var _ manager.Runnable = nlr
	var _ manager.LeaderElectionRunnable = lr
	var _ manager.Runnable = lr

	if nlr.NeedLeaderElection() {
		t.Error("nonLeaderRunnable.NeedLeaderElection() = true, want false")
	}
	if !lr.NeedLeaderElection() {
		t.Error("leaderRunnable.NeedLeaderElection() = false, want true")
	}

	if err := nlr.Start(t.Context()); err != nil {
		t.Fatalf("nonLeaderRunnable.Start() error = %v", err)
	}
	if err := lr.Start(t.Context()); err != nil {
		t.Fatalf("leaderRunnable.Start() error = %v", err)
	}
	if !nonLeaderCalled || !leaderCalled {
		t.Fatalf("callbacks not invoked: nonLeader=%v leader=%v", nonLeaderCalled, leaderCalled)
	}
}

func TestExtractNARKey(t *testing.T) {
	nar := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "agents",
			Name:      "nar-1",
		},
	}

	key, ok := extractNARKey(nar)
	if !ok || key != (client.ObjectKey{Namespace: "agents", Name: "nar-1"}) {
		t.Fatalf("extractNARKey(nar) = (%v, %v), want (agents/nar-1, true)", key, ok)
	}

	tombstone := toolscache.DeletedFinalStateUnknown{Key: "agents/nar-1", Obj: nar}
	key, ok = extractNARKey(tombstone)
	if !ok || key != (client.ObjectKey{Namespace: "agents", Name: "nar-1"}) {
		t.Fatalf("extractNARKey(tombstone) = (%v, %v), want (agents/nar-1, true)", key, ok)
	}

	ptrTombstone := &toolscache.DeletedFinalStateUnknown{Key: "agents/nar-1", Obj: nar}
	key, ok = extractNARKey(ptrTombstone)
	if !ok || key != (client.ObjectKey{Namespace: "agents", Name: "nar-1"}) {
		t.Fatalf("extractNARKey(&tombstone) = (%v, %v), want (agents/nar-1, true)", key, ok)
	}

	if _, ok := extractNARKey(&corev1.Pod{}); ok {
		t.Error("extractNARKey(Pod) = true, want false")
	}
	if _, ok := extractNARKey(nil); ok {
		t.Error("extractNARKey(nil) = true, want false")
	}
}

func TestWireManager(t *testing.T) {
	t.Run("alert mode fails closed without human notifier", func(t *testing.T) {
		certDir := writeTestCertBundle(t)
		cfg := validTestConfig(t, certDir)
		cfg.ReviewMode = config.ReviewModeAlert
		cfg.WebhookURL = ""

		mgr := newFakeManager(t)
		err := WireManager(t.Context(), cfg, logging.NewLogger(io.Discard, slog.LevelError), mgr)
		if err == nil {
			t.Fatal("expected WireManager to fail closed when REVIEW_MODE=alert has no notifier")
		}
	})

	t.Run("missing peer cert dir fails closed", func(t *testing.T) {
		certDir := writeTestCertBundle(t)
		cfg := validTestConfig(t, certDir)
		cfg.PeerCertDir = filepath.Join(t.TempDir(), "missing")

		mgr := newFakeManager(t)
		err := WireManager(t.Context(), cfg, logging.NewLogger(io.Discard, slog.LevelError), mgr)
		if err == nil {
			t.Fatal("expected WireManager to fail closed when peer certs are missing")
		}
	})

	t.Run("alert mode wires active-active and leader-elected components", func(t *testing.T) {
		certDir := writeTestCertBundle(t)
		cfg := validTestConfig(t, certDir)
		t.Setenv("POD_IP", "10.244.0.15")

		mgr := newFakeManager(t)
		err := WireManager(t.Context(), cfg, logging.NewLogger(io.Discard, slog.LevelError), mgr)
		if err != nil {
			t.Fatalf("WireManager() error = %v", err)
		}

		if !mgr.webhookSrv.hasPath("/mutate-pod") {
			t.Error("expected /mutate-pod webhook handler to be registered")
		}
		if _, ok := mgr.healthzChecks["healthz"]; !ok {
			t.Error("expected healthz check to be registered")
		}
		if _, ok := mgr.readyzChecks["readyz"]; !ok {
			t.Error("expected readyz check to be registered")
		}
		httpCheck, ok := mgr.readyzChecks["http"]
		if !ok {
			t.Error("expected http readyz check to be registered")
		} else if err := httpCheck(nil); err == nil {
			t.Error("expected http readyz check to fail before HTTP server starts")
		}
		if !mgr.cache.narHandlerRegistered {
			t.Error("expected NetworkAccessRequest informer event handler to be registered")
		}

		var nonLeaderCount, leaderCount int
		for _, r := range mgr.runnables {
			if ler, ok := r.(manager.LeaderElectionRunnable); ok && !ler.NeedLeaderElection() {
				nonLeaderCount++
			} else {
				leaderCount++
			}
		}
		// Active-active: attest janitor, prompt janitor, peer server, main HTTP server (4)
		if nonLeaderCount < 4 {
			t.Errorf("non-leader runnables = %d, want >= 4", nonLeaderCount)
		}
		// Leader-elected: NAR reconciler controller, Sweeper, Dispatcher RunConsumers (3)
		if leaderCount < 3 {
			t.Errorf("leader-elected runnables = %d, want >= 3", leaderCount)
		}
	})

	t.Run("llm mode without human notifier is rejected at startup", func(t *testing.T) {
		certDir := writeTestCertBundle(t)
		cfg := validTestConfig(t, certDir)
		cfg.ReviewMode = config.ReviewModeLLM
		cfg.WebhookURL = ""
		cfg.LLMBaseURL = "https://llm.internal/v1"
		cfg.LLMModel = "gpt-5-mini"

		mgr := newFakeManager(t)
		err := WireManager(t.Context(), cfg, logging.NewLogger(io.Discard, slog.LevelError), mgr)
		if err == nil {
			t.Fatal("WireManager(llm, no notifier) accepted llm mode without a human notifier (ask-human escalation cannot reach a human)")
		}
	})

	// P8 contract adaptation: REVIEW_MODE=llm exposes the three-action reviewer
	// contract, so ask-human without a notifier is a notification black hole.
	// WireManager now REJECTS llm mode without a successfully constructed
	// notifier (PLAN.md 5.5 / ADR 0016 section 4); the previous "wires cleanly
	// without consumer runnable" expectation encoded the pre-hardening contract.
	// The consumer-runnable topology check is preserved via the with-notifier
	// control subtest below.
	t.Run("llm mode with notifier wires cleanly with dispatcher consumer runnable", func(t *testing.T) {
		certDir := writeTestCertBundle(t)
		cfg := validTestConfig(t, certDir) // WebhookURL notifier configured
		cfg.ReviewMode = config.ReviewModeLLM
		cfg.LLMBaseURL = "https://llm.internal/v1"
		cfg.LLMModel = "gpt-5-mini"

		mgr := newFakeManager(t)
		if err := WireManager(t.Context(), cfg, logging.NewLogger(io.Discard, slog.LevelError), mgr); err != nil {
			t.Fatalf("WireManager(llm, webhook notifier) error = %v", err)
		}

		var leaderCount int
		for _, r := range mgr.runnables {
			if ler, ok := r.(manager.LeaderElectionRunnable); !ok || ler.NeedLeaderElection() {
				leaderCount++
			}
		}
		// Leader-elected: NAR reconciler controller, Sweeper, Dispatcher RunConsumers (3).
		if leaderCount != 3 {
			t.Errorf("leader-elected runnables in llm-with-notifier mode = %d, want 3", leaderCount)
		}
	})
	t.Run("nil arguments fail closed", func(t *testing.T) {
		certDir := writeTestCertBundle(t)
		cfg := validTestConfig(t, certDir)
		mgr := newFakeManager(t)
		logger := logging.NewLogger(io.Discard, slog.LevelError)

		if err := WireManager(nil, cfg, logger, mgr); err == nil { //nolint:staticcheck // intentionally testing nil ctx guard
			t.Error("expected error for nil ctx")
		}
		if err := WireManager(t.Context(), nil, logger, mgr); err == nil {
			t.Error("expected error for nil cfg")
		}
		if err := WireManager(t.Context(), cfg, logger, nil); err == nil {
			t.Error("expected error for nil mgr")
		}
		mgrNoWH := newFakeManager(t)
		mgrNoWH.webhookSrv = nil
		if err := WireManager(t.Context(), cfg, logger, mgrNoWH); err == nil {
			t.Error("expected error for nil webhook server")
		}
	})

	t.Run("missing or empty peer token path fails closed", func(t *testing.T) {
		certDir := writeTestCertBundle(t)
		cfg := validTestConfig(t, certDir)
		cfg.PeerTokenPath = filepath.Join(t.TempDir(), "does-not-exist")

		mgr := newFakeManager(t)
		if err := WireManager(t.Context(), cfg, logging.NewLogger(io.Discard, slog.LevelError), mgr); err == nil {
			t.Fatal("expected WireManager to fail closed when PEER_TOKEN_PATH is missing")
		}

		emptyPath := filepath.Join(t.TempDir(), "empty-token")
		if err := os.WriteFile(emptyPath, []byte(" \n "), 0o600); err != nil {
			t.Fatalf("write empty peer token: %v", err)
		}
		cfg.PeerTokenPath = emptyPath
		mgr2 := newFakeManager(t)
		if err := WireManager(t.Context(), cfg, logging.NewLogger(io.Discard, slog.LevelError), mgr2); err == nil {
			t.Fatal("expected WireManager to fail closed when PEER_TOKEN_PATH is empty")
		}
	})
}

func TestAttachNARWatcherInformerWakesOnEvents(t *testing.T) {
	scheme, err := NewScheme()
	if err != nil {
		t.Fatalf("NewScheme() error = %v", err)
	}
	nar := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "agents",
			Name:      "nar-wake-1",
		},
		Status: v1alpha1.NetworkAccessRequestStatus{
			Phase: v1alpha1.PhasePendingReview,
		},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(nar).WithObjects(nar).Build()
	watcher := mcpserver.NewClientNARWatcher(cl, mcpserver.WithPollInterval(time.Hour))

	fc := &fakeCache{}
	if err := attachNARWatcherInformer(t.Context(), fc, watcher); err != nil {
		t.Fatalf("attachNARWatcherInformer() error = %v", err)
	}
	if fc.lastNARHandler == nil {
		t.Fatal("expected informer event handler to be registered")
	}

	waitCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	done := make(chan *v1alpha1.NetworkAccessRequest, 1)
	errCh := make(chan error, 1)
	go func() {
		got, waitErr := watcher.WaitForChange(waitCtx, client.ObjectKeyFromObject(nar), func(cur *v1alpha1.NetworkAccessRequest) bool {
			return cur.Status.Phase == v1alpha1.PhaseApproved
		})
		if waitErr != nil {
			errCh <- waitErr
			return
		}
		done <- got
	}()

	// Wait briefly so WaitForChange enters its select loop while still PendingReview,
	// then update status and fire the informer handler. Because poll interval is 1h,
	// only the informer wakeup can unblock WaitForChange within 3s.
	time.Sleep(30 * time.Millisecond)
	approved := nar.DeepCopy()
	approved.Status.Phase = v1alpha1.PhaseApproved
	if err := cl.Status().Update(waitCtx, approved); err != nil {
		t.Fatalf("update NAR status: %v", err)
	}
	fc.lastNARHandler.OnUpdate(nar, approved)

	select {
	case got := <-done:
		if got.Status.Phase != v1alpha1.PhaseApproved {
			t.Fatalf("got phase %q, want Approved", got.Status.Phase)
		}
	case err := <-errCh:
		t.Fatalf("WaitForChange() error = %v", err)
	case <-waitCtx.Done():
		t.Fatal("WaitForChange did not wake on informer Update event")
	}
}

func TestValidateOptionalListenAddr(t *testing.T) {
	for _, valid := range []string{"", "0", " 0 ", ":8081", "127.0.0.1:8082"} {
		if err := validateOptionalListenAddr(valid); err != nil {
			t.Errorf("validateOptionalListenAddr(%q) unexpected error: %v", valid, err)
		}
	}
	for _, invalid := range []string{"not-a-port", ":0", ":99999", "8081"} {
		if err := validateOptionalListenAddr(invalid); err == nil {
			t.Errorf("validateOptionalListenAddr(%q) expected error", invalid)
		}
	}
}

func TestStartupConfigLogRedactsSecrets(t *testing.T) {
	certDir := writeTestCertBundle(t)
	cfg := validTestConfig(t, certDir)
	cfg.WebhookSecret = logging.NewSecret("super-secret-webhook-hmac")
	cfg.LLMAPIKey = logging.NewSecret("sk-super-secret-llm-key")
	cfg.DiscordBotToken = logging.NewSecret("discord-super-secret-token")

	var buf bytes.Buffer
	logger := logging.NewLogger(&buf, slog.LevelInfo)
	logger.Info("starting KariNoKagi controller", slog.Any("config", cfg))

	logged := buf.String()
	for _, secret := range []string{
		"super-secret-webhook-hmac",
		"sk-super-secret-llm-key",
		"discord-super-secret-token",
	} {
		if bytes.Contains([]byte(logged), []byte(secret)) {
			t.Errorf("startup log leaked secret %q", secret)
		}
	}
	if !bytes.Contains([]byte(logged), []byte(logging.RedactedValue)) {
		t.Errorf("expected startup log to contain %q, got %s", logging.RedactedValue, logged)
	}
}

func TestRunHelpAndInvalidFlags(t *testing.T) {
	var out bytes.Buffer
	if err := run(t.Context(), []string{"--help"}, &out); err != nil {
		t.Fatalf("run(--help) error = %v, want nil", err)
	}
	if err := run(t.Context(), []string{"--definitely-not-a-flag"}, &out); err == nil {
		t.Fatal("run(--definitely-not-a-flag) expected error")
	}
	if err := run(t.Context(), []string{"--review-mode=invalid"}, &out); err == nil {
		t.Fatal("run(--review-mode=invalid) expected error")
	}
}

func TestRunStructuredJSONFatalErrorLog(t *testing.T) {
	var out bytes.Buffer
	missingCertDir := filepath.Join(t.TempDir(), "missing-certs")
	secretVal := "fatal-log-webhook-secret-xyz"

	args := []string{
		"--pod-namespace=karinokagi",
		"--authorized-subjects=agents:default",
		"--review-mode=alert",
		"--webhook-url=https://hooks.example.test/karinokagi",
		"--webhook-secret=" + secretVal,
		"--webhook-cert-dir=" + missingCertDir,
	}

	err := run(t.Context(), args, &out)
	if err == nil {
		t.Fatal("expected run() to fail closed on missing webhook cert dir")
	}

	logged := out.String()
	if strings.Contains(logged, secretVal) {
		t.Fatalf("structured logs leaked webhook secret %q", secretVal)
	}

	var sawErrorRecord bool
	for _, line := range strings.Split(strings.TrimSpace(logged), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if unmarshalErr := json.Unmarshal([]byte(line), &rec); unmarshalErr != nil {
			t.Fatalf("expected valid JSON log line, got %q: %v", line, unmarshalErr)
		}
		if rec["level"] == "ERROR" && rec["msg"] == "KariNoKagi controller failed" {
			sawErrorRecord = true
			if errStr, ok := rec["error"].(string); !ok || !strings.Contains(errStr, "webhook server") {
				t.Errorf("unexpected error field in JSON error log: %#v", rec["error"])
			}
		}
	}
	if !sawErrorRecord {
		t.Fatalf("expected structured JSON ERROR record in run() output, got:\n%s", logged)
	}
}

// --- test helpers ---

func validTestConfig(t *testing.T, certDir string) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.PodNamespace = "karinokagi"
	cfg.PodName = "karinokagi-0"
	cfg.ServiceAccountName = "karinokagi"
	cfg.NetworkPolicyKind = config.PolicyKindKubernetes
	cfg.AuthorizedSubjectsRaw = []string{"agents:default"}
	cfg.WebhookCertDir = certDir
	cfg.PeerCertDir = certDir
	cfg.PeerTokenPath = filepath.Join(certDir, "peer-token")
	if err := os.WriteFile(cfg.PeerTokenPath, []byte("test-token"), 0o600); err != nil {
		t.Fatalf("write test peer token: %v", err)
	}
	cfg.ReviewMode = config.ReviewModeAlert
	cfg.WebhookURL = "https://hooks.example.test/karinokagi"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validTestConfig Validate() error = %v", err)
	}
	return cfg
}

func writeTestCertBundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "karinokagi-peer.karinokagi.svc"},
		DNSNames:              []string{"karinokagi-peer.karinokagi.svc", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	for name, data := range map[string][]byte{
		"tls.crt": certPEM,
		"tls.key": keyPEM,
		"ca.crt":  certPEM,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

type trackingListener struct {
	net.Listener
	closed atomic.Bool
}

func (l *trackingListener) Close() error {
	l.closed.Store(true)
	return l.Listener.Close()
}

type fakeWebhookServer struct {
	webhook.Server
	mu    sync.Mutex
	paths map[string]http.Handler
}

func newFakeWebhookServer() *fakeWebhookServer {
	return &fakeWebhookServer{paths: make(map[string]http.Handler)}
}

func (f *fakeWebhookServer) Register(path string, hook http.Handler) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths[path] = hook
}

func (f *fakeWebhookServer) StartedChecker() healthz.Checker {
	return healthz.Ping
}

func (f *fakeWebhookServer) hasPath(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.paths[path]
	return ok
}

type fakeInformer struct {
	cache.Informer
	onAddHandler func(toolscache.ResourceEventHandler)
}

func (f *fakeInformer) AddEventHandler(h toolscache.ResourceEventHandler) (toolscache.ResourceEventHandlerRegistration, error) {
	if f.onAddHandler != nil {
		f.onAddHandler(h)
	}
	return nil, nil
}

type fakeCache struct {
	cache.Cache
	narHandlerRegistered bool
	lastNARHandler       toolscache.ResourceEventHandler
}

func (f *fakeCache) GetInformer(_ context.Context, obj client.Object, _ ...cache.InformerGetOption) (cache.Informer, error) {
	return &fakeInformer{
		onAddHandler: func(h toolscache.ResourceEventHandler) {
			if _, ok := obj.(*v1alpha1.NetworkAccessRequest); ok {
				f.narHandlerRegistered = true
				f.lastNARHandler = h
			}
		},
	}, nil
}

type fakeManager struct {
	ctrl.Manager
	scheme        *runtime.Scheme
	cl            client.Client
	cache         *fakeCache
	webhookSrv    *fakeWebhookServer
	mapper        meta.RESTMapper
	logger        logr.Logger
	runnables     []manager.Runnable
	healthzChecks map[string]healthz.Checker
	readyzChecks  map[string]healthz.Checker
}

func newFakeManager(t *testing.T) *fakeManager {
	t.Helper()
	scheme, err := NewScheme()
	if err != nil {
		t.Fatalf("NewScheme() error = %v", err)
	}
	cnpBetaGV := schema.GroupVersion{Group: cnpv1beta1.GroupVersion.Group, Version: cnpv1beta1.GroupVersion.Version}
	cnpAlphaGV := schema.GroupVersion{Group: cnpv1alpha2.GroupVersion.Group, Version: cnpv1alpha2.GroupVersion.Version}
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{
		v1alpha1.GroupVersion,
		corev1.SchemeGroupVersion,
		networkingv1.SchemeGroupVersion,
		ciliumv2.SchemeGroupVersion,
		cnpBetaGV,
		cnpAlphaGV,
	})
	mapper.Add(v1alpha1.GroupVersion.WithKind("NetworkAccessRequest"), meta.RESTScopeNamespace)
	mapper.Add(corev1.SchemeGroupVersion.WithKind("Pod"), meta.RESTScopeNamespace)
	mapper.Add(networkingv1.SchemeGroupVersion.WithKind("NetworkPolicy"), meta.RESTScopeNamespace)
	mapper.Add(ciliumv2.SchemeGroupVersion.WithKind("CiliumNetworkPolicy"), meta.RESTScopeNamespace)
	mapper.Add(cnpBetaGV.WithKind("ClusterNetworkPolicy"), meta.RESTScopeRoot)
	mapper.Add(cnpAlphaGV.WithKind("ClusterNetworkPolicy"), meta.RESTScopeRoot)

	return &fakeManager{
		scheme:        scheme,
		cl:            fake.NewClientBuilder().WithScheme(scheme).Build(),
		cache:         &fakeCache{},
		webhookSrv:    newFakeWebhookServer(),
		mapper:        mapper,
		logger:        logr.Discard(),
		healthzChecks: make(map[string]healthz.Checker),
		readyzChecks:  make(map[string]healthz.Checker),
	}
}

func (m *fakeManager) GetClient() client.Client    { return m.cl }
func (m *fakeManager) GetAPIReader() client.Reader { return m.cl }
func (m *fakeManager) GetCache() cache.Cache       { return m.cache }
func (m *fakeManager) GetScheme() *runtime.Scheme  { return m.scheme }
func (m *fakeManager) GetWebhookServer() webhook.Server {
	if m.webhookSrv == nil {
		return nil
	}
	return m.webhookSrv
}
func (m *fakeManager) GetRESTMapper() meta.RESTMapper { return m.mapper }
func (m *fakeManager) GetLogger() logr.Logger         { return m.logger }
func (m *fakeManager) GetControllerOptions() ctrlconfig.Controller {
	skip := true
	return ctrlconfig.Controller{SkipNameValidation: &skip}
}

func (m *fakeManager) Add(r manager.Runnable) error {
	if r == nil {
		return errors.New("runnable must not be nil")
	}
	m.runnables = append(m.runnables, r)
	return nil
}

func (m *fakeManager) AddHealthzCheck(name string, check healthz.Checker) error {
	m.healthzChecks[name] = check
	return nil
}

func (m *fakeManager) AddReadyzCheck(name string, check healthz.Checker) error {
	m.readyzChecks[name] = check
	return nil
}

var _ = types.UID("")

// PLAN.md Section 3.6 item 3 (Stage B) — startup composition-root contract:
// REVIEW_MODE=llm exposes the three-action reviewer contract (allow/deny/
// ask-human), so it MUST NOT start without an active human notifier; otherwise
// ask-human escalation becomes a notification black hole (unnotified
// PendingReview). [INTENDED-FAILURE]: today WireManager accepts llm mode with
// no notifier at all.
func TestWireManagerLLMModeRequiresHumanNotifier(t *testing.T) {
	certDir := writeTestCertBundle(t)

	t.Run("llm mode without any notifier is rejected", func(t *testing.T) {
		cfg := validTestConfig(t, certDir)
		cfg.ReviewMode = config.ReviewModeLLM
		cfg.WebhookURL = ""
		cfg.LLMBaseURL = "https://llm.internal/v1"
		cfg.LLMModel = "gpt-5-mini"
		if cfg.HasHumanNotifier() {
			t.Fatalf("test setup: notifier unexpectedly configured")
		}

		mgr := newFakeManager(t)
		err := WireManager(t.Context(), cfg, logging.NewLogger(io.Discard, slog.LevelError), mgr)
		if err == nil {
			t.Fatal("[INTENDED-FAILURE] WireManager accepted REVIEW_MODE=llm without any human notifier (ask-human escalation cannot reach a human)")
		}
	})

	t.Run("llm mode with notifier wires cleanly (control)", func(t *testing.T) {
		// [REGRESSION] control: with a configured notifier the llm composition
		// root must keep working.
		cfg := validTestConfig(t, certDir)
		cfg.ReviewMode = config.ReviewModeLLM
		cfg.LLMBaseURL = "https://llm.internal/v1"
		cfg.LLMModel = "gpt-5-mini"

		mgr := newFakeManager(t)
		if err := WireManager(t.Context(), cfg, logging.NewLogger(io.Discard, slog.LevelError), mgr); err != nil {
			t.Errorf("[REGRESSION] WireManager(llm, webhook notifier) error = %v", err)
		}
	})
}
