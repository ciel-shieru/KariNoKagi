package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/spf13/pflag"
	admissionv1 "k8s.io/api/admission/v1"
	authv1 "k8s.io/api/authentication/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/admission"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/controller"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/mcpserver"
	"karinokagi.jjgadgets.tech/internal/peer"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/review/human"
	"karinokagi.jjgadgets.tech/internal/review/llm"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
	"karinokagi.jjgadgets.tech/internal/validation"
)

const (
	webhookPathMutatePod = "/mutate-pod"
	webhookCertFileName  = "tls.crt"
	webhookKeyFileName   = "tls.key"

	httpReadHeaderTimeout = 10 * time.Second
	httpIdleTimeout       = 120 * time.Second
	httpMaxHeaderBytes    = 1 << 20 // 1 MiB
	httpShutdownTimeout   = 10 * time.Second
	observerTimeout       = 5 * time.Second
	maxPeerTokenFileBytes = 64 << 10 // 64 KiB
)

// NewScheme constructs the runtime.Scheme with all KariNoKagi CRDs, policy
// backend APIs, and core Kubernetes APIs required by the controller.
func NewScheme() (*runtime.Scheme, error) {
	s := runtime.NewScheme()
	adders := []func(*runtime.Scheme) error{
		policy.AddToScheme,
		corev1.AddToScheme,
		discoveryv1.AddToScheme,
		admissionv1.AddToScheme,
		authv1.AddToScheme,
		coordinationv1.AddToScheme,
	}
	for _, add := range adders {
		if err := add(s); err != nil {
			return nil, fmt.Errorf("register kubernetes scheme: %w", err)
		}
	}
	return s, nil
}

// parseListenAddr splits and validates a host:port listen address, failing
// closed on empty, malformed, or out-of-range ports.
func parseListenAddr(addr string) (string, int, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", 0, errors.New("listen address must be non-empty")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", 0, fmt.Errorf("parse listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("listen address %q has invalid TCP port %q", addr, portStr)
	}
	return host, port, nil
}

// validatePeerTokenFile fails closed if PEER_TOKEN_PATH does not resolve to a
// readable, non-empty regular file (following symlinks for Kubernetes projected
// ServiceAccount token volumes). Token contents are never echoed in errors.
func validatePeerTokenFile(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return errors.New("PEER_TOKEN_PATH must be non-empty")
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return fmt.Errorf("stat PEER_TOKEN_PATH %q: %w", trimmed, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("PEER_TOKEN_PATH %q must be a regular file", trimmed)
	}
	f, err := os.Open(trimmed)
	if err != nil {
		return fmt.Errorf("open PEER_TOKEN_PATH %q: %w", trimmed, err)
	}
	defer func() {
		_ = f.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(f, maxPeerTokenFileBytes+1))
	if err != nil {
		return fmt.Errorf("read PEER_TOKEN_PATH %q: %w", trimmed, err)
	}
	if len(raw) > maxPeerTokenFileBytes {
		return fmt.Errorf("PEER_TOKEN_PATH %q exceeds maximum token size", trimmed)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return fmt.Errorf("PEER_TOKEN_PATH %q is empty", trimmed)
	}
	return nil
}

// buildWebhookServer validates the webhook listen address and eagerly verifies
// that TLS serving certificates exist and load cleanly before constructing the
// controller-runtime webhook.Server.
func buildWebhookServer(cfg *config.Config) (webhook.Server, error) {
	if cfg == nil {
		return nil, errors.New("webhook server: config must not be nil")
	}
	host, port, err := parseListenAddr(cfg.WebhookListenAddr)
	if err != nil {
		return nil, fmt.Errorf("webhook server listen address: %w", err)
	}
	certDir := strings.TrimSpace(cfg.WebhookCertDir)
	if certDir == "" {
		return nil, errors.New("webhook server: WEBHOOK_CERT_DIR must be non-empty")
	}
	certPath := filepath.Join(certDir, webhookCertFileName)
	keyPath := filepath.Join(certDir, webhookKeyFileName)
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		return nil, fmt.Errorf("webhook server: load TLS keypair from %q: %w", certDir, err)
	}

	return webhook.NewServer(webhook.Options{
		Host:     host,
		Port:     port,
		CertDir:  certDir,
		CertName: webhookCertFileName,
		KeyName:  webhookKeyFileName,
		TLSOpts: []func(*tls.Config){
			func(tc *tls.Config) {
				tc.MinVersion = tls.VersionTLS13
			},
		},
	}), nil
}

// validateOptionalListenAddr validates listen addresses that may be disabled
// with "" or "0" (controller-runtime convention for metrics and health probes).
func validateOptionalListenAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" || trimmed == "0" {
		return nil
	}
	_, _, err := parseListenAddr(trimmed)
	return err
}

// BuildManagerOptions constructs controller-runtime Manager options from cfg.
func BuildManagerOptions(cfg *config.Config, scheme *runtime.Scheme, webhookServer webhook.Server) (ctrl.Options, error) {
	if cfg == nil {
		return ctrl.Options{}, errors.New("manager options: config must not be nil")
	}
	if scheme == nil {
		return ctrl.Options{}, errors.New("manager options: scheme must not be nil")
	}
	if webhookServer == nil {
		return ctrl.Options{}, errors.New("manager options: webhook server must not be nil")
	}
	podNamespace := strings.TrimSpace(cfg.PodNamespace)
	if podNamespace == "" {
		return ctrl.Options{}, errors.New("manager options: POD_NAMESPACE must be non-empty")
	}
	if _, _, err := parseListenAddr(cfg.MCPListenAddr); err != nil {
		return ctrl.Options{}, fmt.Errorf("manager options: MCP_LISTEN_ADDR: %w", err)
	}
	if _, _, err := parseListenAddr(cfg.PeerListenAddr); err != nil {
		return ctrl.Options{}, fmt.Errorf("manager options: PEER_LISTEN_ADDR: %w", err)
	}
	if err := validateOptionalListenAddr(cfg.MetricsListenAddr); err != nil {
		return ctrl.Options{}, fmt.Errorf("manager options: METRICS_LISTEN_ADDR: %w", err)
	}
	if err := validateOptionalListenAddr(cfg.HealthProbeAddr); err != nil {
		return ctrl.Options{}, fmt.Errorf("manager options: HEALTH_PROBE_ADDR: %w", err)
	}

	return ctrl.Options{
		Scheme: scheme,
		Cache: cache.Options{
			// EndpointSlice RBAC is strictly namespace-scoped to KariNoKagi's own
			// release namespace (least privilege). Scope its informer cache here so
			// controller-runtime never starts a cluster-wide EndpointSlice reflector.
			ByObject: map[client.Object]cache.ByObject{
				&discoveryv1.EndpointSlice{}: {
					Namespaces: map[string]cache.Config{
						podNamespace: {},
					},
				},
			},
		},
		Metrics: metricsserver.Options{
			BindAddress: strings.TrimSpace(cfg.MetricsListenAddr),
		},
		HealthProbeBindAddress:  strings.TrimSpace(cfg.HealthProbeAddr),
		LeaderElection:          cfg.LeaderElectionEnabled,
		LeaderElectionID:        cfg.LeaderElectionID,
		LeaderElectionNamespace: podNamespace,
		WebhookServer:           webhookServer,
	}, nil
}

// BuildHTTPMux wires KariNoKagi's Active-Active HTTP plane (:8080):
//   - /mcp, /api/v1/lifecycle/turn-end, /api/v1/lifecycle/session-end
//   - POST /api/v1/attest
//   - GET /review/{namespace}/{narName}, POST /api/v1/reviews/{namespace}/{narName}/decide
func BuildHTTPMux(
	mcpSrv *mcpserver.Server,
	attestor *identity.OutOfBandHookAttestor,
	humanCoord *human.Coordinator,
) (*http.ServeMux, error) {
	if mcpSrv == nil {
		return nil, errors.New("http mux: mcp server must not be nil")
	}
	if attestor == nil {
		return nil, errors.New("http mux: attestor must not be nil")
	}
	if humanCoord == nil {
		return nil, errors.New("http mux: human coordinator must not be nil")
	}

	mux := http.NewServeMux()
	mcpSrv.RegisterRoutes(mux)
	mux.Handle("POST /api/v1/attest", http.HandlerFunc(attestor.HandleAttest))
	humanCoord.RegisterRoutes(mux)
	return mux, nil
}

// NewHTTPServer builds the hardened Active-Active HTTP server for :8080.
// WriteTimeout is intentionally omitted so Streamable-HTTP SSE /mcp streams
// remain open for the duration of REVIEW_TIMEOUT.
func NewHTTPServer(addr string, handler http.Handler) (*http.Server, error) {
	if _, _, err := parseListenAddr(addr); err != nil {
		return nil, fmt.Errorf("http server: %w", err)
	}
	if handler == nil {
		return nil, errors.New("http server: handler must not be nil")
	}
	return &http.Server{
		Addr:              strings.TrimSpace(addr),
		Handler:           handler,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    httpMaxHeaderBytes,
	}, nil
}

func httpReadyChecker(ready *atomic.Bool) healthz.Checker {
	return func(_ *http.Request) error {
		if ready == nil || !ready.Load() {
			return errors.New("HTTP server listener is not ready")
		}
		return nil
	}
}

func serveHTTPServer(ctx context.Context, srv *http.Server, ready *atomic.Bool, logger *slog.Logger) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("listen HTTP server on %s: %w", srv.Addr, err)
	}
	return serveHTTPWithListener(ctx, srv, ln, ready, logger)
}

func serveHTTPWithListener(ctx context.Context, srv *http.Server, ln net.Listener, ready *atomic.Bool, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	baseCtx, cancelBase := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelBase()
	if srv.BaseContext == nil {
		srv.BaseContext = func(net.Listener) context.Context {
			return baseCtx
		}
	}

	if ready != nil {
		ready.Store(true)
		defer ready.Store(false)
	}
	logger.Info("starting HTTP server", slog.String("addr", ln.Addr().String()))

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		if ready != nil {
			ready.Store(false)
		}
		// Cancel BaseContext so long-lived SSE /mcp handlers exit promptly on shutdown.
		cancelBase()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), httpShutdownTimeout)
		defer cancel()
		shutdownErr := srv.Shutdown(shutdownCtx)
		if shutdownErr != nil {
			_ = srv.Close()
		}
		serveErr := <-errCh
		return errors.Join(shutdownErr, serveErr)
	case serveErr := <-errCh:
		return serveErr
	}
}

type runnableFunc struct {
	needLeaderElection bool
	fn                 func(context.Context) error
}

var (
	_ manager.Runnable               = (*runnableFunc)(nil)
	_ manager.LeaderElectionRunnable = (*runnableFunc)(nil)
)

func (r *runnableFunc) Start(ctx context.Context) error {
	return r.fn(ctx)
}

func (r *runnableFunc) NeedLeaderElection() bool {
	return r.needLeaderElection
}

func nonLeaderRunnable(fn func(context.Context) error) *runnableFunc {
	return &runnableFunc{needLeaderElection: false, fn: fn}
}

func leaderRunnable(fn func(context.Context) error) *runnableFunc {
	return &runnableFunc{needLeaderElection: true, fn: fn}
}

type promptDeleterAll interface {
	DeletePromptAll(ctx context.Context, narUID types.UID)
}

type decisionUpdater interface {
	UpdateAll(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) error
}

// newDecisionObserver builds a human.DecisionObserver that wipes RAM prompts
// across all replicas and updates interactive chat messages concurrently with
// independent bounded timeouts so a slow sibling peer cannot starve UpdateAll.
func newDecisionObserver(
	prompts promptDeleterAll,
	updater decisionUpdater,
	timeout time.Duration,
	logger *slog.Logger,
) human.DecisionObserver {
	if timeout <= 0 {
		timeout = observerTimeout
	}
	if logger == nil {
		logger = slog.Default()
	}

	return func(obsCtx context.Context, nar *v1alpha1.NetworkAccessRequest) {
		if nar == nil {
			return
		}
		baseCtx := context.WithoutCancel(obsCtx)
		var wg sync.WaitGroup

		if prompts != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				pCtx, cancel := context.WithTimeout(baseCtx, timeout)
				defer cancel()
				prompts.DeletePromptAll(pCtx, nar.UID)
			}()
		}

		if updater != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				uCtx, cancel := context.WithTimeout(baseCtx, timeout)
				defer cancel()
				if err := updater.UpdateAll(uCtx, nar); err != nil {
					logger.Warn("failed updating interactive human review notifications",
						slog.String("namespace", nar.Namespace),
						slog.String("request_name", nar.Name),
						slog.String("error", err.Error()),
					)
				}
			}()
		}

		wg.Wait()
	}
}

func extractNARKey(obj any) (client.ObjectKey, bool) {
	switch typed := obj.(type) {
	case *v1alpha1.NetworkAccessRequest:
		if typed == nil {
			return client.ObjectKey{}, false
		}
		return client.ObjectKeyFromObject(typed), true
	case toolscache.DeletedFinalStateUnknown:
		return extractNARKey(typed.Obj)
	case *toolscache.DeletedFinalStateUnknown:
		if typed == nil {
			return client.ObjectKey{}, false
		}
		return extractNARKey(typed.Obj)
	default:
		return client.ObjectKey{}, false
	}
}

func attachNARWatcherInformer(ctx context.Context, c cache.Cache, watcher *mcpserver.ClientNARWatcher) error {
	if c == nil {
		return errors.New("manager cache must not be nil")
	}
	if watcher == nil {
		return errors.New("NAR watcher must not be nil")
	}

	inf, err := c.GetInformer(ctx, &v1alpha1.NetworkAccessRequest{}, cache.BlockUntilSynced(false))
	if err != nil {
		return fmt.Errorf("get NetworkAccessRequest informer: %w", err)
	}
	notify := func(obj any) {
		if key, ok := extractNARKey(obj); ok {
			watcher.Notify(key)
		}
	}
	_, err = inf.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc: notify,
		UpdateFunc: func(_, newObj any) {
			notify(newObj)
		},
		DeleteFunc: notify,
	})
	if err != nil {
		return fmt.Errorf("register NetworkAccessRequest informer handler: %w", err)
	}
	return nil
}

// WireManager wires all Active-Active HTTP/webhook/peer subsystems and all
// Leader-Elected controller/sweeper/notifier-consumer subsystems onto mgr.
func WireManager(ctx context.Context, cfg *config.Config, logger *slog.Logger, mgr ctrl.Manager) error {
	if ctx == nil {
		return errors.New("wire manager: context must not be nil")
	}
	if cfg == nil {
		return errors.New("wire manager: config must not be nil")
	}
	if mgr == nil {
		return errors.New("wire manager: manager must not be nil")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate config: %w", err)
	}
	if cfg.ReviewMode == config.ReviewModeAlert && !cfg.HasHumanNotifier() {
		return errors.New("REVIEW_MODE=alert requires at least one configured human notification provider")
	}
	if err := validatePeerTokenFile(cfg.PeerTokenPath); err != nil {
		return fmt.Errorf("validate peer token file: %w", err)
	}

	// Admission webhook (/mutate-pod) & health/readiness probes.
	webhookSrv := mgr.GetWebhookServer()
	if webhookSrv == nil {
		return errors.New("wire manager: manager webhook server must not be nil")
	}
	podMutator, err := admission.NewPodMutator(cfg, logger)
	if err != nil {
		return fmt.Errorf("init pod mutator: %w", err)
	}
	webhookSrv.Register(webhookPathMutatePod, admission.NewHTTPHandler(podMutator, logger))

	httpReady := &atomic.Bool{}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return fmt.Errorf("register healthz check: %w", err)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return fmt.Errorf("register readyz check: %w", err)
	}
	if err := mgr.AddReadyzCheck("http", httpReadyChecker(httpReady)); err != nil {
		return fmt.Errorf("register http readyz check: %w", err)
	}
	if checker := webhookSrv.StartedChecker(); checker != nil {
		if err := mgr.AddReadyzCheck("webhook", checker); err != nil {
			return fmt.Errorf("register webhook readyz check: %w", err)
		}
	}

	// Active-Active in-memory attestation & PendingReview prompt stores + janitors.
	attestStore := attest.NewMemoryStore(cfg.AttestationTTL)
	if err := mgr.Add(nonLeaderRunnable(func(runCtx context.Context) error {
		attestStore.StartJanitor(runCtx, 0)
		<-runCtx.Done()
		return nil
	})); err != nil {
		return fmt.Errorf("register attestation store janitor: %w", err)
	}

	promptStore := attest.NewPromptStore()
	if err := mgr.Add(nonLeaderRunnable(func(runCtx context.Context) error {
		promptStore.StartJanitor(runCtx, 0)
		<-runCtx.Done()
		return nil
	})); err != nil {
		return fmt.Errorf("register prompt store janitor: %w", err)
	}

	// Active-Active peer TLS reloader, EndpointSlice discovery, peer auth, server, and client.
	// The CNSA 2.0 policy (ADR 0013) is config-driven: --peer-tls-require-mldsa87
	// (default true) enforces ML-DSA-87 peer chains; false relaxes to ECDSA P-521 only.
	certReloader, err := peer.NewCertReloaderWithPolicy(cfg.PeerCertDir, cfg.PeerTLSRequireMLDSA87, logger)
	if err != nil {
		return fmt.Errorf("init peer cert reloader: %w", err)
	}
	var discOpts []peer.DiscovererOption
	if rawPodIP := strings.TrimSpace(os.Getenv("POD_IP")); rawPodIP != "" {
		discOpts = append(discOpts, peer.WithSelfIPs(strings.Split(rawPodIP, ",")...))
	}
	discoverer := peer.NewEndpointSliceDiscoverer(mgr.GetClient(), cfg, discOpts...)
	tokenReviewer := peer.NewControllerRuntimeTokenReviewer(mgr.GetClient())
	peerAuth, err := peer.NewTokenAuthenticator(cfg, tokenReviewer)
	if err != nil {
		return fmt.Errorf("init peer token authenticator: %w", err)
	}
	peerServer, err := peer.NewServer(cfg, attestStore, promptStore, peerAuth, certReloader, logger)
	if err != nil {
		return fmt.Errorf("init peer server: %w", err)
	}
	if err := mgr.Add(nonLeaderRunnable(peerServer.ListenAndServe)); err != nil {
		return fmt.Errorf("register peer server runnable: %w", err)
	}

	peerClient, err := peer.NewClient(
		cfg,
		discoverer,
		certReloader,
		peer.WithLocalPromptStore(promptStore),
		peer.WithLogger(logger),
	)
	if err != nil {
		return fmt.Errorf("init peer client: %w", err)
	}

	// Identity attestor, policy backend, deterministic validator, and human review coordinator.
	attestor, err := identity.NewOutOfBandHookAttestor(
		cfg,
		tokenReviewer,
		mgr.GetClient(),
		mgr.GetAPIReader(),
		attestStore,
		identity.WithPeerClient(peerClient),
		identity.WithLogger(logger),
	)
	if err != nil {
		return fmt.Errorf("init identity attestor: %w", err)
	}

	backend, err := policy.NewBackend(cfg)
	if err != nil {
		return fmt.Errorf("init policy backend: %w", err)
	}

	validator, err := validation.NewValidator(cfg, backend, mgr.GetClient())
	if err != nil {
		return fmt.Errorf("init request validator: %w", err)
	}

	humanCoord, err := human.NewCoordinator(cfg, mgr.GetClient(), peerClient, human.WithLogger(logger))
	if err != nil {
		return fmt.Errorf("init human review coordinator: %w", err)
	}

	var (
		dispatcher *notifier.Dispatcher
		notif      controller.Notifier
		updater    decisionUpdater
	)
	if cfg.HasHumanNotifier() {
		dispatcher, err = notifier.NewDispatcherFromConfig(cfg, humanCoord, notifier.WithLogger(logger))
		if err != nil {
			return fmt.Errorf("init human notification dispatcher: %w", err)
		}
		if dispatcher.HasProviders() {
			notif = dispatcher
			updater = dispatcher
		}
	}
	if cfg.ReviewMode == config.ReviewModeAlert && notif == nil {
		return errors.New("REVIEW_MODE=alert requires at least one active human notification provider")
	}
	// REVIEW_MODE=llm exposes the three-action reviewer contract (allow/deny/
	// ask-human): an ask-human that cannot reach a human is a notification black
	// hole, so llm mode requires a successfully CONSTRUCTED notifier, not merely
	// a configured notification string (PLAN.md 5.5, ADR 0016 §4, watch-out 16).
	if cfg.ReviewMode == config.ReviewModeLLM && notif == nil {
		return errors.New("REVIEW_MODE=llm requires at least one active human notification provider")
	}

	humanCoord.RegisterObserver(newDecisionObserver(peerClient, updater, observerTimeout, logger))

	// Optional LLM reviewer when REVIEW_MODE=llm.
	var llmReviewer mcpserver.LLMReviewer
	if cfg.ReviewMode == config.ReviewModeLLM {
		reviewer, err := llm.NewReviewer(cfg, llm.WithLogger(logger))
		if err != nil {
			return fmt.Errorf("init llm reviewer: %w", err)
		}
		llmReviewer = reviewer
		logger.Info("initialized LLM auto-reviewer",
			slog.String("reviewer_prompt_version", llm.ReviewerPromptVersion),
			slog.String("reviewer_schema_version", llm.ReviewerSchemaVersion),
			slog.String("llm_api_mode", string(cfg.LLMAPIMode)),
			slog.String("prompt_trust_min_for_auto_allow", string(cfg.EffectivePromptTrustMinForAutoAllow())),
		)
	}

	ctrlOpts := []controller.Option{
		controller.WithLogger(logger),
		controller.WithPromptCleaner(peerClient),
	}
	if notif != nil {
		ctrlOpts = append(ctrlOpts, controller.WithNotifier(notif))
	}

	lifecycleMgr, err := controller.NewLifecycleManager(cfg, mgr.GetClient(), backend, ctrlOpts...)
	if err != nil {
		return fmt.Errorf("init lifecycle manager: %w", err)
	}

	// Cross-replica informer wakeup for long-polling /mcp reviews.
	narWatcher := mcpserver.NewClientNARWatcher(mgr.GetClient())
	if err := attachNARWatcherInformer(ctx, mgr.GetCache(), narWatcher); err != nil {
		return fmt.Errorf("attach NAR watcher informer: %w", err)
	}

	mcpSrv, err := mcpserver.NewServer(mcpserver.Dependencies{
		Config:        cfg,
		K8sClient:     mgr.GetClient(),
		Resolver:      attestor,
		Validator:     validator,
		LLMReviewer:   llmReviewer,
		PromptStore:   promptStore,
		PromptCleaner: peerClient,
		Revoker:       lifecycleMgr,
		Watcher:       narWatcher,
		// Escalation availability reflects actual notifier CONSTRUCTION success
		// (notif != nil), so runHumanReview can fail closed before any NAR
		// creation when no human notifier exists at runtime (ADR 0016 §4).
		HumanEscalationAvailable: notif != nil,
		Logger:                   logger,
	})
	if err != nil {
		return fmt.Errorf("init MCP server: %w", err)
	}

	// Main Active-Active HTTP server (:8080).
	mux, err := BuildHTTPMux(mcpSrv, attestor, humanCoord)
	if err != nil {
		return fmt.Errorf("build HTTP mux: %w", err)
	}
	httpSrv, err := NewHTTPServer(cfg.MCPListenAddr, mux)
	if err != nil {
		return fmt.Errorf("build HTTP server: %w", err)
	}
	if err := mgr.Add(nonLeaderRunnable(func(runCtx context.Context) error {
		return serveHTTPServer(runCtx, httpSrv, httpReady, logger)
	})); err != nil {
		return fmt.Errorf("register HTTP server runnable: %w", err)
	}

	// Leader-Elected plane: NetworkAccessRequest reconciler, periodic sweeper, and outbound bot consumers.
	reconciler, err := controller.NewNARReconciler(cfg, mgr.GetClient(), backend, ctrlOpts...)
	if err != nil {
		return fmt.Errorf("init NAR reconciler: %w", err)
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("setup NAR reconciler with manager: %w", err)
	}

	sweeper, err := controller.NewSweeper(cfg, mgr.GetClient(), backend, reconciler, ctrlOpts...)
	if err != nil {
		return fmt.Errorf("init controller sweeper: %w", err)
	}
	if err := mgr.Add(sweeper); err != nil {
		return fmt.Errorf("register controller sweeper: %w", err)
	}

	if dispatcher != nil && dispatcher.HasProviders() {
		if err := mgr.Add(leaderRunnable(dispatcher.RunConsumers)); err != nil {
			return fmt.Errorf("register notification consumer runnable: %w", err)
		}
	}

	return nil
}

func run(ctx context.Context, args []string, logOut io.Writer) error {
	cfg, err := config.Load(args)
	if err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("load config: %w", err)
	}

	level, err := logging.ParseLevel(cfg.LogLevel)
	if err != nil {
		return fmt.Errorf("parse log level: %w", err)
	}
	if logOut == nil {
		logOut = os.Stdout
	}
	logger := logging.NewLogger(logOut, level)
	slog.SetDefault(logger)
	ctrl.SetLogger(logr.FromSlogHandler(logger.Handler()))

	logger.Info("starting KariNoKagi controller",
		slog.String("reviewer_prompt_version", llm.ReviewerPromptVersion),
		slog.String("reviewer_schema_version", llm.ReviewerSchemaVersion),
		slog.Any("config", cfg),
	)

	if err := runController(ctx, cfg, logger); err != nil {
		logger.Error("KariNoKagi controller failed", slog.String("error", err.Error()))
		return err
	}
	return nil
}

func runController(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	scheme, err := NewScheme()
	if err != nil {
		return err
	}
	webhookSrv, err := buildWebhookServer(cfg)
	if err != nil {
		return err
	}
	mgrOpts, err := BuildManagerOptions(cfg, scheme, webhookSrv)
	if err != nil {
		return err
	}

	restCfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("load kubernetes REST config: %w", err)
	}

	mgr, err := ctrl.NewManager(restCfg, mgrOpts)
	if err != nil {
		return fmt.Errorf("create controller manager: %w", err)
	}

	if err := WireManager(ctx, cfg, logger, mgr); err != nil {
		return err
	}

	if err := mgr.Start(ctx); err != nil {
		return fmt.Errorf("run controller manager: %w", err)
	}
	return nil
}
