// Package notifier implements KariNoKagi's multi-channel human review alerting
// dispatcher and all 6 outbound notification providers (webhook, ntfy, matrix,
// discord, telegram, pushover).
package notifier

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/human"
)

const (
	defaultHTTPTimeout    = 15 * time.Second
	maxAPIResponseBytes   = 1 << 20 // 1 MiB
	defaultUserAgent      = "KariNoKagi"
	customMessageLabel    = "Custom message..."
	defaultDecisionMaxLen = 2000
)

// ErrNoProvidersConfigured is returned when NotifyAll is invoked on a
// Dispatcher with zero configured notification providers.
var ErrNoProvidersConfigured = errors.New("no human notification providers configured")

// Alert holds the non-prompt metadata and signed callback material needed to
// notify human reviewers about a PendingReview NetworkAccessRequest.
// Security invariant: CallbackToken and ReviewCardURL MUST NEVER be logged.
type Alert struct {
	NAR           *v1alpha1.NetworkAccessRequest
	CallbackToken logging.Secret
	ReviewCardURL string
	DecideAPIURL  string
	Presets       []string
	ExpiresAt     time.Time
}

// DecisionRecorder abstracts *human.Coordinator for interactive chat consumers.
type DecisionRecorder interface {
	RecordDecision(ctx context.Context, key client.ObjectKey, req human.DecisionRequest) (*v1alpha1.NetworkAccessRequest, error)
}

// Provider sends human review alerts to a single external channel.
type Provider interface {
	Name() string
	Notify(ctx context.Context, alert Alert) error
}

// UpdatableProvider is implemented by interactive providers that update or
// disable alert controls once a request is decided or times out.
type UpdatableProvider interface {
	Provider
	UpdateOnDecision(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) error
}

// ConsumerProvider is implemented by leader-elected outbound chat bots
// (Matrix /sync, Discord Gateway WebSocket, Telegram getUpdates).
type ConsumerProvider interface {
	Provider
	Run(ctx context.Context) error
}

type commonOptions struct {
	httpClient              *http.Client
	logger                  *slog.Logger
	discordAPIBaseURL       string
	discordGatewayURL       string
	discordReconnectBackoff time.Duration
	telegramBaseURL         string
	telegramPollTimeoutSec  int
	matrixSyncTimeoutMs     int
}

func noRedirectPolicy(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newNoRedirectHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: noRedirectPolicy,
	}
}

// cloneClientForLongPoll clones base with Timeout=0 so 30s long-poll RPCs
// (Matrix /sync, Telegram getUpdates) are bounded solely by per-request
// context deadlines rather than the short default RPC client timeout.
func cloneClientForLongPoll(base *http.Client) *http.Client {
	if base == nil {
		return newNoRedirectHTTPClient(0)
	}
	cloned := *base
	cloned.Timeout = 0
	if cloned.CheckRedirect == nil {
		cloned.CheckRedirect = noRedirectPolicy
	}
	return &cloned
}

func defaultCommonOptions() commonOptions {
	return commonOptions{
		httpClient:              newNoRedirectHTTPClient(defaultHTTPTimeout),
		logger:                  slog.Default(),
		discordAPIBaseURL:       "https://discord.com/api/v10",
		discordReconnectBackoff: time.Second,
		telegramBaseURL:         "https://api.telegram.org",
		telegramPollTimeoutSec:  30,
		matrixSyncTimeoutMs:     30000,
	}
}

// Option customizes providers and the Dispatcher.
type Option func(*commonOptions)

// WithHTTPClient injects a custom HTTP client.
func WithHTTPClient(c *http.Client) Option {
	return func(o *commonOptions) {
		if c != nil {
			o.httpClient = c
		}
	}
}

// WithLogger injects a structured logger.
func WithLogger(l *slog.Logger) Option {
	return func(o *commonOptions) {
		if l != nil {
			o.logger = l
		}
	}
}

// WithDiscordAPIBaseURL overrides the Discord REST v10 API base URL (for testing).
func WithDiscordAPIBaseURL(u string) Option {
	return func(o *commonOptions) {
		if strings.TrimSpace(u) != "" {
			o.discordAPIBaseURL = strings.TrimRight(strings.TrimSpace(u), "/")
		}
	}
}

// WithDiscordGatewayURL overrides the Discord Gateway WebSocket URL (for testing).
func WithDiscordGatewayURL(u string) Option {
	return func(o *commonOptions) {
		if strings.TrimSpace(u) != "" {
			o.discordGatewayURL = strings.TrimSpace(u)
		}
	}
}

// WithDiscordReconnectBackoff overrides initial reconnect backoff (for testing).
func WithDiscordReconnectBackoff(d time.Duration) Option {
	return func(o *commonOptions) {
		if d > 0 {
			o.discordReconnectBackoff = d
		}
	}
}

// WithTelegramBaseURL overrides the Telegram Bot API base URL (for testing).
func WithTelegramBaseURL(u string) Option {
	return func(o *commonOptions) {
		if strings.TrimSpace(u) != "" {
			o.telegramBaseURL = strings.TrimRight(strings.TrimSpace(u), "/")
		}
	}
}

// WithTelegramPollTimeout overrides the Telegram getUpdates long-poll timeout in seconds.
func WithTelegramPollTimeout(sec int) Option {
	return func(o *commonOptions) {
		if sec > 0 {
			o.telegramPollTimeoutSec = sec
		}
	}
}

// WithMatrixSyncTimeout overrides the Matrix /sync long-poll timeout.
func WithMatrixSyncTimeout(d time.Duration) Option {
	return func(o *commonOptions) {
		if d > 0 {
			o.matrixSyncTimeoutMs = int(d / time.Millisecond)
			if o.matrixSyncTimeoutMs <= 0 {
				o.matrixSyncTimeoutMs = 1
			}
		}
	}
}

// Dispatcher fans out human review alerts across all enabled providers and
// manages leader-elected interactive bot consumers.
type Dispatcher struct {
	providers []Provider
	logger    *slog.Logger
}

// NewDispatcherFromConfig constructs all providers enabled in cfg.
func NewDispatcherFromConfig(cfg *config.Config, recorder DecisionRecorder, opts ...Option) (*Dispatcher, error) {
	if cfg == nil {
		return nil, errors.New("notifier dispatcher: config must not be nil")
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}

	var providers []Provider

	if strings.TrimSpace(cfg.WebhookURL) != "" {
		p, err := NewWebhookProvider(cfg, opts...)
		if err != nil {
			return nil, err
		}
		providers = append(providers, p)
	}
	if strings.TrimSpace(cfg.NtfyURL) != "" && strings.TrimSpace(cfg.NtfyTopic) != "" {
		p, err := NewNtfyProvider(cfg, opts...)
		if err != nil {
			return nil, err
		}
		providers = append(providers, p)
	}
	if strings.TrimSpace(cfg.MatrixHomeserverURL) != "" && strings.TrimSpace(cfg.MatrixRoomID) != "" && cfg.MatrixAccessToken.IsSet() {
		p, err := NewMatrixProvider(cfg, recorder, opts...)
		if err != nil {
			return nil, err
		}
		providers = append(providers, p)
	}
	if cfg.DiscordBotToken.IsSet() && strings.TrimSpace(cfg.DiscordChannelID) != "" {
		p, err := NewDiscordProvider(cfg, recorder, opts...)
		if err != nil {
			return nil, err
		}
		providers = append(providers, p)
	}
	if cfg.TelegramBotToken.IsSet() && strings.TrimSpace(cfg.TelegramChatID) != "" {
		p, err := NewTelegramProvider(cfg, recorder, opts...)
		if err != nil {
			return nil, err
		}
		providers = append(providers, p)
	}
	if cfg.PushoverAPIToken.IsSet() && cfg.PushoverUserKey.IsSet() {
		p, err := NewPushoverProvider(cfg, opts...)
		if err != nil {
			return nil, err
		}
		providers = append(providers, p)
	}

	return &Dispatcher{
		providers: providers,
		logger:    co.logger,
	}, nil
}

// Providers returns a shallow copy of the enabled provider slice.
func (d *Dispatcher) Providers() []Provider {
	out := make([]Provider, len(d.providers))
	copy(out, d.providers)
	return out
}

// HasProviders reports whether at least one provider is active.
func (d *Dispatcher) HasProviders() bool {
	return len(d.providers) > 0
}

// NotifyAll dispatches alert to every configured provider concurrently without
// short-circuiting if one provider fails.
func (d *Dispatcher) NotifyAll(ctx context.Context, alert Alert) error {
	if len(d.providers) == 0 {
		return ErrNoProvidersConfigured
	}
	if alert.NAR == nil {
		return errors.New("notifier: alert.NAR must not be nil")
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, p := range d.providers {
		wg.Add(1)
		go func(prov Provider) {
			defer wg.Done()
			if err := prov.Notify(ctx, alert); err != nil {
				d.logger.Warn("notification provider failed",
					slog.String("provider", prov.Name()),
					slog.String("namespace", alert.NAR.Namespace),
					slog.String("request_name", alert.NAR.Name),
					slog.String("error", err.Error()),
				)
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", prov.Name(), err))
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	return errors.Join(errs...)
}

// UpdateAll notifies all UpdatableProviders that nar reached a decision/timeout.
func (d *Dispatcher) UpdateAll(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) error {
	if nar == nil {
		return nil
	}
	var errs []error
	for _, p := range d.providers {
		up, ok := p.(UpdatableProvider)
		if !ok {
			continue
		}
		if err := up.UpdateOnDecision(ctx, nar); err != nil {
			errs = append(errs, fmt.Errorf("%s update: %w", p.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// RunConsumers runs all leader-elected ConsumerProviders concurrently until ctx
// is canceled.
func (d *Dispatcher) RunConsumers(ctx context.Context) error {
	var consumers []ConsumerProvider
	for _, p := range d.providers {
		if cp, ok := p.(ConsumerProvider); ok {
			consumers = append(consumers, cp)
		}
	}
	if len(consumers) == 0 {
		<-ctx.Done()
		return nil
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, c := range consumers {
		wg.Add(1)
		go func(cp ConsumerProvider) {
			defer wg.Done()
			if err := cp.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s consumer: %w", cp.Name(), err))
				mu.Unlock()
			}
		}(c)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func formatAlertSummary(alert Alert) string {
	nar := alert.NAR
	var b strings.Builder
	fmt.Fprintf(&b, "Request: %s/%s\n", nar.Namespace, nar.Name)
	fmt.Fprintf(&b, "Pod: %s (SA: %s)\n", nar.Spec.SourcePod.Name, nar.Spec.SourcePod.ServiceAccount)
	fmt.Fprintf(&b, "Destination: %s\n", human.FormatDestination(nar.Spec.Destination))
	fmt.Fprintf(&b, "Ports: %s\n", human.FormatPorts(nar.Spec.Ports))
	fmt.Fprintf(&b, "Validity: %s", nar.Spec.ValidityMode)
	if nar.Spec.RequestedDuration != nil && nar.Spec.RequestedDuration.Duration > 0 {
		fmt.Fprintf(&b, " (requested %s)", nar.Spec.RequestedDuration.Duration)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "Justification: %s\n", strings.TrimSpace(nar.Spec.Justification))
	if esc := strings.TrimSpace(nar.Status.LLMEscalationReason); esc != "" {
		fmt.Fprintf(&b, "LLM Escalation: %s\n", esc)
	}
	if !alert.ExpiresAt.IsZero() {
		fmt.Fprintf(&b, "Deadline (UTC): %s", alert.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return strings.TrimSpace(b.String())
}

func effectivePresets(alert Alert, fallback []string) []string {
	if len(alert.Presets) > 0 {
		return alert.Presets
	}
	return fallback
}

func sanitizeHeaderValue(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ")
	return strings.TrimSpace(r.Replace(s))
}

func readBounded(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxAPIResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAPIResponseBytes {
		return nil, fmt.Errorf("response body exceeded %d bytes", maxAPIResponseBytes)
	}
	return b, nil
}

func truncateRunes(s string, maxLen int) string {
	runes := []rune(strings.TrimSpace(s))
	if len(runes) <= maxLen {
		return string(runes)
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

// scrubURLError unwraps *url.Error so raw request URLs (which may carry basic
// auth, query tokens, or bot tokens) never appear in error strings or logs.
func scrubURLError(op string, err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return fmt.Errorf("%s: %w", op, urlErr.Err)
	}
	return errors.New(op)
}
