package notifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
)

// WebhookPayload is the structured JSON body sent by WebhookProvider.
// Privacy invariant: user_prompt is intentionally omitted and remains in RAM.
type WebhookPayload struct {
	RequestID           string                   `json:"request_id"`
	Namespace           string                   `json:"namespace"`
	Name                string                   `json:"name"`
	SourcePod           v1alpha1.SourcePodRef    `json:"source_pod"`
	DestinationType     v1alpha1.DestinationType `json:"destination_type"`
	Destination         v1alpha1.DestinationSpec `json:"destination"`
	Ports               []v1alpha1.PortSpec      `json:"ports"`
	ValidityMode        v1alpha1.ValidityMode    `json:"validity_mode"`
	RequestedDuration   string                   `json:"requested_duration,omitempty"`
	Justification       string                   `json:"justification"`
	LLMEscalationReason string                   `json:"llm_escalation_reason,omitempty"`
	DenyReasonPresets   []string                 `json:"deny_reason_presets"`
	ReviewCardURL       string                   `json:"review_card_url,omitempty"`
	DecideAPIURL        string                   `json:"decide_api_url,omitempty"`
	CallbackToken       string                   `json:"callback_token"`
	ExpiresAt           time.Time                `json:"expires_at"`
}

// WebhookProvider posts JSON alerts to a generic HTTP webhook with optional
// HMAC-SHA256 signing (X-KariNoKagi-Signature-256).
type WebhookProvider struct {
	url        string
	secret     logging.Secret
	timeout    time.Duration
	presets    []string
	httpClient *http.Client
}

// NewWebhookProvider constructs a WebhookProvider from cfg.
func NewWebhookProvider(cfg *config.Config, opts ...Option) (*WebhookProvider, error) {
	if cfg == nil {
		return nil, errors.New("webhook provider: config must not be nil")
	}
	u := strings.TrimSpace(cfg.WebhookURL)
	if u == "" {
		return nil, errors.New("webhook provider: WEBHOOK_URL must be non-empty")
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	timeout := cfg.WebhookTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &WebhookProvider{
		url:        u,
		secret:     cfg.WebhookSecret,
		timeout:    timeout,
		presets:    cfg.DenyReasonPresets,
		httpClient: co.httpClient,
	}, nil
}

// Name returns the provider identifier.
func (p *WebhookProvider) Name() string { return "webhook" }

// Notify sends the JSON webhook payload with optional HMAC-SHA256 signature.
func (p *WebhookProvider) Notify(ctx context.Context, alert Alert) error {
	if alert.NAR == nil {
		return errors.New("webhook notify: nil NAR")
	}
	reqCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	reqDur := ""
	if alert.NAR.Spec.RequestedDuration != nil && alert.NAR.Spec.RequestedDuration.Duration > 0 {
		reqDur = alert.NAR.Spec.RequestedDuration.Duration.String()
	}

	payload := WebhookPayload{
		RequestID:           alert.NAR.Name,
		Namespace:           alert.NAR.Namespace,
		Name:                alert.NAR.Name,
		SourcePod:           alert.NAR.Spec.SourcePod,
		DestinationType:     alert.NAR.Spec.Destination.Type(),
		Destination:         alert.NAR.Spec.Destination,
		Ports:               alert.NAR.Spec.Ports,
		ValidityMode:        alert.NAR.Spec.ValidityMode,
		RequestedDuration:   reqDur,
		Justification:       alert.NAR.Spec.Justification,
		LLMEscalationReason: alert.NAR.Status.LLMEscalationReason,
		DenyReasonPresets:   effectivePresets(alert, p.presets),
		ReviewCardURL:       alert.ReviewCardURL,
		DecideAPIURL:        alert.DecideAPIURL,
		CallbackToken:       alert.CallbackToken.Value(),
		ExpiresAt:           alert.ExpiresAt.UTC(),
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, p.url, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", defaultUserAgent)

	if p.secret.IsSet() {
		mac := hmac.New(sha256.New, []byte(p.secret.Value()))
		mac.Write(raw)
		req.Header.Set("X-KariNoKagi-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return scrubURLError("webhook POST failed", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = readBounded(resp.Body)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
