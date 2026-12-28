package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
)

// PushoverProvider sends push notifications pointing to the signed HTML Review Card.
type PushoverProvider struct {
	apiURL     string
	apiToken   logging.Secret
	userKey    logging.Secret
	httpClient *http.Client
}

// NewPushoverProvider constructs a PushoverProvider from cfg.
func NewPushoverProvider(cfg *config.Config, opts ...Option) (*PushoverProvider, error) {
	if cfg == nil {
		return nil, errors.New("pushover provider: config must not be nil")
	}
	if !cfg.PushoverAPIToken.IsSet() || !cfg.PushoverUserKey.IsSet() {
		return nil, errors.New("pushover provider: PUSHOVER_API_TOKEN and PUSHOVER_USER_KEY must be set")
	}
	apiURL := strings.TrimSpace(cfg.PushoverAPIURL)
	if apiURL == "" {
		apiURL = "https://api.pushover.net/1/messages.json"
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	return &PushoverProvider{
		apiURL:     apiURL,
		apiToken:   cfg.PushoverAPIToken,
		userKey:    cfg.PushoverUserKey,
		httpClient: co.httpClient,
	}, nil
}

// Name returns the provider identifier.
func (p *PushoverProvider) Name() string { return "pushover" }

// Notify sends a Pushover message with url & url_title linking to the Review Card.
func (p *PushoverProvider) Notify(ctx context.Context, alert Alert) error {
	if alert.NAR == nil {
		return errors.New("pushover notify: nil NAR")
	}
	if alert.ReviewCardURL == "" {
		return errors.New("pushover notify: ReviewCardURL must be set")
	}

	form := url.Values{
		"token":     {p.apiToken.Value()},
		"user":      {p.userKey.Value()},
		"title":     {truncateRunes(fmt.Sprintf("KariNoKagi: %s/%s", alert.NAR.Namespace, alert.NAR.Spec.SourcePod.Name), 250)},
		"message":   {truncateRunes(formatAlertSummary(alert), 1024)},
		"url":       {alert.ReviewCardURL},
		"url_title": {"Review & Approve/Deny"},
		"priority":  {"1"},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("build pushover request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", defaultUserAgent)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return scrubURLError("pushover POST failed", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readBounded(resp.Body)
	if err != nil {
		return fmt.Errorf("read pushover response: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("pushover returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Status int      `json:"status"`
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("decode pushover response: %w", err)
	}
	if parsed.Status != 1 {
		return fmt.Errorf("pushover rejected notification: %s", strings.Join(parsed.Errors, "; "))
	}
	return nil
}
