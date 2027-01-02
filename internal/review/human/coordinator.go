package human

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
)

const (
	maxDecisionReasonLen = 2000
	maxConflictRetries   = 5
)

// PromptProvider abstracts local + peer RAM lookup and deletion of captured
// user prompts so Wave 3 wires peer RAM storage without circular imports.
// Privacy invariant: prompts exist in RAM only and are deleted immediately on decision.
type PromptProvider interface {
	FetchPrompt(ctx context.Context, narUID types.UID) (string, bool)
	DeletePrompt(narUID types.UID)
}

// PromptTrustProvider is an optional extension implemented by providers (such
// as *peer.Client) that also return the server-derived PromptTrust alongside
// the RAM-stored prompt (ADR 0018).
type PromptTrustProvider interface {
	FetchPromptWithTrust(ctx context.Context, narUID types.UID) (string, attest.PromptTrust, bool)
}

// Action is a human reviewer decision action.
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

// DecisionRequest describes a human approval or denial from any channel
// (HTML review card, webhook, ntfy, Matrix, Discord, Telegram, Pushover).
type DecisionRequest struct {
	Action       Action
	Reviewer     string // provider name (e.g. "web", "discord") -> normalized to "human:<provider>"
	PresetIndex  int    // 1-based index into cfg.DenyReasonPresets
	UseCustom    bool   // true when "Custom message..." was explicitly chosen
	CustomReason string // free-form text (required non-empty when UseCustom is true)
	OverrideTTL  time.Duration
}

// DecisionObserver is invoked after a decision is atomically committed to the CR
// (for example, to update interactive Discord/Telegram/Matrix messages).
type DecisionObserver func(ctx context.Context, nar *v1alpha1.NetworkAccessRequest)

// Option customizes a Coordinator instance.
type Option func(*Coordinator)

// WithLogger injects a structured logger.
func WithLogger(l *slog.Logger) Option {
	return func(c *Coordinator) {
		if l != nil {
			c.logger = l
		}
	}
}

// WithClock injects a deterministic clock for testing.
func WithClock(fn func() time.Time) Option {
	return func(c *Coordinator) {
		if fn != nil {
			c.now = fn
		}
	}
}

// WithObserver registers a DecisionObserver notified on committed decisions.
func WithObserver(fn DecisionObserver) Option {
	return func(c *Coordinator) {
		if fn != nil {
			c.observers = append(c.observers, fn)
		}
	}
}

// Coordinator manages single-use token verification, atomic first-decision-wins
// CR status transitions, prompt deletion, and HTML/JSON review HTTP handlers.
type Coordinator struct {
	cfg     *config.Config
	client  client.Client
	prompts PromptProvider
	logger  *slog.Logger
	now     func() time.Time

	obsMu     sync.RWMutex
	observers []DecisionObserver
}

// NewCoordinator constructs a Coordinator.
func NewCoordinator(cfg *config.Config, k8sClient client.Client, prompts PromptProvider, opts ...Option) (*Coordinator, error) {
	if cfg == nil {
		return nil, errors.New("human coordinator: config must not be nil")
	}
	if k8sClient == nil {
		return nil, errors.New("human coordinator: k8s client must not be nil")
	}
	c := &Coordinator{
		cfg:     cfg,
		client:  k8sClient,
		prompts: prompts,
		logger:  slog.Default(),
		now:     func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// RegisterObserver registers a callback invoked after a decision is committed.
func (c *Coordinator) RegisterObserver(fn DecisionObserver) {
	if fn == nil {
		return
	}
	c.obsMu.Lock()
	defer c.obsMu.Unlock()
	c.observers = append(c.observers, fn)
}

// ResolveDenyReason resolves a preset index or custom deny message fail-closed.
func ResolveDenyReason(presets []string, presetIndex int, useCustom bool, customReason string) (string, error) {
	cleaned := sanitizeReasonText(customReason)
	if useCustom {
		if presetIndex != 0 {
			return "", ErrAmbiguousDenyReason
		}
		if cleaned == "" {
			return "", ErrEmptyCustomReason
		}
		return cleaned, nil
	}
	if presetIndex != 0 {
		if cleaned != "" {
			return "", ErrAmbiguousDenyReason
		}
		if presetIndex < 1 || presetIndex > len(presets) {
			return "", fmt.Errorf("%w: %d (valid 1..%d)", ErrInvalidPresetIndex, presetIndex, len(presets))
		}
		return presets[presetIndex-1], nil
	}
	if cleaned != "" {
		return cleaned, nil
	}
	return "", ErrMissingDenyReason
}

// RecordDecision atomically commits a human decision (from an authenticated bot
// channel such as Matrix, Discord, or Telegram) using optimistic concurrency.
// First valid decision wins; subsequent attempts receive ErrAlreadyDecided.
func (c *Coordinator) RecordDecision(ctx context.Context, key client.ObjectKey, req DecisionRequest) (*v1alpha1.NetworkAccessRequest, error) {
	return c.recordDecisionInternal(ctx, key, "", false, req)
}

// RecordDecisionWithToken atomically verifies rawToken against the NAR's
// CallbackTokenHash and commits the decision on the exact same ResourceVersion.
func (c *Coordinator) RecordDecisionWithToken(ctx context.Context, key client.ObjectKey, rawToken string, req DecisionRequest) (*v1alpha1.NetworkAccessRequest, error) {
	return c.recordDecisionInternal(ctx, key, rawToken, true, req)
}

func (c *Coordinator) recordDecisionInternal(ctx context.Context, key client.ObjectKey, rawToken string, verifyToken bool, req DecisionRequest) (*v1alpha1.NetworkAccessRequest, error) {
	reviewer, err := normalizeHumanReviewer(req.Reviewer)
	if err != nil {
		return nil, err
	}
	if req.Action != ActionAllow && req.Action != ActionDeny {
		return nil, ErrInvalidAction
	}
	if req.OverrideTTL < 0 {
		return nil, ErrInvalidOverrideTTL
	}

	var resolvedReason string
	if req.Action == ActionDeny {
		resolvedReason, err = ResolveDenyReason(c.cfg.DenyReasonPresets, req.PresetIndex, req.UseCustom, req.CustomReason)
		if err != nil {
			return nil, err
		}
	} else {
		resolvedReason = sanitizeReasonText(req.CustomReason)
		if resolvedReason == "" {
			resolvedReason = "Approved by human reviewer."
		}
	}

	var lastConflictErr error
	for attempt := range maxConflictRetries {
		var nar v1alpha1.NetworkAccessRequest
		if err := c.client.Get(ctx, key, &nar); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, ErrRequestNotFound
			}
			return nil, fmt.Errorf("fetch NetworkAccessRequest %s: %w", key, err)
		}

		now := c.now().UTC()
		if verifyToken {
			if err := VerifyCallbackToken(&nar, rawToken, now, c.cfg.ReviewTimeout); err != nil {
				return nil, err
			}
		} else {
			if nar.Status.Phase != v1alpha1.PhasePendingReview {
				return nil, ErrAlreadyDecided
			}
			if nar.CreationTimestamp.IsZero() || c.cfg.ReviewTimeout <= 0 || !now.Before(nar.CreationTimestamp.Add(c.cfg.ReviewTimeout)) {
				return nil, ErrReviewExpired
			}
		}

		// Always clear callback token hash immediately upon decision.
		nar.Status.CallbackTokenHash = ""
		nar.Status.Reviewer = reviewer
		nar.Status.DecisionReason = resolvedReason

		switch req.Action {
		case ActionAllow:
			effectiveTTL := c.computeEffectiveTTL(&nar, req.OverrideTTL)
			granted := metav1.NewTime(now)
			expires := metav1.NewTime(now.Add(effectiveTTL))
			nar.Status.Phase = v1alpha1.PhaseApproved
			nar.Status.GrantedAt = &granted
			nar.Status.ExpiresAt = &expires
		case ActionDeny:
			terminated := metav1.NewTime(now)
			nar.Status.Phase = v1alpha1.PhaseDenied
			nar.Status.TerminatedAt = &terminated
		}

		if err := c.client.Status().Update(ctx, &nar); err != nil {
			if apierrors.IsConflict(err) {
				lastConflictErr = err
				// Re-check whether another reviewer already committed a decision.
				var latest v1alpha1.NetworkAccessRequest
				if getErr := c.client.Get(ctx, key, &latest); getErr == nil && latest.Status.Phase != v1alpha1.PhasePendingReview {
					return nil, ErrAlreadyDecided
				}
				if attempt < maxConflictRetries-1 {
					continue
				}
				return nil, fmt.Errorf("update NetworkAccessRequest status %s conflict after retries: %w", key, err)
			}
			return nil, fmt.Errorf("update NetworkAccessRequest status %s: %w", key, err)
		}

		// Immediately wipe verified user prompt from RAM once decided.
		if c.prompts != nil {
			c.prompts.DeletePrompt(nar.UID)
		}

		c.logger.Info("recorded human review decision",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("phase", string(nar.Status.Phase)),
			slog.String("reviewer", nar.Status.Reviewer),
		)

		c.notifyObservers(ctx, nar.DeepCopy())
		return &nar, nil
	}
	return nil, fmt.Errorf("update NetworkAccessRequest status %s conflict: %w", key, lastConflictErr)
}

func (c *Coordinator) computeEffectiveTTL(nar *v1alpha1.NetworkAccessRequest, overrideTTL time.Duration) time.Duration {
	maxTTL := c.cfg.MaxGrantTTL
	switch nar.Spec.ValidityMode {
	case v1alpha1.ValidityModeTurn, v1alpha1.ValidityModeSession:
		if overrideTTL > 0 {
			return min(overrideTTL, maxTTL)
		}
		return maxTTL
	default:
		// ttl mode: min(overrideTTL ?? requestedDuration ?? DefaultGrantTTL, MaxGrantTTL)
		base := c.cfg.DefaultGrantTTL
		if nar.Spec.RequestedDuration != nil && nar.Spec.RequestedDuration.Duration > 0 {
			base = nar.Spec.RequestedDuration.Duration
		}
		if overrideTTL > 0 {
			base = overrideTTL
		}
		if base <= 0 {
			base = maxTTL
		}
		return min(base, maxTTL)
	}
}

func (c *Coordinator) notifyObservers(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) {
	c.obsMu.RLock()
	observers := make([]DecisionObserver, len(c.observers))
	copy(observers, c.observers)
	c.obsMu.RUnlock()

	for _, fn := range observers {
		fn(ctx, nar)
	}
}

func normalizeHumanReviewer(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ErrInvalidReviewer
	}
	provider := strings.TrimPrefix(trimmed, "human:")
	if provider == "" || len(provider) > 32 {
		return "", ErrInvalidReviewer
	}
	for _, r := range provider {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return "", ErrInvalidReviewer
		}
	}
	return "human:" + provider, nil
}

func sanitizeReasonText(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxDecisionReasonLen))
	count := 0
	for _, r := range strings.TrimSpace(raw) {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\t') {
			continue
		}
		b.WriteRune(r)
		count++
		if count >= maxDecisionReasonLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
