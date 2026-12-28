package notifier

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/human"
)

type telegramTrackedMsg struct {
	key         client.ObjectKey
	uid         types.UID
	messageID   int64
	presetCount int
	expiresAt   time.Time
}

type telegramPendingForceReply struct {
	shortID   string
	userID    int64
	expiresAt time.Time
}

// TelegramProvider sends Bot API messages with Inline Keyboard buttons
// ([Approve], numbered presets, [Custom Deny Reason...] triggering ForceReply)
// and runs a leader-elected getUpdates long-poller enforcing TELEGRAM_ALLOWED_USER_IDS
// and TELEGRAM_CHAT_ID scoping.
type TelegramProvider struct {
	apiBaseURL     string
	botToken       logging.Secret
	chatID         string
	allowedUserIDs []int64
	presets        []string
	recorder       DecisionRecorder
	httpClient     *http.Client
	longPollClient *http.Client
	logger         *slog.Logger
	pollTimeoutSec int

	mu                  sync.Mutex
	shortIDToTracked    map[string]telegramTrackedMsg
	uidToShortID        map[types.UID]string
	pendingForceReplies map[int64]telegramPendingForceReply // ForceReply prompt message_id -> pending state
}

// NewTelegramProvider constructs a TelegramProvider from cfg.
func NewTelegramProvider(cfg *config.Config, recorder DecisionRecorder, opts ...Option) (*TelegramProvider, error) {
	if cfg == nil {
		return nil, errors.New("telegram provider: config must not be nil")
	}
	if !cfg.TelegramBotToken.IsSet() || strings.TrimSpace(cfg.TelegramChatID) == "" {
		return nil, errors.New("telegram provider: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are required")
	}
	if len(cfg.TelegramAllowedUserIDs) == 0 {
		return nil, errors.New("telegram provider: TELEGRAM_ALLOWED_USER_IDS must be non-empty")
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	allowed := make([]int64, len(cfg.TelegramAllowedUserIDs))
	copy(allowed, cfg.TelegramAllowedUserIDs)

	return &TelegramProvider{
		apiBaseURL:          co.telegramBaseURL,
		botToken:            cfg.TelegramBotToken,
		chatID:              strings.TrimSpace(cfg.TelegramChatID),
		allowedUserIDs:      allowed,
		presets:             cfg.DenyReasonPresets,
		recorder:            recorder,
		httpClient:          co.httpClient,
		longPollClient:      cloneClientForLongPoll(co.httpClient),
		logger:              co.logger,
		pollTimeoutSec:      co.telegramPollTimeoutSec,
		shortIDToTracked:    make(map[string]telegramTrackedMsg),
		uidToShortID:        make(map[types.UID]string),
		pendingForceReplies: make(map[int64]telegramPendingForceReply),
	}, nil
}

// Name returns the provider identifier.
func (p *TelegramProvider) Name() string { return "telegram" }

// Notify sends a Telegram message with Approve, numbered preset deny, and
// Custom Deny Reason... inline keyboard buttons.
func (p *TelegramProvider) Notify(ctx context.Context, alert Alert) error {
	if alert.NAR == nil {
		return errors.New("telegram notify: nil NAR")
	}
	presets := effectivePresets(alert, p.presets)
	shortID := randomShortID()

	var text strings.Builder
	text.WriteString("KariNoKagi Network Access Review\n")
	text.WriteString(formatAlertSummary(alert))
	text.WriteString("\n\nDeny Presets:\n")
	for i, preset := range presets {
		fmt.Fprintf(&text, "%d. %s\n", i+1, preset)
	}

	rows := make([][]map[string]string, 0, len(presets)+2)
	rows = append(rows, []map[string]string{
		{"text": "Approve", "callback_data": "allow:" + shortID},
	})
	for i, preset := range presets {
		rows = append(rows, []map[string]string{
			{
				"text":          fmt.Sprintf("Deny #%d: %s", i+1, truncateRunes(preset, 48)),
				"callback_data": fmt.Sprintf("deny:%s:%d", shortID, i+1),
			},
		})
	}
	rows = append(rows, []map[string]string{
		{"text": "Custom Deny Reason...", "callback_data": "custom:" + shortID},
	})

	payload := map[string]any{
		"chat_id": p.chatID,
		"text":    truncateRunes(text.String(), 4000),
		"reply_markup": map[string]any{
			"inline_keyboard": rows,
		},
	}

	var result struct {
		MessageID int64 `json:"message_id"`
	}
	if err := p.callAPI(ctx, "sendMessage", payload, &result); err != nil {
		return err
	}

	p.mu.Lock()
	p.pruneExpiredLocked(time.Now().UTC())
	p.shortIDToTracked[shortID] = telegramTrackedMsg{
		key:         client.ObjectKey{Namespace: alert.NAR.Namespace, Name: alert.NAR.Name},
		uid:         alert.NAR.UID,
		messageID:   result.MessageID,
		presetCount: len(presets),
		expiresAt:   alert.ExpiresAt,
	}
	p.uidToShortID[alert.NAR.UID] = shortID
	p.mu.Unlock()
	return nil
}

// UpdateOnDecision removes the inline keyboard buttons once a decision or
// timeout occurs.
func (p *TelegramProvider) UpdateOnDecision(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) error {
	if nar == nil {
		return nil
	}
	p.mu.Lock()
	shortID := p.uidToShortID[nar.UID]
	tracked, ok := p.shortIDToTracked[shortID]
	p.deleteTrackedLocked(shortID, nar.UID)
	p.mu.Unlock()

	if !ok || tracked.messageID == 0 {
		return nil
	}
	return p.clearMessageMarkup(ctx, tracked.messageID)
}

// Run executes the leader-elected getUpdates long-polling loop.
func (p *TelegramProvider) Run(ctx context.Context) error {
	if p.recorder == nil {
		return errors.New("telegram consumer: DecisionRecorder must not be nil")
	}
	var offset int64
	backoff := 200 * time.Millisecond

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		updates, err := p.getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			p.logger.Warn("telegram getUpdates error; retrying", slog.String("error", err.Error()))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
				backoff = min(backoff*2, 10*time.Second)
			}
			continue
		}
		backoff = 200 * time.Millisecond

		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			p.handleUpdate(ctx, u)
		}
	}
}

type telegramUpdate struct {
	UpdateID      int64                  `json:"update_id"`
	CallbackQuery *telegramCallbackQuery `json:"callback_query,omitempty"`
	Message       *telegramMessage       `json:"message,omitempty"`
}

type telegramUser struct {
	ID int64 `json:"id"`
}

type telegramChat struct {
	ID       int64  `json:"id"`
	Username string `json:"username,omitempty"`
}

type telegramCallbackQuery struct {
	ID      string           `json:"id"`
	From    telegramUser     `json:"from"`
	Message *telegramMessage `json:"message,omitempty"`
	Data    string           `json:"data"`
}

type telegramMessage struct {
	MessageID      int64            `json:"message_id"`
	From           *telegramUser    `json:"from,omitempty"`
	Chat           *telegramChat    `json:"chat,omitempty"`
	Text           string           `json:"text"`
	ReplyToMessage *telegramMessage `json:"reply_to_message,omitempty"`
}

func (p *TelegramProvider) getUpdates(ctx context.Context, offset int64) ([]telegramUpdate, error) {
	pollTimeout := time.Duration(p.pollTimeoutSec)*time.Second + 10*time.Second
	pollCtx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()

	payload := map[string]any{
		"offset":          offset,
		"timeout":         p.pollTimeoutSec,
		"allowed_updates": []string{"callback_query", "message"},
	}
	var updates []telegramUpdate
	if err := p.callAPIWithClient(pollCtx, p.longPollClient, "getUpdates", payload, &updates); err != nil {
		return nil, err
	}
	return updates, nil
}

func (p *TelegramProvider) isMatchingChat(chat *telegramChat) bool {
	if chat == nil {
		return false
	}
	if strconv.FormatInt(chat.ID, 10) == p.chatID {
		return true
	}
	if strings.HasPrefix(p.chatID, "@") && chat.Username != "" {
		return strings.EqualFold(p.chatID, "@"+chat.Username)
	}
	return false
}

func (p *TelegramProvider) handleUpdate(ctx context.Context, u telegramUpdate) {
	if u.CallbackQuery != nil {
		p.handleCallbackQuery(ctx, u.CallbackQuery)
		return
	}
	if u.Message != nil && u.Message.ReplyToMessage != nil && u.Message.From != nil {
		p.handleForceReplyMessage(ctx, u.Message)
	}
}

func (p *TelegramProvider) handleCallbackQuery(ctx context.Context, cb *telegramCallbackQuery) {
	// Fail-closed chat scoping check against TELEGRAM_CHAT_ID.
	if cb.Message == nil || !p.isMatchingChat(cb.Message.Chat) {
		_ = p.answerCallback(ctx, cb.ID, "Unauthorized chat.")
		return
	}
	// Fail-closed authorization check against TELEGRAM_ALLOWED_USER_IDS.
	if !slices.Contains(p.allowedUserIDs, cb.From.ID) {
		_ = p.answerCallback(ctx, cb.ID, "Unauthorized: you are not allowed to review requests.")
		return
	}

	parts := strings.Split(cb.Data, ":")
	if len(parts) < 2 {
		_ = p.answerCallback(ctx, cb.ID, "Invalid action.")
		return
	}
	action, shortID := parts[0], parts[1]

	p.mu.Lock()
	p.pruneExpiredLocked(time.Now().UTC())
	tracked, ok := p.shortIDToTracked[shortID]
	p.mu.Unlock()
	if !ok {
		_ = p.answerCallback(ctx, cb.ID, "Request is no longer pending.")
		return
	}

	maxPreset := tracked.presetCount
	if maxPreset <= 0 {
		maxPreset = len(p.presets)
	}

	switch action {
	case "allow":
		_, err := p.recorder.RecordDecision(ctx, tracked.key, human.DecisionRequest{
			Action:   human.ActionAllow,
			Reviewer: "telegram",
		})
		if err != nil {
			_ = p.answerCallback(ctx, cb.ID, "Decision failed: "+err.Error())
			return
		}
		p.mu.Lock()
		p.deleteTrackedLocked(shortID, tracked.uid)
		p.mu.Unlock()
		_ = p.answerCallback(ctx, cb.ID, "Approved.")
		_ = p.clearMessageMarkup(ctx, tracked.messageID)

	case "deny":
		if len(parts) != 3 {
			_ = p.answerCallback(ctx, cb.ID, "Invalid preset selection.")
			return
		}
		idx, err := strconv.Atoi(parts[2])
		if err != nil || idx < 1 || idx > maxPreset {
			_ = p.answerCallback(ctx, cb.ID, "Invalid preset index.")
			return
		}
		_, err = p.recorder.RecordDecision(ctx, tracked.key, human.DecisionRequest{
			Action:      human.ActionDeny,
			Reviewer:    "telegram",
			PresetIndex: idx,
		})
		if err != nil {
			_ = p.answerCallback(ctx, cb.ID, "Decision failed: "+err.Error())
			return
		}
		p.mu.Lock()
		p.deleteTrackedLocked(shortID, tracked.uid)
		p.mu.Unlock()
		_ = p.answerCallback(ctx, cb.ID, fmt.Sprintf("Denied (preset #%d).", idx))
		_ = p.clearMessageMarkup(ctx, tracked.messageID)

	case "custom":
		_ = p.answerCallback(ctx, cb.ID, "Reply with your custom denial reason.")
		promptPayload := map[string]any{
			"chat_id": p.chatID,
			"text":    fmt.Sprintf("Reply to this message with a custom deny reason for %s/%s:", tracked.key.Namespace, tracked.key.Name),
			"reply_markup": map[string]any{
				"force_reply": true,
				"selective":   true,
			},
		}
		var sent struct {
			MessageID int64 `json:"message_id"`
		}
		if err := p.callAPI(ctx, "sendMessage", promptPayload, &sent); err == nil && sent.MessageID != 0 {
			p.mu.Lock()
			p.pendingForceReplies[sent.MessageID] = telegramPendingForceReply{
				shortID:   shortID,
				userID:    cb.From.ID,
				expiresAt: tracked.expiresAt,
			}
			p.mu.Unlock()
		}
	default:
		_ = p.answerCallback(ctx, cb.ID, "Unknown action.")
	}
}

func (p *TelegramProvider) handleForceReplyMessage(ctx context.Context, msg *telegramMessage) {
	// Fail-closed chat scoping & user authorization.
	if !p.isMatchingChat(msg.Chat) {
		return
	}
	if !slices.Contains(p.allowedUserIDs, msg.From.ID) {
		return
	}
	// Do not consume pending ForceReply on empty/non-text replies (e.g. stickers).
	reason := strings.TrimSpace(msg.Text)
	if reason == "" {
		return
	}

	p.mu.Lock()
	p.pruneExpiredLocked(time.Now().UTC())
	pending, ok := p.pendingForceReplies[msg.ReplyToMessage.MessageID]
	if !ok || pending.userID != msg.From.ID {
		p.mu.Unlock()
		return
	}
	tracked, trackedOK := p.shortIDToTracked[pending.shortID]
	delete(p.pendingForceReplies, msg.ReplyToMessage.MessageID)
	p.mu.Unlock()

	if !trackedOK {
		return
	}

	if _, err := p.recorder.RecordDecision(ctx, tracked.key, human.DecisionRequest{
		Action:       human.ActionDeny,
		Reviewer:     "telegram",
		UseCustom:    true,
		CustomReason: reason,
	}); err != nil {
		p.logger.Warn("telegram custom deny failed",
			slog.String("namespace", tracked.key.Namespace),
			slog.String("request_name", tracked.key.Name),
			slog.String("error", err.Error()),
		)
		return
	}
	p.mu.Lock()
	p.deleteTrackedLocked(pending.shortID, tracked.uid)
	p.mu.Unlock()
	_ = p.clearMessageMarkup(ctx, tracked.messageID)
}

func (p *TelegramProvider) deleteTrackedLocked(shortID string, uid types.UID) {
	if uid != "" {
		delete(p.uidToShortID, uid)
	}
	if shortID != "" {
		delete(p.shortIDToTracked, shortID)
		for msgID, pending := range p.pendingForceReplies {
			if pending.shortID == shortID {
				delete(p.pendingForceReplies, msgID)
			}
		}
	}
}

func (p *TelegramProvider) pruneExpiredLocked(now time.Time) {
	for shortID, tracked := range p.shortIDToTracked {
		if !tracked.expiresAt.IsZero() && now.After(tracked.expiresAt) {
			p.deleteTrackedLocked(shortID, tracked.uid)
		}
	}
	for msgID, pending := range p.pendingForceReplies {
		if !pending.expiresAt.IsZero() && now.After(pending.expiresAt) {
			delete(p.pendingForceReplies, msgID)
		}
	}
}

func (p *TelegramProvider) answerCallback(ctx context.Context, callbackID, text string) error {
	return p.callAPI(ctx, "answerCallbackQuery", map[string]any{
		"callback_query_id": callbackID,
		"text":              truncateRunes(text, 200),
	}, nil)
}

func (p *TelegramProvider) clearMessageMarkup(ctx context.Context, messageID int64) error {
	return p.callAPI(ctx, "editMessageReplyMarkup", map[string]any{
		"chat_id":      p.chatID,
		"message_id":   messageID,
		"reply_markup": map[string]any{"inline_keyboard": [][]any{}},
	}, nil)
}

func (p *TelegramProvider) callAPI(ctx context.Context, method string, payload any, out any) error {
	return p.callAPIWithClient(ctx, p.httpClient, method, payload, out)
}

func (p *TelegramProvider) callAPIWithClient(ctx context.Context, cli *http.Client, method string, payload any, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("telegram %s marshal: %w", method, err)
	}
	endpoint := fmt.Sprintf("%s/bot%s/%s", p.apiBaseURL, p.botToken.Value(), method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("telegram %s request build failed", method)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", defaultUserAgent)

	resp, err := cli.Do(req)
	if err != nil {
		return sanitizeTelegramError(method, err, p.botToken.Value())
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readBounded(resp.Body)
	if err != nil {
		return fmt.Errorf("telegram %s read response: %w", method, err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("telegram %s returned HTTP %d", method, resp.StatusCode)
	}

	var env struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("telegram %s decode response: %w", method, err)
	}
	if !env.OK {
		return fmt.Errorf("telegram %s API error: %s", method, env.Description)
	}
	if out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("telegram %s decode result: %w", method, err)
		}
	}
	return nil
}

// sanitizeTelegramError strips *url.Error URLs and any accidental token
// substrings so TELEGRAM_BOT_TOKEN can NEVER leak into logs or error strings.
func sanitizeTelegramError(method string, err error, rawToken string) error {
	var urlErr *url.Error
	msg := err.Error()
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		msg = urlErr.Err.Error()
	}
	if rawToken != "" {
		msg = strings.ReplaceAll(msg, rawToken, logging.RedactedValue)
	}
	return fmt.Errorf("telegram %s failed: %s", method, msg)
}

func randomShortID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
