package notifier_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/human"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
)

type recordedCall struct {
	Key client.ObjectKey
	Req human.DecisionRequest
}

type mockRecorder struct {
	mu    sync.Mutex
	calls []recordedCall
	ch    chan recordedCall
}

func newMockRecorder() *mockRecorder {
	return &mockRecorder{
		ch: make(chan recordedCall, 16),
	}
}

func (m *mockRecorder) RecordDecision(_ context.Context, key client.ObjectKey, req human.DecisionRequest) (*v1alpha1.NetworkAccessRequest, error) {
	m.mu.Lock()
	call := recordedCall{Key: key, Req: req}
	m.calls = append(m.calls, call)
	m.mu.Unlock()
	m.ch <- call

	nar := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
		Status: v1alpha1.NetworkAccessRequestStatus{
			Reviewer:       "human:" + req.Reviewer,
			DecisionReason: req.CustomReason,
		},
	}
	if req.Action == human.ActionAllow {
		nar.Status.Phase = v1alpha1.PhaseApproved
	} else {
		nar.Status.Phase = v1alpha1.PhaseDenied
	}
	return nar, nil
}

func (m *mockRecorder) Calls() []recordedCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedCall, len(m.calls))
	copy(out, m.calls)
	return out
}

func sampleAlertInNamespace(namespace, name string, uid types.UID) notifier.Alert {
	now := time.Now().UTC()
	return notifier.Alert{
		NAR: &v1alpha1.NetworkAccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:              name,
				Namespace:         namespace,
				UID:               uid,
				CreationTimestamp: metav1.NewTime(now),
			},
			Spec: v1alpha1.NetworkAccessRequestSpec{
				SourcePod: v1alpha1.SourcePodRef{
					Name:           "agent-pod-1",
					UID:            types.UID("pod-uid-1"),
					PodID:          "11111111-2222-4333-8444-555555555555",
					ServiceAccount: "agent-sa",
				},
				PolicyKind:        v1alpha1.PolicyKindCilium,
				ValidityMode:      v1alpha1.ValidityModeTTL,
				RequestedDuration: &metav1.Duration{Duration: 15 * time.Minute},
				Justification:     "Download dataset metadata from api.example.org",
				DestinationType:   v1alpha1.DestinationTypeFQDN,
				Destination: v1alpha1.DestinationSpec{
					FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.example.org"}},
				},
				Ports: []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
			},
			Status: v1alpha1.NetworkAccessRequestStatus{
				Phase:               v1alpha1.PhasePendingReview,
				LLMEscalationReason: "Ambiguous scope; operator check requested.",
			},
		},
		CallbackToken: logging.NewSecret("tok-secret-256bit-example"),
		ReviewCardURL: "https://karinokagi.example.com/review/" + namespace + "/" + name + "?token=tok-secret-256bit-example",
		DecideAPIURL:  "https://karinokagi.example.com/api/v1/reviews/" + namespace + "/" + name + "/decide",
		Presets:       config.DefaultDenyReasonPresets(),
		ExpiresAt:     now.Add(5 * time.Minute),
	}
}

func sampleAlert(name string, uid types.UID) notifier.Alert {
	return sampleAlertInNamespace("agents", name, uid)
}

func TestWebhookProvider_PayloadAndHMACSignature(t *testing.T) {
	t.Parallel()

	var capturedBody []byte
	var capturedSig string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedSig = r.Header.Get("X-KariNoKagi-Signature-256")
		capturedBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.WebhookURL = srv.URL
	cfg.WebhookSecret = logging.NewSecret("hmac-top-secret")
	cfg.WebhookTimeout = 2 * time.Second

	p, err := notifier.NewWebhookProvider(cfg, notifier.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewWebhookProvider: %v", err)
	}

	alert := sampleAlert("nar-hook", "uid-hook")
	if err := p.Notify(context.Background(), alert); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	// Verify HMAC-SHA256 signature.
	mac := hmac.New(sha256.New, []byte("hmac-top-secret"))
	mac.Write(capturedBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if capturedSig != wantSig {
		t.Fatalf("signature = %q, want %q", capturedSig, wantSig)
	}

	var payload map[string]any
	if err := json.Unmarshal(capturedBody, &payload); err != nil {
		t.Fatalf("unmarshal webhook body: %v", err)
	}
	for _, key := range []string{
		"request_id", "namespace", "name", "source_pod", "destination", "ports",
		"justification", "llm_escalation_reason", "deny_reason_presets",
		"review_card_url", "decide_api_url", "callback_token", "expires_at",
	} {
		if _, ok := payload[key]; !ok {
			t.Fatalf("webhook payload missing required field %q", key)
		}
	}
	if _, leaked := payload["user_prompt"]; leaked {
		t.Fatalf("SECURITY VIOLATION: user_prompt must never appear in webhook payload")
	}
}

func TestNtfyProvider_ThreeButtonActionsAndAuth(t *testing.T) {
	t.Parallel()

	var capturedPath, capturedAuth, capturedActions string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		capturedAuth = r.Header.Get("Authorization")
		capturedActions = r.Header.Get("Actions")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.PublicBaseURL = "https://karinokagi.example.com"
	cfg.NtfyURL = srv.URL
	cfg.NtfyTopic = "karinokagi-alerts"
	cfg.NtfyToken = logging.NewSecret("tk_ntfy_secret")
	cfg.NtfyQuickDenyPresetIndex = 2

	p, err := notifier.NewNtfyProvider(cfg, notifier.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewNtfyProvider: %v", err)
	}

	alert := sampleAlert("nar-ntfy", "uid-ntfy")
	if err := p.Notify(context.Background(), alert); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	if capturedPath != "/karinokagi-alerts" {
		t.Fatalf("path = %q, want /karinokagi-alerts", capturedPath)
	}
	if capturedAuth != "Bearer tk_ntfy_secret" {
		t.Fatalf("Authorization = %q, want Bearer token", capturedAuth)
	}

	var actions []struct {
		Action  string            `json:"action"`
		Label   string            `json:"label"`
		URL     string            `json:"url"`
		Method  string            `json:"method"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := json.Unmarshal([]byte(capturedActions), &actions); err != nil {
		t.Fatalf("parse Actions header JSON %q: %v", capturedActions, err)
	}
	if len(actions) != 3 {
		t.Fatalf("actions count = %d, want 3", len(actions))
	}
	if actions[0].Action != "http" || actions[0].Method != "POST" || actions[0].Headers["Authorization"] != "Bearer tok-secret-256bit-example" {
		t.Fatalf("unexpected approve action: %+v", actions[0])
	}
	if actions[1].Action != "http" || !strings.Contains(actions[1].Body, `"preset_index":2`) {
		t.Fatalf("unexpected quick-deny action: %+v", actions[1])
	}
	if actions[2].Action != "view" || actions[2].URL != alert.ReviewCardURL {
		t.Fatalf("unexpected view action: %+v", actions[2])
	}
}

func TestMatrixProvider_SendSyncAuthQualifiedRefScrollbackAndLongPoll(t *testing.T) {
	t.Parallel()

	var sentBodies []string
	var syncCalls atomic.Int32
	var mu sync.Mutex
	var eventCounter atomic.Int32
	var syncEvents []map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer matrix-secret-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/send/m.room.message/") {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			if s, ok := body["body"].(string); ok {
				sentBodies = append(sentBodies, s)
			}
			mu.Unlock()
			id := eventCounter.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"event_id": "$evt-" + string(rune('0'+id))})
			return
		}
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/_matrix/client/v3/sync") {
			n := syncCalls.Add(1)
			if n == 1 {
				// Hold long-poll open longer than the short RPC client timeout (50ms)
				// to prove longPollClient uses Timeout: 0 + per-poll context deadline!
				select {
				case <-time.After(110 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				mu.Lock()
				evts := append([]map[string]any(nil), syncEvents...)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"next_batch": "batch-1",
					"rooms": map[string]any{
						"join": map[string]any{
							"!ops:example.org": map[string]any{
								"timeline": map[string]any{"events": evts},
							},
						},
					},
				})
				return
			}
			<-r.Context().Done()
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.MatrixHomeserverURL = srv.URL
	cfg.MatrixRoomID = "!ops:example.org"
	cfg.MatrixAccessToken = logging.NewSecret("matrix-secret-tok")
	cfg.MatrixAllowedUsers = []string{"@admin:example.org"}

	// Deliberately configure a short 50ms RPC timeout to verify /sync still succeeds after 110ms.
	shortClient := srv.Client()
	shortClient.Timeout = 50 * time.Millisecond

	rec := newMockRecorder()
	p, err := notifier.NewMatrixProvider(cfg, rec,
		notifier.WithHTTPClient(shortClient),
		notifier.WithMatrixSyncTimeout(2*time.Second),
	)
	if err != nil {
		t.Fatalf("NewMatrixProvider: %v", err)
	}

	// Notify 4 requests including identical bare names across two namespaces.
	a1 := sampleAlertInNamespace("agents", "nar-m1", "uid-m1")
	a2 := sampleAlertInNamespace("agents", "nar-m2", "uid-m2")
	a3 := sampleAlertInNamespace("agents", "nar-m3", "uid-m3")
	a4 := sampleAlertInNamespace("team-b", "nar-m1", "uid-m4")
	for _, a := range []notifier.Alert{a1, a2, a3, a4} {
		if err := p.Notify(context.Background(), a); err != nil {
			t.Fatalf("Notify %s/%s: %v", a.NAR.Namespace, a.NAR.Name, err)
		}
	}

	mu.Lock()
	if len(sentBodies) != 4 || !strings.Contains(sentBodies[0], "1. ") || !strings.Contains(sentBodies[0], "deny: <custom") {
		t.Fatalf("matrix alert body missing numbered presets/instructions: %v", sentBodies)
	}
	// Security invariant: Matrix room message MUST NOT leak ReviewCardURL or callback token!
	for _, body := range sentBodies {
		if strings.Contains(body, "tok-secret-256bit-example") || strings.Contains(body, "/review/") {
			t.Fatalf("SECURITY VIOLATION: Matrix room message leaked ReviewCardURL/capability token: %s", body)
		}
	}

	nowMs := time.Now().UnixMilli() + 100
	staleMs := time.Now().Add(-10 * time.Minute).UnixMilli()
	syncEvents = []map[string]any{
		// Unauthorized user attempt -> must be ignored!
		{
			"event_id":         "$reply-unauth",
			"type":             "m.room.message",
			"sender":           "@attacker:example.org",
			"origin_server_ts": nowMs,
			"content": map[string]any{
				"msgtype": "m.text",
				"body":    "allow 30m",
				"m.relates_to": map[string]any{
					"m.in_reply_to": map[string]any{"event_id": "$evt-1"},
				},
			},
		},
		// Historical scrollback event predating alert -> must be ignored!
		{
			"event_id":         "$reply-scrollback",
			"type":             "m.room.message",
			"sender":           "@admin:example.org",
			"origin_server_ts": staleMs,
			"content": map[string]any{
				"msgtype": "m.text",
				"body":    "allow 30m",
				"m.relates_to": map[string]any{
					"m.in_reply_to": map[string]any{"event_id": "$evt-1"},
				},
			},
		},
		// Bare unqualified name "nar-m1 allow" -> must be ignored (requires namespace/name)!
		{
			"event_id":         "$reply-bare",
			"type":             "m.room.message",
			"sender":           "@admin:example.org",
			"origin_server_ts": nowMs,
			"content": map[string]any{
				"msgtype": "m.text",
				"body":    "nar-m1 allow",
			},
		},
		// Authorized qualified namespace/name allow for team-b/nar-m1!
		{
			"event_id":         "$reply-qualified",
			"type":             "m.room.message",
			"sender":           "@admin:example.org",
			"origin_server_ts": nowMs,
			"content": map[string]any{
				"msgtype": "m.text",
				"body":    "team-b/nar-m1 allow 5m",
			},
		},
		// Authorized allow with Matrix quote fallback + duration on agents/nar-m1.
		{
			"event_id":         "$reply-1",
			"type":             "m.room.message",
			"sender":           "@admin:example.org",
			"origin_server_ts": nowMs,
			"content": map[string]any{
				"msgtype": "m.text",
				"body":    "> <@bot:example.org> KariNoKagi alert\n\nallow 10m",
				"m.relates_to": map[string]any{
					"m.in_reply_to": map[string]any{"event_id": "$evt-1"},
				},
			},
		},
		// Authorized preset deny.
		{
			"event_id":         "$reply-2",
			"type":             "m.room.message",
			"sender":           "@admin:example.org",
			"origin_server_ts": nowMs,
			"content": map[string]any{
				"msgtype": "m.text",
				"body":    "deny 2",
				"m.relates_to": map[string]any{
					"m.in_reply_to": map[string]any{"event_id": "$evt-2"},
				},
			},
		},
		// Authorized custom deny.
		{
			"event_id":         "$reply-3",
			"type":             "m.room.message",
			"sender":           "@admin:example.org",
			"origin_server_ts": nowMs,
			"content": map[string]any{
				"msgtype": "m.text",
				"body":    "deny: Split this into separate host requests",
				"m.relates_to": map[string]any{
					"m.in_reply_to": map[string]any{"event_id": "$evt-3"},
				},
			},
		},
	}
	mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()

	got := make([]recordedCall, 0, 4)
	for range 4 {
		select {
		case c := <-rec.ch:
			got = append(got, c)
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatalf("timed out waiting for 4 matrix decisions; got %d", len(got))
		}
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("matrix Run returned unexpected error: %v", err)
	}

	if len(rec.Calls()) != 4 {
		t.Fatalf("total decisions = %d, want 4", len(rec.Calls()))
	}
	if got[0].Key.Namespace != "team-b" || got[0].Key.Name != "nar-m1" || got[0].Req.OverrideTTL != 5*time.Minute {
		t.Fatalf("unexpected qualified decision[0]: %+v", got[0])
	}
	if got[1].Key.Namespace != "agents" || got[1].Key.Name != "nar-m1" || got[1].Req.Action != human.ActionAllow || got[1].Req.OverrideTTL != 10*time.Minute {
		t.Fatalf("unexpected decision[1]: %+v", got[1])
	}
	if got[2].Key.Name != "nar-m2" || got[2].Req.Action != human.ActionDeny || got[2].Req.PresetIndex != 2 {
		t.Fatalf("unexpected decision[2]: %+v", got[2])
	}
	if got[3].Key.Name != "nar-m3" || got[3].Req.Action != human.ActionDeny || !got[3].Req.UseCustom || got[3].Req.CustomReason != "Split this into separate host requests" {
		t.Fatalf("unexpected decision[3]: %+v", got[3])
	}
}

func TestTelegramProvider_InlineKeyboardForceReplyChatIsolationLongPollAndRedaction(t *testing.T) {
	t.Parallel()

	const (
		botToken    = "123456:SUPER_SECRET_TELEGRAM_TOKEN_XYZ"
		allowedChat = int64(-10012345)
		wrongChat   = int64(-99999999)
	)
	var mu sync.Mutex
	var allowCB1, presetCB1, customCB2 string
	editCh := make(chan struct{}, 4)
	var editedMarkupCount atomic.Int32
	var updateStage atomic.Int32
	var sendSeq atomic.Int64
	var forceReplyMsgID atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := strings.TrimPrefix(r.URL.Path, "/bot"+botToken+"/")
		w.Header().Set("Content-Type", "application/json")

		switch method {
		case "sendMessage":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			msgID := 100 + sendSeq.Add(1)
			mu.Lock()
			if rm, ok := body["reply_markup"]; ok {
				raw, _ := json.Marshal(rm)
				if strings.Contains(string(raw), "inline_keyboard") {
					var kb struct {
						InlineKeyboard [][]struct {
							Text         string `json:"text"`
							CallbackData string `json:"callback_data"`
						} `json:"inline_keyboard"`
					}
					_ = json.Unmarshal(raw, &kb)
					for _, row := range kb.InlineKeyboard {
						for _, btn := range row {
							switch {
							case msgID == 101 && strings.HasPrefix(btn.CallbackData, "allow:"):
								allowCB1 = btn.CallbackData
							case msgID == 101 && strings.HasPrefix(btn.CallbackData, "deny:") && strings.HasSuffix(btn.CallbackData, ":2"):
								presetCB1 = btn.CallbackData
							case msgID == 102 && strings.HasPrefix(btn.CallbackData, "custom:"):
								customCB2 = btn.CallbackData
							}
						}
					}
				} else if strings.Contains(string(raw), "force_reply") {
					forceReplyMsgID.Store(msgID)
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"message_id": msgID},
			})

		case "answerCallbackQuery":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

		case "editMessageReplyMarkup":
			editedMarkupCount.Add(1)
			editCh <- struct{}{}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

		case "getUpdates":
			stage := updateStage.Add(1)
			mu.Lock()
			a1 := allowCB1
			p1 := presetCB1
			c2 := customCB2
			mu.Unlock()

			switch stage {
			case 1:
				// Hold long-poll open 110ms (> 50ms RPC timeout) to verify longPollClient succeeds.
				select {
				case <-time.After(110 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true,
					"result": []map[string]any{
						// Wrong chat ID with authorized user -> must be rejected!
						{
							"update_id": 1,
							"callback_query": map[string]any{
								"id":      "cb-wrong-chat",
								"from":    map[string]any{"id": int64(42)},
								"message": map[string]any{"message_id": 101, "chat": map[string]any{"id": wrongChat}},
								"data":    a1,
							},
						},
						// Unauthorized user in allowed chat -> must be rejected!
						{
							"update_id": 2,
							"callback_query": map[string]any{
								"id":      "cb-unauth",
								"from":    map[string]any{"id": int64(99999)},
								"message": map[string]any{"message_id": 101, "chat": map[string]any{"id": allowedChat}},
								"data":    a1,
							},
						},
						// Authorized preset deny on nar-tg-1.
						{
							"update_id": 3,
							"callback_query": map[string]any{
								"id":      "cb-preset",
								"from":    map[string]any{"id": int64(42)},
								"message": map[string]any{"message_id": 101, "chat": map[string]any{"id": allowedChat}},
								"data":    p1,
							},
						},
						// Authorized custom deny trigger on nar-tg-2 -> sends ForceReply.
						{
							"update_id": 4,
							"callback_query": map[string]any{
								"id":      "cb-custom",
								"from":    map[string]any{"id": int64(42)},
								"message": map[string]any{"message_id": 102, "chat": map[string]any{"id": allowedChat}},
								"data":    c2,
							},
						},
					},
				})
			case 2:
				frID := forceReplyMsgID.Load()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true,
					"result": []map[string]any{
						// Wrong chat ForceReply attempt -> ignored and does NOT clear pending prompt!
						{
							"update_id": 5,
							"message": map[string]any{
								"message_id":       301,
								"from":             map[string]any{"id": int64(42)},
								"chat":             map[string]any{"id": wrongChat},
								"text":             "Wrong chat injection",
								"reply_to_message": map[string]any{"message_id": frID},
							},
						},
						// Empty/sticker ForceReply -> ignored and does NOT clear pending prompt!
						{
							"update_id": 6,
							"message": map[string]any{
								"message_id":       302,
								"from":             map[string]any{"id": int64(42)},
								"chat":             map[string]any{"id": allowedChat},
								"text":             "   ",
								"reply_to_message": map[string]any{"message_id": frID},
							},
						},
						// Real authorized reply in allowed chat!
						{
							"update_id": 7,
							"message": map[string]any{
								"message_id":       303,
								"from":             map[string]any{"id": int64(42)},
								"chat":             map[string]any{"id": allowedChat},
								"text":             "Custom telegram denial reason",
								"reply_to_message": map[string]any{"message_id": frID},
							},
						},
					},
				})
			default:
				<-r.Context().Done()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	cfg := config.DefaultConfig()
	cfg.TelegramBotToken = logging.NewSecret(botToken)
	cfg.TelegramChatID = "-10012345"
	cfg.TelegramAllowedUserIDs = []int64{42}

	shortClient := srv.Client()
	shortClient.Timeout = 50 * time.Millisecond

	rec := newMockRecorder()
	p, err := notifier.NewTelegramProvider(cfg, rec,
		notifier.WithHTTPClient(shortClient),
		notifier.WithLogger(logging.NewLogger(&logBuf, nil)),
		notifier.WithTelegramBaseURL(srv.URL),
		notifier.WithTelegramPollTimeout(2),
	)
	if err != nil {
		t.Fatalf("NewTelegramProvider: %v", err)
	}

	alert1 := sampleAlert("nar-tg-1", "uid-tg-1")
	alert2 := sampleAlert("nar-tg-2", "uid-tg-2")
	if err := p.Notify(context.Background(), alert1); err != nil {
		t.Fatalf("Notify 1: %v", err)
	}
	if err := p.Notify(context.Background(), alert2); err != nil {
		t.Fatalf("Notify 2: %v", err)
	}
	if allowCB1 == "" || presetCB1 == "" || customCB2 == "" {
		t.Fatalf("missing expected inline keyboard callback_data")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()

	got := make([]recordedCall, 0, 2)
	for range 2 {
		select {
		case c := <-rec.ch:
			got = append(got, c)
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatalf("timed out waiting for telegram decisions; got %d", len(got))
		}
	}
	for range 2 {
		select {
		case <-editCh:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatalf("timed out waiting for editMessageReplyMarkup cleanup; got %d", editedMarkupCount.Load())
		}
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("telegram Run returned unexpected error: %v", err)
	}

	if got[0].Key.Name != "nar-tg-1" || got[0].Req.Action != human.ActionDeny || got[0].Req.PresetIndex != 2 || got[0].Req.Reviewer != "telegram" {
		t.Fatalf("unexpected preset decision: %+v", got[0])
	}
	if got[1].Key.Name != "nar-tg-2" || got[1].Req.Action != human.ActionDeny || !got[1].Req.UseCustom || got[1].Req.CustomReason != "Custom telegram denial reason" {
		t.Fatalf("unexpected custom ForceReply decision: %+v", got[1])
	}
	if editedMarkupCount.Load() < 2 {
		t.Fatalf("expected editMessageReplyMarkup cleanup for both decisions, got %d", editedMarkupCount.Load())
	}

	// Secret redaction check on transport failure!
	brokenCfg := *cfg
	pBroken, err := notifier.NewTelegramProvider(&brokenCfg, rec,
		notifier.WithTelegramBaseURL("http://127.0.0.1:1"),
		notifier.WithLogger(logging.NewLogger(&logBuf, nil)),
	)
	if err != nil {
		t.Fatalf("NewTelegramProvider broken: %v", err)
	}
	if notifyErr := pBroken.Notify(context.Background(), alert1); notifyErr == nil {
		t.Fatalf("expected error contacting closed port")
	} else if strings.Contains(notifyErr.Error(), botToken) {
		t.Fatalf("SECURITY VIOLATION: Telegram bot token leaked in error: %v", notifyErr)
	}
	if strings.Contains(logBuf.String(), botToken) {
		t.Fatalf("SECURITY VIOLATION: Telegram bot token leaked in logs: %s", logBuf.String())
	}
}

func TestPushoverProvider_AndDispatcherMultiChannel(t *testing.T) {
	t.Parallel()

	var capturedForm url.Values
	pushoverSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		capturedForm, _ = url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":1,"request":"req-1"}`))
	}))
	defer pushoverSrv.Close()

	failingHookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer failingHookSrv.Close()

	cfg := config.DefaultConfig()
	cfg.PublicBaseURL = "https://karinokagi.example.com"
	cfg.WebhookURL = failingHookSrv.URL
	cfg.WebhookTimeout = time.Second
	cfg.PushoverAPIToken = logging.NewSecret("po-app-token")
	cfg.PushoverUserKey = logging.NewSecret("po-user-key")
	cfg.PushoverAPIURL = pushoverSrv.URL

	disp, err := notifier.NewDispatcherFromConfig(cfg, newMockRecorder(), notifier.WithHTTPClient(pushoverSrv.Client()))
	if err != nil {
		t.Fatalf("NewDispatcherFromConfig: %v", err)
	}
	if len(disp.Providers()) != 2 {
		t.Fatalf("providers = %d, want 2", len(disp.Providers()))
	}

	alert := sampleAlert("nar-po", "uid-po")
	// Webhook fails, Pushover MUST still be dispatched (no short-circuit).
	err = disp.NotifyAll(context.Background(), alert)
	if err == nil {
		t.Fatalf("expected joined error from failing webhook")
	}
	if capturedForm.Get("token") != "po-app-token" || capturedForm.Get("user") != "po-user-key" {
		t.Fatalf("pushover credentials missing: %v", capturedForm)
	}
	if capturedForm.Get("url") != alert.ReviewCardURL || capturedForm.Get("url_title") != "Review & Approve/Deny" {
		t.Fatalf("pushover url/url_title mismatch: %v", capturedForm)
	}
}
