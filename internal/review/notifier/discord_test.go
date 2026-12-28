package notifier_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/human"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
)

type discordInteractionCallback struct {
	Type int            `json:"type"`
	Data map[string]any `json:"data"`
}

func TestDiscordProvider_GatewayWSComponentsModalAuthChannelScopeAndResume(t *testing.T) {
	t.Parallel()

	var (
		mu                sync.Mutex
		postedMessages    []map[string]any
		patchedMessageIDs []string
		callbacksByID     = make(map[string]discordInteractionCallback)
		callbackCh        = make(chan string, 16)
		identifyCount     atomic.Int32
		resumeCount       atomic.Int32
		heartbeatCount    atomic.Int32
		connCount         atomic.Int32
		msgCounter        atomic.Int32
		resumeSessionSeen string
		resumeSeqSeen     int64
		sendInteractionCh = make(chan map[string]any, 16)
		triggerReconnect  = make(chan struct{}, 1)
		readyCh           = make(chan struct{}, 4)
	)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/gateway":
			connNum := connCount.Add(1)
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer func() { _ = c.CloseNow() }()

			ctx := r.Context()

			// 1. Send Opcode 10 Hello.
			hello, _ := json.Marshal(map[string]any{
				"op": 10,
				"d":  map[string]any{"heartbeat_interval": 40},
			})
			if err := c.Write(ctx, websocket.MessageText, hello); err != nil {
				return
			}

			// Reader goroutine for client Identify / Resume / Heartbeat frames.
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				for {
					_, msg, err := c.Read(ctx)
					if err != nil {
						return
					}
					var frame struct {
						Op int             `json:"op"`
						D  json.RawMessage `json:"d"`
					}
					if err := json.Unmarshal(msg, &frame); err != nil {
						continue
					}
					switch frame.Op {
					case 1: // Heartbeat
						heartbeatCount.Add(1)
						ack, _ := json.Marshal(map[string]any{"op": 11})
						_ = c.Write(ctx, websocket.MessageText, ack)
					case 2: // Identify
						identifyCount.Add(1)
						wsResumeURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/gateway"
						ready, _ := json.Marshal(map[string]any{
							"op": 0,
							"s":  1,
							"t":  "READY",
							"d": map[string]any{
								"session_id":         "sess-discord-1",
								"resume_gateway_url": wsResumeURL,
							},
						})
						_ = c.Write(ctx, websocket.MessageText, ready)
						select {
						case readyCh <- struct{}{}:
						default:
						}
					case 6: // Resume
						var resData struct {
							Token     string `json:"token"`
							SessionID string `json:"session_id"`
							Seq       int64  `json:"seq"`
						}
						_ = json.Unmarshal(frame.D, &resData)
						mu.Lock()
						resumeSessionSeen = resData.SessionID
						resumeSeqSeen = resData.Seq
						mu.Unlock()
						resumeCount.Add(1)
						resumed, _ := json.Marshal(map[string]any{
							"op": 0,
							"s":  20,
							"t":  "RESUMED",
							"d":  map[string]any{},
						})
						_ = c.Write(ctx, websocket.MessageText, resumed)
						select {
						case readyCh <- struct{}{}:
						default:
						}
					}
				}
			}()

			// Forward test-injected INTERACTION_CREATE events or Reconnect opcode.
			for {
				select {
				case <-ctx.Done():
					return
				case <-readDone:
					return
				case evt := <-sendInteractionCh:
					b, _ := json.Marshal(evt)
					_ = c.Write(ctx, websocket.MessageText, b)
				case <-triggerReconnect:
					if connNum == 1 {
						reconn, _ := json.Marshal(map[string]any{"op": 7})
						_ = c.Write(ctx, websocket.MessageText, reconn)
						_ = c.Close(websocket.StatusNormalClosure, "reconnect")
						return
					}
				}
			}

		case r.Method == http.MethodGet && r.URL.Path == "/api/v10/gateway/bot":
			wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/gateway"
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"url": wsURL})

		case r.Method == http.MethodPost && r.URL.Path == "/api/v10/channels/chan-1/messages":
			if r.Header.Get("Authorization") != "Bot discord-secret-tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			msgID := "msg-" + strconv.Itoa(int(msgCounter.Add(1)))
			mu.Lock()
			postedMessages = append(postedMessages, body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"id": msgID})

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v10/channels/chan-1/messages/"):
			msgID := strings.TrimPrefix(r.URL.Path, "/api/v10/channels/chan-1/messages/")
			mu.Lock()
			patchedMessageIDs = append(patchedMessageIDs, msgID)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"id": msgID})

		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v10/interactions/") && strings.HasSuffix(r.URL.Path, "/callback"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v10/interactions/"), "/")
			interactionID := parts[0]
			var cb discordInteractionCallback
			_ = json.NewDecoder(r.Body).Decode(&cb)
			mu.Lock()
			callbacksByID[interactionID] = cb
			mu.Unlock()
			callbackCh <- interactionID
			w.WriteHeader(http.StatusNoContent)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.DiscordBotToken = logging.NewSecret("discord-secret-tok")
	cfg.DiscordChannelID = "chan-1"
	cfg.DiscordAllowedUserIDs = []string{"user-allowed-1"}
	cfg.DiscordAllowedRoleIDs = []string{"role-secops"}

	rec := newMockRecorder()
	p, err := notifier.NewDiscordProvider(cfg, rec,
		notifier.WithHTTPClient(srv.Client()),
		notifier.WithDiscordAPIBaseURL(srv.URL+"/api/v10"),
		notifier.WithDiscordReconnectBackoff(15*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("NewDiscordProvider: %v", err)
	}

	// Send 3 alerts (for approve, preset deny, and modal custom deny).
	alert1 := sampleAlert("nar-disc-1", "uid-disc-1")
	alert2 := sampleAlert("nar-disc-2", "uid-disc-2")
	alert3 := sampleAlert("nar-disc-3", "uid-disc-3")
	for _, a := range []notifier.Alert{alert1, alert2, alert3} {
		if err := p.Notify(context.Background(), a); err != nil {
			t.Fatalf("Notify %s: %v", a.NAR.Name, err)
		}
	}

	mu.Lock()
	if len(postedMessages) != 3 {
		t.Fatalf("postedMessages = %d, want 3", len(postedMessages))
	}
	comps, ok := postedMessages[0]["components"].([]any)
	if !ok || len(comps) != 2 {
		t.Fatalf("expected 2 action rows (button + select menu), got %#v", postedMessages[0]["components"])
	}
	row2 := comps[1].(map[string]any)
	selectMenu := row2["components"].([]any)[0].(map[string]any)
	options := selectMenu["options"].([]any)
	lastOpt := options[len(options)-1].(map[string]any)
	if lastOpt["label"] != "Custom message..." || lastOpt["value"] != "custom" {
		t.Fatalf("last select option = %#v, want Custom message... / custom", lastOpt)
	}
	mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- p.Run(ctx) }()

	// Wait for READY.
	select {
	case <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Discord Gateway READY")
	}

	// Wait briefly to ensure at least 1 heartbeat round-trip happened.
	deadline := time.Now().Add(2 * time.Second)
	for heartbeatCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if heartbeatCount.Load() == 0 {
		t.Fatalf("expected Discord Gateway heartbeat to fire")
	}

	// 1a. Authorized user in WRONG channel -> must fail closed!
	sendInteractionCh <- map[string]any{
		"op": 0, "s": 2, "t": "INTERACTION_CREATE",
		"d": map[string]any{
			"id": "int-wrong-chan", "token": "tok-0", "type": 3, "channel_id": "chan-other",
			"member": map[string]any{
				"user":  map[string]any{"id": "user-allowed-1"},
				"roles": []string{"role-secops"},
			},
			"data": map[string]any{"custom_id": "knk:allow:uid-disc-1"},
		},
	}
	select {
	case id := <-callbackCh:
		if id != "int-wrong-chan" {
			t.Fatalf("unexpected callback id %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for wrong-channel callback")
	}
	if len(rec.Calls()) != 0 {
		t.Fatalf("SECURITY VIOLATION: interaction from wrong channel recorded decision")
	}

	// 1b. Unauthorized user in correct channel -> ephemeral rejection, zero decisions recorded!
	sendInteractionCh <- map[string]any{
		"op": 0, "s": 3, "t": "INTERACTION_CREATE",
		"d": map[string]any{
			"id": "int-unauth", "token": "tok-1", "type": 3, "channel_id": "chan-1",
			"member": map[string]any{
				"user":  map[string]any{"id": "user-attacker"},
				"roles": []string{"role-everyone"},
			},
			"data": map[string]any{"custom_id": "knk:allow:uid-disc-1"},
		},
	}
	select {
	case id := <-callbackCh:
		if id != "int-unauth" {
			t.Fatalf("unexpected callback id %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for unauthorized callback")
	}
	mu.Lock()
	unauthCB := callbacksByID["int-unauth"]
	mu.Unlock()
	if unauthCB.Type != 4 {
		t.Fatalf("unauth callback type = %d, want 4", unauthCB.Type)
	}
	if len(rec.Calls()) != 0 {
		t.Fatalf("SECURITY VIOLATION: unauthorized Discord user recorded decision")
	}

	// 2. Role-authorized user clicks Approve button on alert1.
	sendInteractionCh <- map[string]any{
		"op": 0, "s": 4, "t": "INTERACTION_CREATE",
		"d": map[string]any{
			"id": "int-allow", "token": "tok-2", "type": 3, "channel_id": "chan-1",
			"member": map[string]any{
				"user":  map[string]any{"id": "user-role-member"},
				"roles": []string{"role-secops"},
			},
			"data": map[string]any{"custom_id": "knk:allow:uid-disc-1"},
		},
	}
	select {
	case c := <-rec.ch:
		if c.Key.Name != "nar-disc-1" || c.Req.Action != human.ActionAllow || c.Req.Reviewer != "discord" {
			t.Fatalf("unexpected approve call: %+v", c)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for Discord approve decision")
	}
	<-callbackCh

	// 3. User-authorized operator selects preset #2 from String Select Menu on alert2 -> immediate deny.
	sendInteractionCh <- map[string]any{
		"op": 0, "s": 5, "t": "INTERACTION_CREATE",
		"d": map[string]any{
			"id": "int-preset", "token": "tok-3", "type": 3, "channel_id": "chan-1",
			"member": map[string]any{
				"user":  map[string]any{"id": "user-allowed-1"},
				"roles": []string{},
			},
			"data": map[string]any{
				"custom_id": "knk:deny_select:uid-disc-2",
				"values":    []string{"preset:2"},
			},
		},
	}
	select {
	case c := <-rec.ch:
		if c.Key.Name != "nar-disc-2" || c.Req.Action != human.ActionDeny || c.Req.PresetIndex != 2 || c.Req.Reviewer != "discord" {
			t.Fatalf("unexpected preset deny call: %+v", c)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for Discord preset deny decision")
	}
	<-callbackCh

	// 4. Authorized operator selects "Custom message..." on alert3 -> Modal response Type 9!
	sendInteractionCh <- map[string]any{
		"op": 0, "s": 6, "t": "INTERACTION_CREATE",
		"d": map[string]any{
			"id": "int-custom-open", "token": "tok-4", "type": 3, "channel_id": "chan-1",
			"member": map[string]any{
				"user":  map[string]any{"id": "user-allowed-1"},
				"roles": []string{},
			},
			"data": map[string]any{
				"custom_id": "knk:deny_select:uid-disc-3",
				"values":    []string{"custom"},
			},
		},
	}
	select {
	case id := <-callbackCh:
		if id != "int-custom-open" {
			t.Fatalf("expected modal callback for int-custom-open, got %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for modal open callback")
	}
	mu.Lock()
	modalCB := callbacksByID["int-custom-open"]
	mu.Unlock()
	if modalCB.Type != 9 {
		t.Fatalf("custom select callback type = %d, want 9 (MODAL)", modalCB.Type)
	}
	if modalCB.Data["custom_id"] != "knk:deny_modal:uid-disc-3" {
		t.Fatalf("modal custom_id = %v, want knk:deny_modal:uid-disc-3", modalCB.Data["custom_id"])
	}

	// 5. Operator submits Modal (Interaction Type 5) -> custom deny + PATCH clears original message msg-3!
	sendInteractionCh <- map[string]any{
		"op": 0, "s": 7, "t": "INTERACTION_CREATE",
		"d": map[string]any{
			"id": "int-modal-submit", "token": "tok-5", "type": 5, "channel_id": "chan-1",
			"member": map[string]any{
				"user":  map[string]any{"id": "user-allowed-1"},
				"roles": []string{},
			},
			"data": map[string]any{
				"custom_id": "knk:deny_modal:uid-disc-3",
				"components": []map[string]any{
					{
						"type": 1,
						"components": []map[string]any{
							{
								"type":      4,
								"custom_id": "custom_reason",
								"value":     "Blocked by custom Discord modal reason",
							},
						},
					},
				},
			},
		},
	}
	select {
	case c := <-rec.ch:
		if c.Key.Name != "nar-disc-3" || c.Req.Action != human.ActionDeny || !c.Req.UseCustom || c.Req.CustomReason != "Blocked by custom Discord modal reason" {
			t.Fatalf("unexpected modal submit call: %+v", c)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for modal submit decision")
	}
	<-callbackCh

	// Verify handleModalSubmit patched original message msg-3 to disable components!
	mu.Lock()
	if len(patchedMessageIDs) != 1 || patchedMessageIDs[0] != "msg-3" {
		t.Fatalf("expected modal submit to PATCH msg-3, got %v", patchedMessageIDs)
	}
	mu.Unlock()

	// 6. Trigger Opcode 7 Reconnect -> verify client sends Opcode 6 Resume!
	triggerReconnect <- struct{}{}
	select {
	case <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Discord Gateway RESUMED")
	}
	if resumeCount.Load() < 1 {
		t.Fatalf("expected Discord client to send Opcode 6 Resume")
	}
	mu.Lock()
	if resumeSessionSeen != "sess-discord-1" || resumeSeqSeen < 7 {
		t.Fatalf("unexpected resume payload: session=%q seq=%d", resumeSessionSeen, resumeSeqSeen)
	}
	mu.Unlock()

	cancel()
	if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("discord Run returned unexpected error: %v", err)
	}
}
