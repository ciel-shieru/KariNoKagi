package attest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/logging"
)

func TestNormalizeToolName(t *testing.T) {
	t.Parallel()

	valid := []struct {
		in   string
		want string
	}{
		{"request_network_access", attest.ToolRequestNetworkAccess},
		{"list_active_network_access", attest.ToolListActiveNetworkAccess},
		{"list_denied_network_access", attest.ToolListDeniedNetworkAccess},
		{"list_expired_network_access", attest.ToolListExpiredNetworkAccess},
		{"revoke_network_access", attest.ToolRevokeNetworkAccess},
		{"mcp__karinokagi__request_network_access", attest.ToolRequestNetworkAccess},
		{"mcp__karinokagi__list_active_network_access", attest.ToolListActiveNetworkAccess},
		{"mcp__karinokagi__list_denied_network_access", attest.ToolListDeniedNetworkAccess},
		{"mcp__karinokagi__list_expired_network_access", attest.ToolListExpiredNetworkAccess},
		{"mcp__karinokagi__revoke_network_access", attest.ToolRevokeNetworkAccess},
		{"karinokagi_request_network_access", attest.ToolRequestNetworkAccess},
		{"karinokagi_list_active_network_access", attest.ToolListActiveNetworkAccess},
		{"karinokagi_list_denied_network_access", attest.ToolListDeniedNetworkAccess},
		{"karinokagi_list_expired_network_access", attest.ToolListExpiredNetworkAccess},
		{"karinokagi_revoke_network_access", attest.ToolRevokeNetworkAccess},
	}
	for _, tc := range valid {
		got, err := attest.NormalizeToolName(tc.in)
		if err != nil {
			t.Errorf("NormalizeToolName(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeToolName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		" ",
		" request_network_access",
		"request_network_access ",
		"Request_Network_Access",
		"karinokagi_karinokagi_request_network_access",
		"mcp__karinokagi__karinokagi_request_network_access",
		"mcp__other__request_network_access",
		"delete_network_access",
		"request_network_access_extra",
	}
	for _, in := range invalid {
		if got, err := attest.NormalizeToolName(in); err == nil {
			t.Errorf("NormalizeToolName(%q) = %q, want error", in, got)
		} else if !errors.Is(err, attest.ErrInvalidToolName) {
			t.Errorf("NormalizeToolName(%q) error = %v, want ErrInvalidToolName", in, err)
		}
	}
}

func TestCanonicalizeAndHash(t *testing.T) {
	t.Parallel()

	t.Run("deterministic across key order whitespace and number format", func(t *testing.T) {
		raw1 := json.RawMessage(`{
			"ports": [{"protocol": "TCP", "port": 443}],
			"destination": {"fqdn": {"hostnames": ["api.example.com"]}},
			"justification": "fetch <docs> & specs"
		}`)
		raw2 := json.RawMessage(`{"destination":{"fqdn":{"hostnames":["api.example.com"]}},"justification":"fetch <docs> & specs","ports":[{"port":443.0,"protocol":"TCP"}]}`)
		raw3 := json.RawMessage(`{"_attestation_id":"0123456789abcdef0123456789abcdef","justification":"fetch <docs> & specs","ports":[{"port":4.43e2,"protocol":"TCP"}],"destination":{"fqdn":{"hostnames":["api.example.com"]}}}`)

		tool1, id1, hash1, err := attest.CanonicalizeAndHash("request_network_access", raw1)
		if err != nil {
			t.Fatalf("raw1 failed: %v", err)
		}
		tool2, id2, hash2, err := attest.CanonicalizeAndHash("mcp__karinokagi__request_network_access", raw2)
		if err != nil {
			t.Fatalf("raw2 failed: %v", err)
		}
		tool3, id3, hash3, err := attest.CanonicalizeAndHash("karinokagi_request_network_access", raw3)
		if err != nil {
			t.Fatalf("raw3 failed: %v", err)
		}

		if tool1 != attest.ToolRequestNetworkAccess || tool2 != tool1 || tool3 != tool1 {
			t.Fatalf("normalized tools mismatch: %q, %q, %q", tool1, tool2, tool3)
		}
		if id1 != "" || id2 != "" || id3 != "0123456789abcdef0123456789abcdef" {
			t.Fatalf("extracted attestation IDs mismatch: %q, %q, %q", id1, id2, id3)
		}
		if len(hash1) != 64 {
			t.Fatalf("expected 64-char sha256 hex, got %d (%q)", len(hash1), hash1)
		}
		if hash1 != hash2 || hash1 != hash3 {
			t.Fatalf("hashes differ:\n  1=%s\n  2=%s\n  3=%s", hash1, hash2, hash3)
		}
	})

	t.Run("array order is preserved", func(t *testing.T) {
		_, _, h1, err := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"ports":[80,443]}`))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		_, _, h2, err := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"ports":[443,80]}`))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if h1 == h2 {
			t.Fatal("expected different hashes for different array order")
		}
	})

	t.Run("different tools produce different hashes for identical input", func(t *testing.T) {
		_, _, h1, err := attest.CanonicalizeAndHash("list_active_network_access", json.RawMessage(`{}`))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		_, _, h2, err := attest.CanonicalizeAndHash("list_denied_network_access", json.RawMessage(`{}`))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if h1 == h2 {
			t.Fatal("expected different hashes for different tool names")
		}
	})

	t.Run("nested _attestation_id is not stripped", func(t *testing.T) {
		_, id1, h1, err := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"nested":{"_attestation_id":"keep"}}`))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		_, _, h2, err := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"nested":{}}`))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if id1 != "" {
			t.Fatalf("expected empty top-level attestation id, got %q", id1)
		}
		if h1 == h2 {
			t.Fatal("nested _attestation_id should affect hash")
		}
	})

	t.Run("RFC 8785 JCS vectors", func(t *testing.T) {
		// RFC 8785 number and string formatting + UTF-16 key sorting:
		// U+1F600 (surrogate pair D83D DE00) sorts BEFORE U+E000 (E000) in UTF-16!
		raw := json.RawMessage(`{"\ue000":1,"\ud83d\ude00":2,"negZero":-0,"big":1e20,"sci":1e21,"small":0.000001,"tiny":0.0000001,"html":"<a>&b","escaped":"\\uD800"}`)
		got, err := attest.CanonicalizeJSON(raw)
		if err != nil {
			t.Fatalf("CanonicalizeJSON failed: %v", err)
		}
		want := `{"big":100000000000000000000,"escaped":"\\uD800","html":"<a>&b","negZero":0,"sci":1e+21,"small":0.000001,"tiny":1e-7,"😀":2,"":1}`
		if string(got) != want {
			t.Fatalf("JCS mismatch:\ngot:  %s\nwant: %s", string(got), want)
		}
	})

	t.Run("fail closed on invalid inputs, unpaired surrogates, and non-string _attestation_id", func(t *testing.T) {
		cases := []struct {
			name string
			tool string
			raw  json.RawMessage
		}{
			{"empty", "request_network_access", nil},
			{"blank", "request_network_access", json.RawMessage(`   `)},
			{"malformed", "request_network_access", json.RawMessage(`{"a":`)},
			{"trailing garbage", "request_network_access", json.RawMessage(`{}{}`)},
			{"null root", "request_network_access", json.RawMessage(`null`)},
			{"array root", "request_network_access", json.RawMessage(`[1,2]`)},
			{"string root", "request_network_access", json.RawMessage(`"hello"`)},
			{"duplicate keys", "request_network_access", json.RawMessage(`{"a":1,"a":2}`)},
			{"lone high surrogate", "request_network_access", json.RawMessage(`{"a":"\ud800"}`)},
			{"lone high surrogate with suffix", "request_network_access", json.RawMessage(`{"a":"\ud800abc"}`)},
			{"two high surrogates", "request_network_access", json.RawMessage(`{"a":"\ud800\ud801"}`)},
			{"lone low surrogate", "request_network_access", json.RawMessage(`{"a":"\udc00"}`)},
			{"reversed surrogate pair", "request_network_access", json.RawMessage(`{"a":"\udc00\ud800"}`)},
			{"lone surrogate in key", "request_network_access", json.RawMessage(`{"\ud801":1}`)},
			{"number attestation id", "request_network_access", json.RawMessage(`{"_attestation_id":123}`)},
			{"bool attestation id", "request_network_access", json.RawMessage(`{"_attestation_id":true}`)},
			{"null attestation id", "request_network_access", json.RawMessage(`{"_attestation_id":null}`)},
			{"object attestation id", "request_network_access", json.RawMessage(`{"_attestation_id":{}}`)},
			{"empty attestation id", "request_network_access", json.RawMessage(`{"_attestation_id":""}`)},
			{"whitespace attestation id", "request_network_access", json.RawMessage(`{"_attestation_id":"  "}`)},
			{"invalid tool", "unknown_tool", json.RawMessage(`{}`)},
			{"deeply nested", "request_network_access", json.RawMessage(strings.Repeat(`{"a":`, 80) + `1` + strings.Repeat(`}`, 80))},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, _, _, err := attest.CanonicalizeAndHash(tc.tool, tc.raw); err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
			})
		}
	})
}

func TestMemoryStoreLifecycleAndCollision(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	t.Run("put and single-use PopByID", func(t *testing.T) {
		store := attest.NewMemoryStore(15*time.Second, attest.WithClock(clock))
		id, err := attest.NewID()
		if err != nil {
			t.Fatalf("NewID: %v", err)
		}
		if len(id) != 32 {
			t.Fatalf("expected 32 hex chars (128-bit), got %d", len(id))
		}

		_, _, hash, err := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"x":1}`))
		if err != nil {
			t.Fatalf("hash: %v", err)
		}

		rec := attest.Record{
			ID:                 id,
			ToolName:           attest.ToolRequestNetworkAccess,
			CanonicalInputHash: hash,
			Namespace:          "agents",
			PodName:            "pod-a",
			PodUID:             types.UID("uid-a"),
			PodID:              "11111111-1111-4111-8111-111111111111",
			ServiceAccount:     "agent-sa",
			SessionID:          "sess-1",
			UserPrompt:         "secret prompt",
			ExpiresAt:          now.Add(15 * time.Second),
		}
		if err := store.Put(ctx, rec); err != nil {
			t.Fatalf("Put: %v", err)
		}

		got, err := store.PopByID(ctx, id, attest.ToolRequestNetworkAccess, hash)
		if err != nil {
			t.Fatalf("PopByID: %v", err)
		}
		if got.PodUID != rec.PodUID || got.UserPrompt != "secret prompt" || got.SessionID != "sess-1" {
			t.Fatalf("unexpected popped record: %+v", got)
		}

		// Second pop must fail (single-use).
		if _, err := store.PopByID(ctx, id, attest.ToolRequestNetworkAccess, hash); !errors.Is(err, attest.ErrNotFound) {
			t.Fatalf("second PopByID err = %v, want ErrNotFound", err)
		}
	})

	t.Run("PopByID rejects input mismatch and burns record", func(t *testing.T) {
		store := attest.NewMemoryStore(15*time.Second, attest.WithClock(clock))
		_, _, hash1, _ := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"x":1}`))
		_, _, hash2, _ := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"x":2}`))

		rec := attest.Record{
			ID:                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ToolName:           attest.ToolRequestNetworkAccess,
			CanonicalInputHash: hash1,
			Namespace:          "agents",
			PodName:            "pod-a",
			PodUID:             types.UID("uid-a"),
			PodID:              "11111111-1111-4111-8111-111111111111",
			ServiceAccount:     "agent-sa",
			SessionID:          "sess-1",
		}
		if err := store.Put(ctx, rec); err != nil {
			t.Fatalf("Put: %v", err)
		}

		if _, err := store.PopByID(ctx, rec.ID, attest.ToolRequestNetworkAccess, hash2); !errors.Is(err, attest.ErrInputMismatch) {
			t.Fatalf("PopByID wrong hash err = %v, want ErrInputMismatch", err)
		}
		// Record should be burned after tamper attempt.
		if _, err := store.PopByID(ctx, rec.ID, attest.ToolRequestNetworkAccess, hash1); !errors.Is(err, attest.ErrNotFound) {
			t.Fatalf("PopByID after tamper err = %v, want ErrNotFound", err)
		}
	})

	t.Run("TTL expiry enforcement", func(t *testing.T) {
		cur := now
		store := attest.NewMemoryStore(15*time.Second, attest.WithClock(func() time.Time { return cur }))
		_, _, hash, _ := attest.CanonicalizeAndHash("list_active_network_access", json.RawMessage(`{}`))

		rec := attest.Record{
			ID:                 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			ToolName:           attest.ToolListActiveNetworkAccess,
			CanonicalInputHash: hash,
			Namespace:          "agents",
			PodName:            "pod-a",
			PodUID:             types.UID("uid-a"),
			PodID:              "11111111-1111-4111-8111-111111111111",
			ServiceAccount:     "agent-sa",
			SessionID:          "sess-1",
		}
		if err := store.Put(ctx, rec); err != nil {
			t.Fatalf("Put: %v", err)
		}

		cur = cur.Add(16 * time.Second)
		if _, err := store.PopByID(ctx, rec.ID, rec.ToolName, hash); !errors.Is(err, attest.ErrNotFound) {
			t.Fatalf("expired PopByID err = %v, want ErrNotFound", err)
		}
		if _, err := store.PopByInputHash(ctx, rec.ToolName, hash); !errors.Is(err, attest.ErrNotFound) {
			t.Fatalf("expired PopByInputHash err = %v, want ErrNotFound", err)
		}
	})

	t.Run("cross-pod hash collision fails closed without guessing", func(t *testing.T) {
		cur := now
		store := attest.NewMemoryStore(15*time.Second, attest.WithClock(func() time.Time { return cur }))
		_, _, hash, _ := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"dest":"example.com"}`))

		recA := attest.Record{
			ID:                 "11111111111111111111111111111111",
			ToolName:           attest.ToolRequestNetworkAccess,
			CanonicalInputHash: hash,
			Namespace:          "agents",
			PodName:            "pod-a",
			PodUID:             types.UID("uid-a"),
			PodID:              "11111111-1111-4111-8111-111111111111",
			ServiceAccount:     "agent-sa",
			SessionID:          "sess-a",
			ExpiresAt:          cur.Add(10 * time.Second),
		}
		recB := attest.Record{
			ID:                 "22222222222222222222222222222222",
			ToolName:           attest.ToolRequestNetworkAccess,
			CanonicalInputHash: hash,
			Namespace:          "agents",
			PodName:            "pod-b",
			PodUID:             types.UID("uid-b"),
			PodID:              "22222222-2222-4222-8222-222222222222",
			ServiceAccount:     "agent-sa",
			SessionID:          "sess-b",
			ExpiresAt:          cur.Add(20 * time.Second),
		}
		if err := store.Put(ctx, recA); err != nil {
			t.Fatalf("Put A: %v", err)
		}
		if err := store.Put(ctx, recB); err != nil {
			t.Fatalf("Put B: %v", err)
		}

		// Hash pop must fail closed.
		if _, err := store.PopByInputHash(ctx, attest.ToolRequestNetworkAccess, hash); !errors.Is(err, attest.ErrHashCollision) {
			t.Fatalf("PopByInputHash err = %v, want ErrHashCollision", err)
		}

		// Neither entry was guessed/deleted; exact ID pop still works for Pod A!
		gotA, err := store.PopByID(ctx, recA.ID, attest.ToolRequestNetworkAccess, hash)
		if err != nil {
			t.Fatalf("PopByID A after collision: %v", err)
		}
		if gotA.PodUID != recA.PodUID {
			t.Fatalf("got PodUID %q, want %q", gotA.PodUID, recA.PodUID)
		}

		// Now only Pod B remains, so hash pop unambiguously resolves Pod B.
		gotB, err := store.PopByInputHash(ctx, attest.ToolRequestNetworkAccess, hash)
		if err != nil {
			t.Fatalf("PopByInputHash B after A popped: %v", err)
		}
		if gotB.PodUID != recB.PodUID {
			t.Fatalf("got PodUID %q, want %q", gotB.PodUID, recB.PodUID)
		}
	})

	t.Run("same-pod duplicate hash pops FIFO", func(t *testing.T) {
		cur := now
		store := attest.NewMemoryStore(15*time.Second, attest.WithClock(func() time.Time { return cur }))
		_, _, hash, _ := attest.CanonicalizeAndHash("list_active_network_access", json.RawMessage(`{}`))

		for i, id := range []string{"33333333333333333333333333333333", "44444444444444444444444444444444"} {
			cur = cur.Add(time.Millisecond)
			if err := store.Put(ctx, attest.Record{
				ID:                 id,
				ToolName:           attest.ToolListActiveNetworkAccess,
				CanonicalInputHash: hash,
				Namespace:          "agents",
				PodName:            "pod-a",
				PodUID:             types.UID("uid-a"),
				PodID:              "11111111-1111-4111-8111-111111111111",
				ServiceAccount:     "agent-sa",
				SessionID:          []string{"s1", "s2"}[i],
			}); err != nil {
				t.Fatalf("Put %d: %v", i, err)
			}
		}

		first, err := store.PopByInputHash(ctx, attest.ToolListActiveNetworkAccess, hash)
		if err != nil || first.SessionID != "s1" {
			t.Fatalf("first pop = (%+v, %v), want s1", first, err)
		}
		second, err := store.PopByInputHash(ctx, attest.ToolListActiveNetworkAccess, hash)
		if err != nil || second.SessionID != "s2" {
			t.Fatalf("second pop = (%+v, %v), want s2", second, err)
		}
	})

	t.Run("concurrent single-use atomicity", func(t *testing.T) {
		store := attest.NewMemoryStore(15 * time.Second)
		_, _, hash, _ := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"a":1}`))
		id, _ := attest.NewID()
		if err := store.Put(ctx, attest.Record{
			ID:                 id,
			ToolName:           attest.ToolRequestNetworkAccess,
			CanonicalInputHash: hash,
			Namespace:          "agents",
			PodName:            "pod-a",
			PodUID:             types.UID("uid-a"),
			PodID:              "11111111-1111-4111-8111-111111111111",
			ServiceAccount:     "agent-sa",
			SessionID:          "sess-race",
		}); err != nil {
			t.Fatalf("Put: %v", err)
		}

		const workers = 32
		var wins atomic.Int32
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := range workers {
			go func(n int) {
				defer wg.Done()
				var err error
				if n%2 == 0 {
					_, err = store.PopByID(ctx, id, attest.ToolRequestNetworkAccess, hash)
				} else {
					_, err = store.PopByInputHash(ctx, attest.ToolRequestNetworkAccess, hash)
				}
				if err == nil {
					wins.Add(1)
				}
			}(i)
		}
		wg.Wait()
		if got := wins.Load(); got != 1 {
			t.Fatalf("expected exactly 1 atomic winner, got %d", got)
		}
	})

	t.Run("Record.LogValue, String, and GoString redact UserPrompt", func(t *testing.T) {
		var buf bytes.Buffer
		logger := logging.NewLogger(&buf, slog.LevelDebug)
		rec := attest.Record{
			ID:         "id-1",
			ToolName:   attest.ToolRequestNetworkAccess,
			Namespace:  "agents",
			PodName:    "pod-a",
			PodUID:     types.UID("uid-a"),
			UserPrompt: "SUPER_SECRET_USER_PROMPT_999",
		}
		logger.Info("attestation stored", "record", rec)
		out := buf.String()
		for label, formatted := range map[string]string{
			"slog":     out,
			"String":   fmt.Sprintf("%v", rec),
			"GoString": fmt.Sprintf("%#v", rec),
			"PtrGoStr": fmt.Sprintf("%#v", &rec),
		} {
			if strings.Contains(formatted, "SUPER_SECRET_USER_PROMPT_999") {
				t.Fatalf("UserPrompt leaked via %s: %s", label, formatted)
			}
		}
		if !strings.Contains(out, logging.RedactedValue) {
			t.Fatalf("expected redacted marker in logs: %s", out)
		}
	})

	t.Run("InspectByInputHash is non-destructive and StartJanitor cancels cleanly", func(t *testing.T) {
		var mu sync.Mutex
		cur := now
		store := attest.NewMemoryStore(15*time.Second, attest.WithClock(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return cur
		}))
		_, _, hash, _ := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"inspect":true}`))
		if err := store.Put(ctx, attest.Record{
			ID:                 "55555555555555555555555555555555",
			ToolName:           attest.ToolRequestNetworkAccess,
			CanonicalInputHash: hash,
			Namespace:          "agents",
			PodName:            "pod-a",
			PodUID:             types.UID("uid-a"),
			PodID:              "11111111-1111-4111-8111-111111111111",
			ServiceAccount:     "agent-sa",
			SessionID:          "s1",
			UserPrompt:         "PROMPT_NOT_IN_CANDIDATE",
		}); err != nil {
			t.Fatalf("Put: %v", err)
		}

		cands, err := store.InspectByInputHash(ctx, attest.ToolRequestNetworkAccess, hash)
		if err != nil || len(cands) != 1 || cands[0].ID != "55555555555555555555555555555555" || cands[0].PodUID != "uid-a" {
			t.Fatalf("InspectByInputHash = (%+v, %v)", cands, err)
		}
		// Record must still exist after InspectByInputHash.
		cands2, err := store.InspectByInputHash(ctx, attest.ToolRequestNetworkAccess, hash)
		if err != nil || len(cands2) != 1 {
			t.Fatalf("InspectByInputHash second call = (%+v, %v)", cands2, err)
		}

		jCtx, cancel := context.WithCancel(ctx)
		store.StartJanitor(jCtx, 5*time.Millisecond)
		mu.Lock()
		cur = cur.Add(20 * time.Second)
		mu.Unlock()
		time.Sleep(25 * time.Millisecond)
		cancel()

		cands3, err := store.InspectByInputHash(ctx, attest.ToolRequestNetworkAccess, hash)
		if err != nil || len(cands3) != 0 {
			t.Fatalf("expected janitor to purge expired record, got (%+v, %v)", cands3, err)
		}
	})
}

func TestPromptStore(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	cur := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	ps := attest.NewPromptStore(attest.WithPromptClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}))

	uid := types.UID("nar-uid-1")
	if err := ps.Put(uid, "Fetch Cilium docs", 5*time.Minute); err != nil {
		t.Fatalf("Put = %v, want nil", err)
	}

	got, ok := ps.Get(uid)
	if !ok || got != "Fetch Cilium docs" {
		t.Fatalf("Get = (%q, %v), want (%q, true)", got, ok, "Fetch Cilium docs")
	}

	// Immediate wipe on Delete.
	ps.Delete(uid)
	if got, ok := ps.Get(uid); ok || got != "" {
		t.Fatalf("Get after Delete = (%q, %v), want (\"\", false)", got, ok)
	}

	// Auto-expiry after TTL.
	if err := ps.Put(uid, "Ephemeral prompt", 10*time.Second); err != nil {
		t.Fatalf("Put = %v, want nil", err)
	}
	mu.Lock()
	cur = cur.Add(11 * time.Second)
	mu.Unlock()
	if got, ok := ps.Get(uid); ok || got != "" {
		t.Fatalf("Get after TTL = (%q, %v), want (\"\", false)", got, ok)
	}

	// Janitor purges expired prompts and exits cleanly on cancel.
	jCtx, cancel := context.WithCancel(context.Background())
	if err := ps.Put(uid, "Janitor prompt", 5*time.Second); err != nil {
		t.Fatalf("Put = %v, want nil", err)
	}
	ps.StartJanitor(jCtx, 5*time.Millisecond)
	mu.Lock()
	cur = cur.Add(10 * time.Second)
	mu.Unlock()
	time.Sleep(25 * time.Millisecond)
	cancel()
	if _, ok := ps.Get(uid); ok {
		t.Fatal("expected janitor to purge expired prompt")
	}

	// Invalid UID or non-positive TTL rejected fail-closed with typed errors.
	if err := ps.Put("", "bad", time.Minute); !errors.Is(err, attest.ErrPromptStoreInvalidInput) {
		t.Fatalf("Put with empty UID = %v, want ErrPromptStoreInvalidInput", err)
	}
	if _, ok := ps.Get(""); ok {
		t.Fatal("empty UID must not be stored")
	}
	if err := ps.Put(uid, "bad-ttl", 0); !errors.Is(err, attest.ErrPromptStoreInvalidInput) {
		t.Fatalf("Put with zero TTL = %v, want ErrPromptStoreInvalidInput", err)
	}
	if _, ok := ps.Get(uid); ok {
		t.Fatal("zero TTL must not be stored")
	}
}
