package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/identity"
)

func TestPhase3InvisibleUnicodePromptDefense(t *testing.T) {
	t.Parallel()

	t.Run("HandleAttest stamps Missing and clears invisible-only prompt", func(t *testing.T) {
		t.Parallel()
		for _, payload := range []string{"   \t\n", "\u200B \u202E", "\x00\u2028\u2029"} {
			_, cs, post := newTrustTestAttestor(t, &bytes.Buffer{})
			encoded, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("marshal payload: %v", err)
			}
			body := trustAttestBody(`"session_id":"sess-invis","user_prompt":` + string(encoded))
			rec := post(body)
			if rec.Code != http.StatusOK {
				t.Fatalf("payload %q: status = %d, want 200 (normalized to Missing)", payload, rec.Code)
			}
			recs := cs.snapshot()
			if len(recs) != 1 {
				t.Fatalf("expected 1 record, got %d", len(recs))
			}
			if recs[0].PromptTrust != identity.PromptTrustMissing || recs[0].UserPrompt != "" {
				t.Errorf("payload %q: got trust=%q prompt=%q, want missing and empty", payload, recs[0].PromptTrust, recs[0].UserPrompt)
			}
		}
	})

	t.Run("HandleAttest still rejects non-request tool with invisible user_prompt", func(t *testing.T) {
		t.Parallel()
		_, _, post := newTrustTestAttestor(t, &bytes.Buffer{})
		rec := post(`{"tool_name":"list_active_network_access","tool_input":{},"session_id":"sess-1","user_prompt":"\u200B \u202E"}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("non-request tool invisible user_prompt status = %d, want 400", rec.Code)
		}
	})

	t.Run("ResolveMCPCall rejects Unverified record with invisible-only prompt", func(t *testing.T) {
		t.Parallel()
		att, cs, _ := newTrustTestAttestor(t, &bytes.Buffer{})
		args := json.RawMessage(`{"justification":"test","destination":{"cidr":{"prefixes":["1.1.1.1/32"]}},"ports":[{"port":443,"protocol":"TCP"}]}`)
		tool, _, hash, err := attest.CanonicalizeAndHash(attest.ToolRequestNetworkAccess, args)
		if err != nil {
			t.Fatalf("CanonicalizeAndHash: %v", err)
		}
		if err := cs.Put(context.Background(), attest.Record{
			ID:                 "att-invis-1",
			ToolName:           tool,
			CanonicalInputHash: hash,
			Namespace:          "agents",
			PodName:            "agent-pod-1",
			PodUID:             "pod-uid-1",
			PodID:              "11111111-2222-4333-8444-555555555555",
			ServiceAccount:     "agent-sa",
			SessionID:          "sess-1",
			UserPrompt:         "\u200B \u202E",
			PromptTrust:        attest.PromptTrustUnverified,
			ExpiresAt:          time.Now().UTC().Add(time.Minute),
		}); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if _, err := att.ResolveMCPCall(context.Background(), nil, attest.ToolRequestNetworkAccess, args); !errors.Is(err, attest.ErrInvalidInput) {
			t.Fatalf("ResolveMCPCall err = %v, want ErrInvalidInput", err)
		}
	})
}
