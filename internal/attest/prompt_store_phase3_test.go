package attest_test

import (
	"errors"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/attest"
)

func TestHasVisiblePromptContent(t *testing.T) {
	t.Parallel()

	invisible := []string{
		"",
		"   ",
		"\t\n\r ",
		"\x00",
		"\u2028\u2029",
		"\u200B \u202E",
		"\u200B\u200C\u200D\uFEFF",
		"\x1b\x07\x7f",
	}
	for _, s := range invisible {
		if attest.HasVisiblePromptContent(s) {
			t.Errorf("HasVisiblePromptContent(%q) = true, want false", s)
		}
	}

	visible := []string{
		"a",
		"fetch docs.example.com",
		"\u200Bhello\u202E",
		"日本語",
	}
	for _, s := range visible {
		if !attest.HasVisiblePromptContent(s) {
			t.Errorf("HasVisiblePromptContent(%q) = false, want true", s)
		}
	}
}

func TestPromptStorePutWithTrustAndVisibility(t *testing.T) {
	t.Parallel()

	ps := attest.NewPromptStore()

	// Reject invisible-only prompts, Missing trust, and unknown trust.
	badInputs := []struct {
		name   string
		uid    types.UID
		prompt string
		trust  attest.PromptTrust
		ttl    time.Duration
	}{
		{"whitespace only", "u1", "   \t\n", attest.PromptTrustUnverified, time.Minute},
		{"invisible cf only", "u2", "\u200B \u202E", attest.PromptTrustUnverified, time.Minute},
		{"nul and line sep", "u3", "\x00\u2028", attest.PromptTrustUnverified, time.Minute},
		{"missing trust rejected", "u4", "valid prompt", attest.PromptTrustMissing, time.Minute},
		{"unknown trust rejected", "u5", "valid prompt", attest.PromptTrust("bogus"), time.Minute},
	}
	for _, tc := range badInputs {
		if err := ps.PutWithTrust(tc.uid, tc.prompt, tc.trust, tc.ttl); !errors.Is(err, attest.ErrPromptStoreInvalidInput) {
			t.Errorf("%s: err = %v, want ErrPromptStoreInvalidInput", tc.name, err)
		}
		if _, _, ok := ps.GetWithTrust(tc.uid); ok {
			t.Errorf("%s: unexpected entry stored", tc.name)
		}
	}

	// Legacy Put stores empty trust (never upgrades).
	if err := ps.Put("u-legacy", "legacy prompt", time.Minute); err != nil {
		t.Fatalf("Put legacy: %v", err)
	}
	if p, trust, ok := ps.GetWithTrust("u-legacy"); !ok || p != "legacy prompt" || trust != "" {
		t.Errorf("legacy GetWithTrust = (%q, %q, %v), want (legacy prompt, \"\", true)", p, trust, ok)
	}

	// PutWithTrust preserves Unverified and Verified.
	for _, trust := range []attest.PromptTrust{attest.PromptTrustUnverified, attest.PromptTrustVerified} {
		uid := types.UID("u-" + string(trust))
		if err := ps.PutWithTrust(uid, "visible prompt", trust, time.Minute); err != nil {
			t.Fatalf("PutWithTrust(%s): %v", trust, err)
		}
		p, gotTrust, ok := ps.GetWithTrust(uid)
		if !ok || p != "visible prompt" || gotTrust != trust {
			t.Errorf("GetWithTrust(%s) = (%q, %q, %v)", trust, p, gotTrust, ok)
		}
	}
}
