package identity_test

// =============================================================================
// PRIVACY/INGRESS BOUND REGRESSION (PLAN.md §5.8 WP8: "Request/response body
// sizes and timeouts remain bounded"). The 256 KiB attest body cap is pinned
// by the Stage B envelope tests (300 KiB prompt -> 413). This closes the
// remaining gap: the DEDICATED 64 KiB user_prompt bound
// (identity.maxUserPromptBytes, enforced BEFORE the prompt reaches the
// MemoryStore) has no Go test in the 64-256 KiB window where the body cap
// does not fire first. Synthetic markers only (watch-outs 18/25): the
// oversized prompt embeds a marker that must never reflect into the error
// response or logs.
// =============================================================================

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const privacyIngressPromptMarker = "SYNTHETIC_PRIVACY_INGRESS_PROMPT_MARKER_29"

// TestAttestIngressUserPromptBound64KiB pins the server-side user_prompt
// ingress bound: a prompt above 64 KiB is rejected with 400 and a STATIC
// error string (no prompt material reflected) even though the total body is
// within the 256 KiB cap; a prompt at exactly the bound is accepted.
func TestAttestIngressUserPromptBound64KiB(t *testing.T) {
	t.Parallel()

	_, post := newEnvelopeTestAttestor(t)

	// 64 KiB + 1 byte prompt: body cap (256 KiB) does NOT fire; the dedicated
	// user_prompt bound must reject with 400 and never reflect the prompt.
	overSizedPrompt := privacyIngressPromptMarker + strings.Repeat("a", 64*1024+1-len(privacyIngressPromptMarker))
	body := fmt.Sprintf(`{"tool_name":"request_network_access","tool_input":{},"session_id":"sess-ingress-1","user_prompt":"%s"}`, overSizedPrompt)
	if len(body) >= 256*1024 {
		t.Fatalf("test fixture bug: body %d bytes would hit the 256 KiB cap first", len(body))
	}
	rec := post(body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized user_prompt status = %d, want 400 (body cap must not fire first at %d bytes)", rec.Code, len(body))
	}
	if strings.Contains(rec.Body.String(), privacyIngressPromptMarker) {
		t.Errorf("SECURITY VIOLATION: prompt marker reflected into the rejection response: %s", rec.Body.String())
	}

	// Exactly at the bound: accepted (the bound is inclusive).
	atBoundPrompt := privacyIngressPromptMarker + strings.Repeat("b", 64*1024-len(privacyIngressPromptMarker))
	atBody := fmt.Sprintf(`{"tool_name":"request_network_access","tool_input":{},"session_id":"sess-ingress-2","user_prompt":"%s"}`, atBoundPrompt)
	if len(atBody) >= 256*1024 {
		t.Fatalf("test fixture bug: body %d bytes would hit the 256 KiB cap first", len(atBody))
	}
	atRec := post(atBody)
	if atRec.Code != http.StatusOK {
		t.Fatalf("at-bound user_prompt status = %d, want 200: %s", atRec.Code, atRec.Body.String())
	}
}
