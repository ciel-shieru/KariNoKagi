package llm

import (
	"strings"
	"testing"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
)

func TestPhase3NewReviewerEnforcesHTTPSByDefault(t *testing.T) {
	t.Parallel()

	cfgHTTP := config.DefaultConfig()
	cfgHTTP.ReviewMode = config.ReviewModeLLM
	cfgHTTP.LLMBaseURL = "http://llm.internal:8000/v1"
	cfgHTTP.LLMModel = "m"
	if _, err := NewReviewer(cfgHTTP); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("NewReviewer(http, allowInsecure=false) err = %v, want https:// error", err)
	}

	cfgHTTPS := config.DefaultConfig()
	cfgHTTPS.ReviewMode = config.ReviewModeLLM
	cfgHTTPS.LLMBaseURL = "https://llm.internal/v1"
	cfgHTTPS.LLMModel = "m"
	if _, err := NewReviewer(cfgHTTPS); err != nil {
		t.Fatalf("NewReviewer(https) unexpected err = %v", err)
	}

	cfgOptIn := config.DefaultConfig()
	cfgOptIn.ReviewMode = config.ReviewModeLLM
	cfgOptIn.LLMBaseURL = "http://llm.internal:8000/v1"
	cfgOptIn.LLMAllowInsecureHTTP = true
	cfgOptIn.LLMModel = "m"
	if _, err := NewReviewer(cfgOptIn); err != nil {
		t.Fatalf("NewReviewer(http, allowInsecure=true) unexpected err = %v", err)
	}
}

func TestPhase3InvisibleUnicodeAndMissingProvenanceGuards(t *testing.T) {
	t.Parallel()

	// boundedSanitizedEvidence rejects invisible-only AND post-sanitize-empty inputs.
	for _, s := range []string{"", "   \t\n", "\u200B \u202E", "\u200B   \u202E", "\x00\u2028\u2029"} {
		if got := boundedSanitizedEvidence(s, maxEvidenceBytes); got != "" {
			t.Errorf("boundedSanitizedEvidence(%q) = %q, want empty", s, got)
		}
	}
	if got := boundedSanitizedEvidence("  \u200B hello \u202E  ", maxEvidenceBytes); got != "hello" {
		t.Errorf("boundedSanitizedEvidence post-sanitize trim = %q, want %q", got, "hello")
	}

	// effectivePromptTrust always returns Missing when !promptDelivered.
	for _, trust := range []attest.PromptTrust{attest.PromptTrustUnverified, attest.PromptTrustVerified, attest.PromptTrustMissing, "", "bogus"} {
		if got := effectivePromptTrust(trust, false); got != attest.PromptTrustMissing {
			t.Errorf("effectivePromptTrust(%q, false) = %q, want missing", trust, got)
		}
	}

	// promptProvenanceLine renders missing when !hasPrompt OR trust==Missing.
	if line := promptProvenanceLine(attest.PromptTrustUnverified, false); !strings.HasPrefix(line, "provenance: missing") {
		t.Errorf("promptProvenanceLine(unverified, false) = %q, want missing", line)
	}
	if line := promptProvenanceLine(attest.PromptTrustMissing, true); !strings.HasPrefix(line, "provenance: missing") {
		t.Errorf("promptProvenanceLine(missing, true) = %q, want missing", line)
	}

	// BuildPrompts never emits prompt text when trust is Missing.
	rev := advNewReviewer(t, "http://127.0.0.1:8000/v1", config.LLMAPIModeChatCompletions)
	const secret = "MISSING_TRUST_PROMPT_MUST_NOT_LEAK_77"
	_, userMsg := rev.BuildPrompts(ReviewInput{
		NAR:         advNAR("just"),
		UserPrompt:  secret,
		PromptTrust: attest.PromptTrustMissing,
	})
	if strings.Contains(userMsg, secret) {
		t.Errorf("BuildPrompts leaked prompt text under Missing trust:\n%s", userMsg)
	}
	if !strings.Contains(userMsg, "provenance: missing") || !strings.Contains(userMsg, "(none provided)") {
		t.Errorf("BuildPrompts missing expected Missing-trust framing:\n%s", userMsg)
	}
}
