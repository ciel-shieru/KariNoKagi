package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/llm"
)

func TestPhase3WireManagerLogsReviewerVersions(t *testing.T) {
	t.Parallel()

	certDir := writeTestCertBundle(t)
	cfg := validTestConfig(t, certDir)
	cfg.ReviewMode = config.ReviewModeLLM
	cfg.LLMBaseURL = "https://llm.internal/v1"
	cfg.LLMModel = "gpt-5-mini"
	cfg.LLMAPIKey = logging.NewSecret("sk-phase3-log-secret-999")

	var buf bytes.Buffer
	logger := logging.NewLogger(&buf, slog.LevelInfo)
	mgr := newFakeManager(t)
	if err := WireManager(t.Context(), cfg, logger, mgr); err != nil {
		t.Fatalf("WireManager: %v", err)
	}

	out := buf.String()
	if strings.Contains(out, "sk-phase3-log-secret-999") {
		t.Fatalf("LLM_API_KEY leaked into startup logs:\n%s", out)
	}
	var found bool
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec["msg"] == "initialized LLM auto-reviewer" {
			found = true
			if rec["reviewer_prompt_version"] != llm.ReviewerPromptVersion {
				t.Errorf("reviewer_prompt_version = %v, want %q", rec["reviewer_prompt_version"], llm.ReviewerPromptVersion)
			}
			if rec["reviewer_schema_version"] != llm.ReviewerSchemaVersion {
				t.Errorf("reviewer_schema_version = %v, want %q", rec["reviewer_schema_version"], llm.ReviewerSchemaVersion)
			}
			if rec["prompt_trust_min_for_auto_allow"] != string(config.PromptTrustMinUnverified) {
				t.Errorf("prompt_trust_min_for_auto_allow = %v, want %q", rec["prompt_trust_min_for_auto_allow"], config.PromptTrustMinUnverified)
			}
		}
	}
	if !found {
		t.Fatalf("did not find 'initialized LLM auto-reviewer' log record in:\n%s", out)
	}
}
