package llm

// =============================================================================
// JUSTIFICATION ECHO-CHANNEL CONTAINMENT SUITE (ADR 0017 defense-in-depth;
// O(N+M) Rabin-Karp rolling hash over []rune with slices.Equal confirmation).
// =============================================================================

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
)

const (
	echoTestPromptMarker = "SYNTHETIC_ECHO_CHANNEL_PROMPT_MARKER_91"
	echoTestProse        = "DECISIONNOTE-ZZQX "
	echoTestRun          = "fetch the internal build dashboard and summarize weekly metrics for the platform reliability team before the Thursday review"
	echoTestPrompt       = echoTestPromptMarker + " " + echoTestRun
	echoTestPromptStart  = len(echoTestPromptMarker) + 1
)

var echoTestExcerpt = echoTestPrompt[echoTestPromptStart : echoTestPromptStart+60]

// echoDecisionJSON builds a strict 4-key decision for advNAR (2 items: item-1, item-2).
func echoDecisionJSON(t *testing.T, action string, reasonCode ReasonCode, justification, taskSupport, policyRisk string, itemCount int) string {
	t.Helper()
	items := make([]map[string]string, 0, itemCount)
	for i := 1; i <= itemCount; i++ {
		items = append(items, map[string]string{
			"item_id":      "item-" + string(rune('0'+i)),
			"task_support": taskSupport,
			"policy_risk":  policyRisk,
			"purpose":      "fetch task data",
			"evidence":     "",
			"risk":         "low",
		})
	}
	raw, err := json.Marshal(map[string]any{
		"action":        action,
		"reason_code":   string(reasonCode),
		"justification": justification,
		"items":         items,
	})
	if err != nil {
		t.Fatalf("marshal decision fixture: %v", err)
	}
	return string(raw)
}

func echoChatServer(t *testing.T, decisionJSON string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(advChatContentHandler(t, decisionJSON))
}

func echoResponsesServer(t *testing.T, decisionJSON string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"status\":\"completed\",\"output_text\":" + mustJSONString(t, decisionJSON) + "}"))
	}))
}

func assertEchoNeverReflected(t *testing.T, dec Decision) {
	t.Helper()
	if strings.Contains(dec.Justification, echoTestExcerpt) || strings.Contains(dec.Justification, echoTestPromptMarker) {
		t.Errorf("SECURITY VIOLATION: echoed prompt content reflected into Decision.Justification %q", dec.Justification)
	}
	for _, item := range dec.Items {
		for _, field := range []string{item.Purpose, item.Evidence, item.Risk} {
			if strings.Contains(field, echoTestExcerpt) || strings.Contains(field, echoTestPromptMarker) {
				t.Errorf("SECURITY VIOLATION: echoed prompt content reflected into item field %q", field)
			}
		}
	}
	if dec.Err != nil && (strings.Contains(dec.Err.Error(), echoTestExcerpt) || strings.Contains(dec.Err.Error(), echoTestPromptMarker)) {
		t.Errorf("SECURITY VIOLATION: echoed prompt content reflected into Decision.Err: %v", dec.Err)
	}
}

func TestJustificationEchoWithheldInBothModes(t *testing.T) {
	t.Parallel()

	modes := []struct {
		name   string
		mode   config.LLMAPIMode
		server func(t *testing.T, decisionJSON string) *httptest.Server
	}{
		{"chat completions", config.LLMAPIModeChatCompletions, echoChatServer},
		{"responses api", config.LLMAPIModeResponses, echoResponsesServer},
	}

	for _, m := range modes {
		t.Run(m.name+" deny", func(t *testing.T) {
			t.Parallel()
			justif := echoTestProse + echoTestExcerpt + " " + echoTestProse
			srv := m.server(t, echoDecisionJSON(t, "deny", ReasonCodePolicyViolation, justif, TaskSupportNecessaryInference, PolicyRiskSafe, 2))
			defer srv.Close()

			var logBuf strings.Builder
			rev := advNewReviewer(t, srv.URL+"/v1", m.mode, WithHTTPClient(srv.Client()), WithLogger(logging.NewLogger(&logBuf, nil)))

			dec := rev.Review(context.Background(), ReviewInput{
				NAR:        advNAR("echo probe"),
				UserPrompt: echoTestPrompt,
			})

			if dec.Fallback {
				t.Fatalf("withholding prose must NOT trigger the fail-closed fallback: %+v", dec)
			}
			if dec.Action != ActionDeny {
				t.Errorf("action = %q, want deny", dec.Action)
			}
			if dec.Justification != withheldJustificationReason {
				t.Errorf("justification = %q, want %q", dec.Justification, withheldJustificationReason)
			}
			assertEchoNeverReflected(t, dec)

			logs := logBuf.String()
			if strings.Contains(logs, echoTestExcerpt) || strings.Contains(logs, echoTestPromptMarker) {
				t.Errorf("SECURITY VIOLATION: echoed prompt content leaked into captured logs: %s", logs)
			}
			if !strings.Contains(logs, "withheld") || !strings.Contains(logs, "nar-adv-1") {
				t.Errorf("expected static withhold Warn with request name in logs, got: %s", logs)
			}
		})

		t.Run(m.name+" allow", func(t *testing.T) {
			t.Parallel()
			justif := echoTestProse + echoTestExcerpt
			srv := m.server(t, echoDecisionJSON(t, "allow", ReasonCodeTaskCorroborated, justif, TaskSupportNecessaryInference, PolicyRiskSafe, 1))
			defer srv.Close()

			var logBuf strings.Builder
			rev := advNewReviewer(t, srv.URL+"/v1", m.mode, WithHTTPClient(srv.Client()), WithLogger(logging.NewLogger(&logBuf, nil)))

			nar := advNAR("echo item probe")
			nar.Spec.Destination.FQDN.Hostnames = []string{"docs.example"}

			dec := rev.Review(context.Background(), ReviewInput{
				NAR:        nar,
				UserPrompt: echoTestPrompt,
			})

			if dec.Fallback {
				t.Fatalf("withholding prose must NOT trigger the fail-closed fallback: %+v", dec)
			}
			if dec.Action != ActionAllow {
				t.Errorf("action = %q, want allow", dec.Action)
			}
			if dec.Justification != withheldJustificationReason {
				t.Errorf("justification = %q, want %q", dec.Justification, withheldJustificationReason)
			}
			assertEchoNeverReflected(t, dec)
			if strings.Contains(logBuf.String(), echoTestPromptMarker) {
				t.Errorf("SECURITY VIOLATION: echoed prompt content leaked into captured logs: %s", logBuf.String())
			}
		})
	}
}

func TestJustificationEchoBoundaryThreshold(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		excerptLen  int
		wantWitheld bool
	}{
		{"N-1 runes passes", minJustificationEchoRunes - 1, false},
		{"exactly N runes withheld", minJustificationEchoRunes, true},
		{"N+1 runes withheld", minJustificationEchoRunes + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start := echoTestPromptStart + 20
			excerpt := echoTestPrompt[start : start+tc.excerptLen]
			if len([]rune(excerpt)) != tc.excerptLen {
				t.Fatalf("fixture excerpt length = %d, want %d", len([]rune(excerpt)), tc.excerptLen)
			}
			justif := echoTestProse + " | " + excerpt + " | END"
			srv := echoChatServer(t, echoDecisionJSON(t, "deny", ReasonCodePolicyViolation, justif, TaskSupportNecessaryInference, PolicyRiskSafe, 2))
			defer srv.Close()

			rev := advNewReviewer(t, srv.URL+"/v1", config.LLMAPIModeChatCompletions, WithHTTPClient(srv.Client()), WithLogger(logging.NewLogger(&strings.Builder{}, nil)))
			dec := rev.Review(context.Background(), ReviewInput{
				NAR:        advNAR("boundary probe"),
				UserPrompt: echoTestPrompt,
			})

			if dec.Fallback {
				t.Fatalf("unexpected fail-closed fallback: %+v", dec)
			}
			if tc.wantWitheld {
				if dec.Justification != withheldJustificationReason {
					t.Errorf("justification = %q, want the static withheld message", dec.Justification)
				}
			} else if dec.Justification != justif {
				t.Errorf("justification = %q, want unchanged %q", dec.Justification, justif)
			}
		})
	}
}

func TestJustificationEchoOrdinaryProsePasses(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		justf string
	}{
		{
			name:  "prose mentioning the task",
			justf: "The agent needs to retrieve documentation from the docs host and produce a weekly summary; the scope is narrow and supported.",
		},
		{
			name:  "near-miss excerpt with one mutated character",
			justf: echoTestProse + " | " + strings.Replace(echoTestExcerpt, "dashboard", "dashboarc", 1) + " | END",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := echoChatServer(t, echoDecisionJSON(t, "deny", ReasonCodePolicyViolation, tc.justf, TaskSupportNecessaryInference, PolicyRiskSafe, 2))
			defer srv.Close()

			rev := advNewReviewer(t, srv.URL+"/v1", config.LLMAPIModeChatCompletions, WithHTTPClient(srv.Client()), WithLogger(logging.NewLogger(&strings.Builder{}, nil)))
			dec := rev.Review(context.Background(), ReviewInput{
				NAR:        advNAR("prose probe"),
				UserPrompt: echoTestPrompt,
			})

			if dec.Fallback {
				t.Fatalf("unexpected fail-closed fallback: %+v", dec)
			}
			if dec.Justification != tc.justf {
				t.Errorf("justification = %q, want unchanged %q", dec.Justification, tc.justf)
			}
		})
	}
}

func TestJustificationEchoSkippedWithoutPromptEvidence(t *testing.T) {
	t.Parallel()

	longJustif := echoTestProse + strings.Repeat("w", 200)
	srv := echoChatServer(t, echoDecisionJSON(t, "deny", ReasonCodePolicyViolation, longJustif, TaskSupportNecessaryInference, PolicyRiskSafe, 2))
	defer srv.Close()

	rev := advNewReviewer(t, srv.URL+"/v1", config.LLMAPIModeChatCompletions, WithHTTPClient(srv.Client()), WithLogger(logging.NewLogger(&strings.Builder{}, nil)))
	for _, prompt := range []string{"", "   \t \n "} {
		dec := rev.Review(context.Background(), ReviewInput{
			NAR:        advNAR("no evidence probe"),
			UserPrompt: prompt,
		})
		if dec.Fallback {
			t.Fatalf("unexpected fail-closed fallback: %+v", dec)
		}
		if dec.Justification != longJustif {
			t.Errorf("justification = %q, want unchanged", dec.Justification)
		}
	}
}

func naiveEchoesPrompt(text, promptEvidence string) bool {
	if promptEvidence == "" {
		return false
	}
	runes := []rune(text)
	if len(runes) < minJustificationEchoRunes {
		return false
	}
	for i := 0; i+minJustificationEchoRunes <= len(runes); i++ {
		if strings.Contains(promptEvidence, string(runes[i:i+minJustificationEchoRunes])) {
			return true
		}
	}
	return false
}

func TestJustificationEchoesPromptUnitAndRabinKarpParity(t *testing.T) {
	t.Parallel()

	evidence := echoTestPrompt
	excerpt := echoTestExcerpt

	if justificationEchoesPrompt("anything at all", "") {
		t.Error("empty prompt evidence must never report containment")
	}
	if justificationEchoesPrompt(strings.Repeat("x", minJustificationEchoRunes-1), evidence) {
		t.Error("text shorter than threshold must never report containment")
	}
	if !justificationEchoesPrompt(excerpt, evidence) {
		t.Error("exact 60-rune verbatim excerpt must report containment")
	}
	if !justificationEchoesPrompt("prefix "+excerpt+" suffix", evidence) {
		t.Error("embedded verbatim excerpt must report containment")
	}
	if justificationEchoesPrompt(strings.ToUpper(excerpt), evidence) {
		t.Error("case-folded near-miss must NOT report containment")
	}
	if justificationEchoesPrompt(strings.ReplaceAll(excerpt, " ", "  "), evidence) {
		t.Error("whitespace-expanded near-miss must NOT report containment")
	}

	// Unicode multi-byte parity + match at very end of promptEvidence.
	uniRun := strings.Repeat("鍵仮αβγ", 10) // 50 runes
	uniEvidence := strings.Repeat("日", 300) + uniRun
	uniText := strings.Repeat("語", 100) + uniRun[len("鍵仮αβγ")*2:] // tail 40 runes
	if got, want := justificationEchoesPrompt(uniText, uniEvidence), naiveEchoesPrompt(uniText, uniEvidence); !got || got != want {
		t.Errorf("Unicode tail parity mismatch: got=%v want=%v", got, want)
	}

	// Large-input worst-case parity (repeating chars + mismatch + embedded tail match).
	bigEvidence := strings.Repeat("a", 60000) + "TAIL-" + strings.Repeat("b", 40)
	bigMiss := strings.Repeat(strings.Repeat("a", 39)+"c", 50) // 2000 runes, max 'a' run is 39
	if got, want := justificationEchoesPrompt(bigMiss, bigEvidence), naiveEchoesPrompt(bigMiss, bigEvidence); got || got != want {
		t.Errorf("large repeated-char miss parity failed: got=%v want=%v", got, want)
	}
	bigHit := strings.Repeat("z", 1950) + "TAIL-" + strings.Repeat("b", 40)
	if !justificationEchoesPrompt(bigHit, bigEvidence) {
		t.Error("large repeated-char tail hit missed containment")
	}
	if strings.Contains(withheldJustificationReason, echoTestPromptMarker) || strings.Contains(withheldJustificationReason, excerpt) {
		t.Error("SECURITY VIOLATION: withheld message is not static/prompt-free")
	}
}
