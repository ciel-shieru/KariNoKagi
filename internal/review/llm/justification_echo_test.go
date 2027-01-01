package llm

// =============================================================================
// JUSTIFICATION ECHO-CHANNEL CONTAINMENT SUITE (P13 security follow-up;
// SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md section 3 "Constrained Model-Output
// Channel"; REVIEWER-CORE.md section 3.5).
//
// A compromised or prompt-injected Reviewer endpoint already holds the
// captured prompt (delivered for review); it could ECHO prompt material back
// through the sanitized <= 2000-rune decision justification, re-persisting it
// into Status.DecisionReason / Status.LLMEscalationReason (CR/etcd) and
// forwarding it to notifier channels - violating the zero-prompt-in-CRD/
// alerts invariant (AGENTS.md rule 2; PLAN section 5.8).
//
// These tests pin that the Review boundary withholds any justification
// containing a verbatim run of >= minJustificationEchoRunes runes of the exact
// delivered prompt evidence, replaces it with the STATIC withheld message (no
// prompt content reflected anywhere: Decision fields, logs, or errors), does
// NOT over-block (below-threshold excerpts and ordinary prose pass through
// unchanged), and skips the check when no prompt evidence was delivered.
//
// Synthetic markers only (watch-out 25).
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
	// echoTestPromptMarker is a SYNTHETIC distinctive marker (watch-out 25).
	echoTestPromptMarker = "SYNTHETIC_ECHO_CHANNEL_PROMPT_MARKER_91"

	// echoTestProse is distinctive surrounding text that never appears in the
	// prompt, so sliding windows mixing prose and excerpts cannot accidentally
	// match the delivered evidence.
	echoTestProse = "DECISIONNOTE-ZZQX "

	// echoTestRun is the distinctive task body appended to the marker; the
	// containment fixtures slice verbatim excerpts out of it.
	echoTestRun = "fetch the internal build dashboard and summarize weekly metrics for the platform reliability team before the Thursday review"

	// echoTestPrompt is the captured prompt delivered to the fake endpoint.
	echoTestPrompt = echoTestPromptMarker + " " + echoTestRun

	// echoTestPromptStart is the first index of the distinctive task body in
	// echoTestPrompt (immediately after the marker and its separating space).
	echoTestPromptStart = len(echoTestPromptMarker) + 1
)

// echoTestExcerpt is a 60-rune verbatim slice of the delivered evidence
// (>= minJustificationEchoRunes): the containment signature.
var echoTestExcerpt = echoTestPrompt[echoTestPromptStart : echoTestPromptStart+60]

// echoDecisionJSON builds a strict legacy two-key decision with the given
// justification.
func echoDecisionJSON(t *testing.T, justification string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"action": "deny", "justification": justification})
	if err != nil {
		t.Fatalf("marshal decision fixture: %v", err)
	}
	return string(raw)
}

// echoChatServer serves the given decision JSON through a Chat Completions
// envelope.
func echoChatServer(t *testing.T, decisionJSON string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(advChatContentHandler(t, decisionJSON))
}

// echoResponsesServer serves the given decision JSON through a Responses API
// envelope (structured output_text channel).
func echoResponsesServer(t *testing.T, decisionJSON string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"status\":\"completed\",\"output_text\":" + mustJSONString(t, decisionJSON) + "}"))
	}))
}

// assertEchoNeverReflected verifies the echoed excerpt and prompt marker never
// surface in any returned string of the decision.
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

// TestJustificationEchoWithheldInBothModes pins the core fix: a fake endpoint
// returning a justification that contains a verbatim >= 40-rune excerpt of
// the delivered prompt evidence gets that justification WITHHELD (replaced
// with the static message) in BOTH API modes and in both the legacy two-key
// and item contract shapes. The decision itself is untouched (withhold-strip,
// not deny), the echoed content is never reflected anywhere, and the logs
// carry only the static Warn (request name + api mode), never prompt content.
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
		t.Run(m.name+" legacy two-key", func(t *testing.T) {
			t.Parallel()
			justif := echoTestProse + echoTestExcerpt + " " + echoTestProse
			srv := m.server(t, echoDecisionJSON(t, justif))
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
				t.Errorf("action = %q, want deny (withhold must not change the decision)", dec.Action)
			}
			if dec.Justification != withheldJustificationReason {
				t.Errorf("justification = %q, want the static withheld message %q", dec.Justification, withheldJustificationReason)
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

		t.Run(m.name+" item contract", func(t *testing.T) {
			t.Parallel()
			// Item-mode decision whose justification echoes the prompt: the
			// containment check runs BEFORE aggregation, so the aggregated
			// outcome still carries the static withheld message while the
			// decision (allow here) is validated independently.
			itemID := "fqdn:docs.example|443|TCP"
			itemsJSON := "[{\"item_id\":\"" + itemID + "\",\"support\":\"necessary_inference\",\"purpose\":\"fetch task data\",\"evidence\":\"\",\"risk\":\"low\"}]"
			justif := echoTestProse + echoTestExcerpt
			decisionJSON := "{\"action\":\"allow\",\"justification\":" + mustJSONString(t, justif) + ",\"items\":" + itemsJSON + "}"
			srv := m.server(t, decisionJSON)
			defer srv.Close()

			var logBuf strings.Builder
			rev := advNewReviewer(t, srv.URL+"/v1", m.mode, WithHTTPClient(srv.Client()), WithLogger(logging.NewLogger(&logBuf, nil)))

			// Narrow the NAR to ONE expected item so the decision item set
			// matches exactly and aggregation reaches the allow path.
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
				t.Errorf("action = %q, want allow (withhold must not change the decision)", dec.Action)
			}
			if dec.Justification != withheldJustificationReason {
				t.Errorf("justification = %q, want the static withheld message %q", dec.Justification, withheldJustificationReason)
			}
			assertEchoNeverReflected(t, dec)
			if strings.Contains(logBuf.String(), echoTestPromptMarker) {
				t.Errorf("SECURITY VIOLATION: echoed prompt content leaked into captured logs: %s", logBuf.String())
			}
		})
	}
}

// TestJustificationEchoBoundaryThreshold pins the exact containment boundary:
// a verbatim excerpt of exactly minJustificationEchoRunes runes is withheld;
// minJustificationEchoRunes-1 runes passes through unchanged (no over-blocking
// just below the threshold).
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
			// Slice a verbatim excerpt of exactly excerptLen runes from the
			// delivered evidence (rune-aligned ASCII fixture). The excerpt
			// starts mid-word so no window bridging prose and excerpt can
			// accidentally match a space-delimited evidence boundary.
			start := echoTestPromptStart + 20
			excerpt := echoTestPrompt[start : start+tc.excerptLen]
			if len([]rune(excerpt)) != tc.excerptLen {
				t.Fatalf("fixture excerpt length = %d, want %d", len([]rune(excerpt)), tc.excerptLen)
			}
			justif := echoTestProse + " | " + excerpt + " | END"
			srv := echoChatServer(t, echoDecisionJSON(t, justif))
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
			} else {
				// Below threshold: the sanitized model justification passes
				// through unchanged (sanitizeBoundedText is identity for clean
				// ASCII text).
				if dec.Justification != justif {
					t.Errorf("justification = %q, want it unchanged %q (no over-blocking)", dec.Justification, justif)
				}
			}
		})
	}
}

// TestJustificationEchoOrdinaryProsePasses pins the no-over-blocking contract:
// ordinary prose that merely MENTIONS the task (sharing only short fragments
// with the prompt) and a near-miss excerpt with one mutated character pass
// through unchanged - containment requires a verbatim run of >= N runes.
func TestJustificationEchoOrdinaryProsePasses(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		justf string
	}{
		{
			// Ordinary prose that merely MENTIONS the task: it shares only
			// short fragments (all < minJustificationEchoRunes runes) with the
			// delivered prompt, so it must pass through unchanged.
			name:  "prose mentioning the task",
			justf: "The agent needs to retrieve documentation from the docs host and produce a weekly summary; the scope is narrow and supported.",
		},
		{
			// Near-miss excerpt: a verbatim slice of the delivered evidence
			// with ONE character mutated mid-excerpt, so the longest verbatim
			// run drops below the threshold on both sides of the mutation.
			name:  "near-miss excerpt with one mutated character",
			justf: echoTestProse + " | " + strings.Replace(echoTestExcerpt, "dashboard", "dashboarc", 1) + " | END",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := echoChatServer(t, echoDecisionJSON(t, tc.justf))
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
				t.Errorf("justification = %q, want it unchanged %q (ordinary prose must not be withheld)", dec.Justification, tc.justf)
			}
		})
	}
}

// TestJustificationEchoSkippedWithoutPromptEvidence pins the documented skip:
// when NO prompt evidence was delivered (Missing trust / empty prompt) there
// is nothing to contain against, so even a long justification passes through
// unchanged.
func TestJustificationEchoSkippedWithoutPromptEvidence(t *testing.T) {
	t.Parallel()

	longJustif := echoTestProse + strings.Repeat("w", 200)
	srv := echoChatServer(t, echoDecisionJSON(t, longJustif))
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
			t.Errorf("justification = %q, want it unchanged (no prompt evidence delivered: nothing to contain against)", dec.Justification)
		}
	}
}

// TestJustificationEchoesPromptUnit pins the containment primitive directly:
// empty evidence never contains; short text never contains; exact-window
// matching is complete for runs of >= N runes; matching is verbatim (no case
// folding, no whitespace collapsing).
func TestJustificationEchoesPromptUnit(t *testing.T) {
	t.Parallel()

	evidence := echoTestPrompt
	excerpt := echoTestExcerpt

	if justificationEchoesPrompt("anything at all", "") {
		t.Error("empty prompt evidence must never report containment (nothing to contain against)")
	}
	if justificationEchoesPrompt(strings.Repeat("x", minJustificationEchoRunes-1), evidence) {
		t.Error("text shorter than the threshold must never report containment")
	}
	if !justificationEchoesPrompt(excerpt, evidence) {
		t.Error("exact 60-rune verbatim excerpt must report containment")
	}
	if !justificationEchoesPrompt("prefix "+excerpt+" suffix", evidence) {
		t.Error("embedded verbatim excerpt must report containment")
	}
	if justificationEchoesPrompt(strings.ToUpper(excerpt), evidence) {
		t.Error("case-folded near-miss must NOT report containment (verbatim matching only)")
	}
	if justificationEchoesPrompt(strings.ReplaceAll(excerpt, " ", "  "), evidence) {
		t.Error("whitespace-collapsed near-miss must NOT report containment (verbatim matching only)")
	}
	// The withheld replacement message itself is static and carries no prompt
	// content.
	if strings.Contains(withheldJustificationReason, echoTestPromptMarker) || strings.Contains(withheldJustificationReason, excerpt) {
		t.Error("SECURITY VIOLATION: withheld message is not static/prompt-free")
	}
	// Sanity: the fixture excerpt really is a verbatim slice of the delivered
	// evidence (the exact string the Review boundary compares against).
	if !strings.Contains(evidence, excerpt) {
		t.Fatal("test fixture broken: excerpt not contained in evidence")
	}
}
