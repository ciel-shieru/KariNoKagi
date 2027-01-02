package llm

// Strict LLM decision parser contract tests (ADR 0009, ADR 0017).
// Mandatory 4-key wire contract: {action, reason_code, justification, items}.

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const decisionMarkerPrompt = "SYNTHETIC_DECISION_MARKER_DO_NOT_REFLECT_5150"

const validParserItemJSON = `[{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"","risk":"r"}]`

func TestParseStrictDecisionAcceptsValidDecisions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		raw            string
		want           Action
		wantReasonCode ReasonCode
	}{
		{
			name:           "allow",
			raw:            fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"Matches user request.","items":%s}`, validParserItemJSON),
			want:           ActionAllow,
			wantReasonCode: ReasonCodeTaskCorroborated,
		},
		{
			name:           "deny",
			raw:            fmt.Sprintf(`{"action":"deny","reason_code":"unsupported_destination","justification":"Unrelated destination.","items":%s}`, validParserItemJSON),
			want:           ActionDeny,
			wantReasonCode: ReasonCodeUnsupportedDestination,
		},
		{
			name:           "ask-human",
			raw:            fmt.Sprintf(`{"action":"ask-human","reason_code":"ambiguous_task_or_evidence","justification":"Ambiguous intent.","items":%s}`, validParserItemJSON),
			want:           ActionAskHuman,
			wantReasonCode: ReasonCodeAmbiguousTaskOrEvidence,
		},
		{
			name:           "justification trimmed",
			raw:            fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"  padded reason  ","items":%s}`, validParserItemJSON),
			want:           ActionAllow,
			wantReasonCode: ReasonCodeTaskCorroborated,
		},
		{
			name:           "key order reversed",
			raw:            fmt.Sprintf(`{"items":%s,"justification":"reason","reason_code":"policy_violation","action":"deny"}`, validParserItemJSON),
			want:           ActionDeny,
			wantReasonCode: ReasonCodePolicyViolation,
		},
		{
			name:           "valid surrogate pair in justification",
			raw:            fmt.Sprintf(`{"action":"deny","reason_code":"policy_violation","justification":"emoji \ud83d\ude00 reason","items":%s}`, validParserItemJSON),
			want:           ActionDeny,
			wantReasonCode: ReasonCodePolicyViolation,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := parseStrictDecision(tc.raw)
			if err != nil {
				t.Errorf("unexpected error for valid decision: %v", err)
				return
			}
			if dec.Action != tc.want {
				t.Errorf("Action = %q, want %q", dec.Action, tc.want)
			}
			if dec.ReasonCode != tc.wantReasonCode {
				t.Errorf("ReasonCode = %q, want %q", dec.ReasonCode, tc.wantReasonCode)
			}
			if dec.Fallback {
				t.Errorf("valid decision marked Fallback")
			}
			if strings.TrimSpace(dec.Justification) == "" {
				t.Errorf("empty justification on valid decision")
			}
			if len(dec.Items) != 1 {
				t.Errorf("Items len = %d, want 1", len(dec.Items))
			}
		})
	}
}

func TestParseStrictDecisionRejectsAmbiguousAndMalformed(t *testing.T) {
	t.Parallel()

	invalidUTF8Raw := fmt.Sprintf("{\"action\":\"allow\",\"reason_code\":\"task_corroborated\",\"justification\":\"bad \xff byte\",\"items\":%s}", validParserItemJSON)

	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty payload", raw: ""},
		{name: "whitespace only", raw: "   \t "},

		// Legacy 2-key / 3-key shapes rejected fail closed (ADR 0017 C1).
		{name: "legacy two-key missing reason_code and items", raw: `{"action":"allow","justification":"j"}`},
		{name: "missing items", raw: `{"action":"allow","reason_code":"task_corroborated","justification":"j"}`},
		{name: "missing reason_code", raw: fmt.Sprintf(`{"action":"allow","justification":"j","items":%s}`, validParserItemJSON)},
		{name: "empty items array", raw: `{"action":"allow","reason_code":"task_corroborated","justification":"j","items":[]}`},
		{name: "null items", raw: `{"action":"allow","reason_code":"task_corroborated","justification":"j","items":null}`},

		// Duplicate keys.
		{name: "duplicate action keys deny then allow", raw: fmt.Sprintf(`{"action":"deny","action":"allow","reason_code":"task_corroborated","justification":"j","items":%s}`, validParserItemJSON)},
		{name: "duplicate action keys allow then deny", raw: fmt.Sprintf(`{"action":"allow","action":"deny","reason_code":"policy_violation","justification":"j","items":%s}`, validParserItemJSON)},
		{name: "duplicate justification keys", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"first","justification":"second","items":%s}`, validParserItemJSON)},
		{name: "duplicate mixed-case action keys", raw: fmt.Sprintf(`{"action":"deny","Action":"allow","reason_code":"task_corroborated","justification":"j","items":%s}`, validParserItemJSON)},

		// Case-folded keys.
		{name: "capitalized Action key", raw: fmt.Sprintf(`{"Action":"allow","reason_code":"task_corroborated","justification":"j","items":%s}`, validParserItemJSON)},
		{name: "uppercase ACTION key", raw: fmt.Sprintf(`{"ACTION":"allow","reason_code":"task_corroborated","justification":"j","items":%s}`, validParserItemJSON)},
		{name: "capitalized Justification key", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","Justification":"j","items":%s}`, validParserItemJSON)},
		{name: "uppercase JUSTIFICATION key", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","JUSTIFICATION":"j","items":%s}`, validParserItemJSON)},
		{name: "capitalized Reason_Code key", raw: fmt.Sprintf(`{"action":"allow","Reason_Code":"task_corroborated","justification":"j","items":%s}`, validParserItemJSON)},

		// Unknown / missing / wrong-shaped fields.
		{name: "unknown field", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"j","items":%s,"extra":true}`, validParserItemJSON)},
		{name: "unknown field echoing marker", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"j","items":%s,"`+decisionMarkerPrompt+`":true}`, validParserItemJSON)},
		{name: "missing justification", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","items":%s}`, validParserItemJSON)},
		{name: "missing action", raw: fmt.Sprintf(`{"reason_code":"task_corroborated","justification":"j","items":%s}`, validParserItemJSON)},
		{name: "null action", raw: fmt.Sprintf(`{"action":null,"reason_code":"task_corroborated","justification":"j","items":%s}`, validParserItemJSON)},
		{name: "null justification", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":null,"items":%s}`, validParserItemJSON)},
		{name: "action wrong type", raw: fmt.Sprintf(`{"action":42,"reason_code":"task_corroborated","justification":"j","items":%s}`, validParserItemJSON)},
		{name: "reason_code wrong type", raw: fmt.Sprintf(`{"action":"allow","reason_code":42,"justification":"j","items":%s}`, validParserItemJSON)},
		{name: "justification wrong type", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":{},"items":%s}`, validParserItemJSON)},
		{name: "empty justification string", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"","items":%s}`, validParserItemJSON)},
		{name: "whitespace-only justification", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"   ","items":%s}`, validParserItemJSON)},

		// Structural violations.
		{name: "two top-level objects", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"j","items":%s} {"action":"deny","reason_code":"policy_violation","justification":"k","items":%s}`, validParserItemJSON, validParserItemJSON)},
		{name: "trailing garbage token", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"j","items":%s} trailing`, validParserItemJSON)},
		{name: "truncated JSON", raw: `{"action":"allow","just`},
		{name: "top-level array", raw: `[{"action":"allow","justification":"j"}]`},
		{name: "top-level string", raw: `"allow"`},
		{name: "top-level number", raw: `42`},
		{name: "top-level null", raw: `null`},

		// Invalid Unicode.
		{name: "invalid UTF-8 bytes in justification", raw: invalidUTF8Raw},
		{name: "unpaired high surrogate escape", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"\ud800","items":%s}`, validParserItemJSON)},
		{name: "unpaired low surrogate escape", raw: fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"\udc00","items":%s}`, validParserItemJSON)},

		// Invalid action / reason_code values (must never reflect attacker value).
		{name: "invalid action is marker prompt", raw: fmt.Sprintf(`{"action":"%s","reason_code":"policy_violation","justification":"j","items":%s}`, decisionMarkerPrompt, validParserItemJSON)},
		{name: "invalid reason_code is marker prompt", raw: fmt.Sprintf(`{"action":"deny","reason_code":"%s","justification":"j","items":%s}`, decisionMarkerPrompt, validParserItemJSON)},
		{name: "empty action", raw: fmt.Sprintf(`{"action":"","reason_code":"policy_violation","justification":"j","items":%s}`, validParserItemJSON)},
		{name: "case-variant allow action", raw: fmt.Sprintf(`{"action":"Allow","reason_code":"task_corroborated","justification":"j","items":%s}`, validParserItemJSON)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := parseStrictDecision(tc.raw)
			if err == nil {
				t.Errorf("malformed decision accepted without error: %+v", dec)
			}
			if dec.Action == ActionAllow {
				t.Errorf("SECURITY VIOLATION: ambiguous/malformed decision decoded as allow")
			}
			if dec.Justification != "" {
				t.Errorf("SECURITY VIOLATION: rejected decision leaked justification %q", dec.Justification)
			}
			if err != nil && strings.Contains(err.Error(), decisionMarkerPrompt) {
				t.Errorf("SECURITY VIOLATION: attacker-controlled marker reflected into error string: %v", err)
			}
		})
	}
}

func TestParseStrictDecisionBounded(t *testing.T) {
	t.Parallel()

	t.Run("excessive nesting rejected without panic or hang", func(t *testing.T) {
		deep := strings.Repeat("[", 10000) + "1" + strings.Repeat("]", 10000)
		raw := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":%s,"items":%s}`, deep, validParserItemJSON)
		start := time.Now()
		dec, err := parseStrictDecision(raw)
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Fatalf("deeply nested payload took %v (unbounded)", elapsed)
		}
		if err == nil {
			t.Errorf("deeply nested wrong-typed value accepted: %+v", dec)
		}
		if dec.Action == ActionAllow {
			t.Errorf("SECURITY VIOLATION: nested payload decoded as allow")
		}
	})

	t.Run("oversized justification bounded or rejected", func(t *testing.T) {
		huge := strings.Repeat("x", 5<<20)
		raw := fmt.Sprintf(`{"action":"deny","reason_code":"policy_violation","justification":"%s","items":%s}`, huge, validParserItemJSON)
		start := time.Now()
		dec, err := parseStrictDecision(raw)
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Fatalf("oversized payload took %v (unbounded)", elapsed)
		}
		if err != nil {
			return
		}
		if got := len([]rune(dec.Justification)); got > 2000 {
			t.Errorf("oversized justification not bounded: %d runes, want <= 2000", got)
		}
		if dec.Action != ActionDeny {
			t.Errorf("action changed on oversized justification: %q", dec.Action)
		}
	})
}

func TestParseStrictDecisionJustificationSanitization(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("y", 2500) + "\u202E" + strings.Repeat("z", 100)
	raw := fmt.Sprintf(`{"action":"allow","reason_code":"task_corroborated","justification":"%s","items":%s}`, long, validParserItemJSON)
	dec, err := parseStrictDecision(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := len([]rune(dec.Justification)); got != 2000 {
		t.Errorf("justification runes = %d, want 2000 (bounded)", got)
	}
	if strings.Contains(dec.Justification, "\u202E") {
		t.Errorf("bidi override survived sanitization")
	}
}
