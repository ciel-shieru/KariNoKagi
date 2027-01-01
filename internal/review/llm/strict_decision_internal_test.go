package llm

// PLAN.md Section 3.4 (Stage B) — strict LLM decision parser contract tests.
// Internal test file: parseStrictDecision is unexported. These tests compile
// against the CURRENT parser. Cases marked [INTENDED-FAILURE] encode strictness
// the current encoding/json.Decoder boundary lacks (duplicate exact keys,
// case-folded keys, invalid UTF-8 / unpaired surrogates); they MUST fail until
// Phase P2 replaces the parser. [REGRESSION] cases pass today and must keep
// passing. Security invariant under test: no malformed, ambiguous, or partially
// decoded response can ever become allow, and attacker-controlled field names/
// values are never reflected into returned errors.

import (
	"strings"
	"testing"
	"time"
)

const decisionMarkerPrompt = "SYNTHETIC_DECISION_MARKER_DO_NOT_REFLECT_5150"

// TestParseStrictDecisionAcceptsValidDecisions — [REGRESSION]: valid allow,
// deny and ask-human objects are accepted with trimmed justification.
func TestParseStrictDecisionAcceptsValidDecisions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, raw string
		want      Action
	}{
		{name: "allow", raw: `{"action":"allow","justification":"Matches user request."}`, want: ActionAllow},
		{name: "deny", raw: `{"action":"deny","justification":"Unrelated destination."}`, want: ActionDeny},
		{name: "ask-human", raw: `{"action":"ask-human","justification":"Ambiguous intent."}`, want: ActionAskHuman},
		{name: "justification trimmed", raw: `{"action":"allow","justification":"  padded reason  "}`, want: ActionAllow},
		{name: "key order reversed", raw: `{"justification":"reason","action":"deny"}`, want: ActionDeny},
		{name: "valid surrogate pair in justification", raw: `{"action":"deny","justification":"emoji \ud83d\ude00 reason"}`, want: ActionDeny},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := parseStrictDecision(tc.raw)
			if err != nil {
				t.Errorf("[REGRESSION] unexpected error for valid decision: %v", err)
				return
			}
			if dec.Action != tc.want {
				t.Errorf("[REGRESSION] Action = %q, want %q", dec.Action, tc.want)
			}
			if dec.Fallback {
				t.Errorf("[REGRESSION] valid decision marked Fallback")
			}
			if strings.TrimSpace(dec.Justification) == "" {
				t.Errorf("[REGRESSION] empty justification on valid decision")
			}
		})
	}
}

// TestParseStrictDecisionRejectsAmbiguousAndMalformed — table of inputs that
// MUST be rejected. Each case asserts (a) an error is returned and (b) the
// returned Decision is the zero value, so no partially decoded decision — and
// in particular never allow — can leak out.
func TestParseStrictDecisionRejectsAmbiguousAndMalformed(t *testing.T) {
	t.Parallel()

	// A real invalid UTF-8 byte (0xff) inside a JSON string literal; encoding/json
	// may silently substitute U+FFFD instead of rejecting.
	invalidUTF8Raw := "{\"action\":\"allow\",\"justification\":\"bad \xff byte\"}"

	cases := []struct {
		name            string
		raw             string
		intendedFailure bool // true => expected to FAIL against the current parser
	}{
		{name: "empty payload", raw: ""},
		{name: "whitespace only", raw: "   \t "},

		// Duplicate exact keys: encoding/json accepts last-wins ambiguity.
		{name: "duplicate action keys deny then allow", raw: `{"action":"deny","action":"allow","justification":"j"}`, intendedFailure: true},
		{name: "duplicate action keys allow then deny", raw: `{"action":"allow","action":"deny","justification":"j"}`, intendedFailure: true},
		{name: "duplicate justification keys", raw: `{"action":"allow","justification":"first","justification":"second"}`, intendedFailure: true},
		{name: "duplicate mixed-case action keys", raw: `{"action":"deny","Action":"allow","justification":"j"}`, intendedFailure: true},

		// Case-folded keys: encoding/json folds onto the struct field.
		{name: "capitalized Action key", raw: `{"Action":"allow","justification":"j"}`, intendedFailure: true},
		{name: "uppercase ACTION key", raw: `{"ACTION":"allow","justification":"j"}`, intendedFailure: true},
		{name: "capitalized Justification key", raw: `{"action":"allow","Justification":"j"}`, intendedFailure: true},
		{name: "uppercase JUSTIFICATION key", raw: `{"action":"allow","JUSTIFICATION":"j"}`, intendedFailure: true},

		// Unknown / missing / wrong-shaped fields.
		{name: "unknown field", raw: `{"action":"allow","justification":"j","extra":true}`},
		{name: "unknown field echoing marker", raw: `{"action":"allow","justification":"j","` + decisionMarkerPrompt + `":true}`},
		{name: "missing justification", raw: `{"action":"allow"}`},
		{name: "missing action", raw: `{"justification":"j"}`},
		{name: "null action", raw: `{"action":null,"justification":"j"}`},
		{name: "null justification", raw: `{"action":"allow","justification":null}`},
		{name: "action wrong type", raw: `{"action":42,"justification":"j"}`},
		{name: "justification wrong type", raw: `{"action":"allow","justification":{}}`},
		{name: "empty justification string", raw: `{"action":"allow","justification":""}`},
		{name: "whitespace-only justification", raw: `{"action":"allow","justification":"   "}`},

		// Structural violations.
		{name: "two top-level objects", raw: `{"action":"allow","justification":"j"} {"action":"deny","justification":"k"}`},
		{name: "trailing garbage token", raw: `{"action":"allow","justification":"j"} trailing`},
		{name: "truncated JSON", raw: `{"action":"allow","just`},
		{name: "top-level array", raw: `[{"action":"allow","justification":"j"}]`},
		{name: "top-level string", raw: `"allow"`},
		{name: "top-level number", raw: `42`},
		{name: "top-level null", raw: `null`},

		// Invalid Unicode: encoding/json silently substitutes U+FFFD instead of
		// rejecting, so ambiguous byte sequences decode into "valid" strings.
		{name: "invalid UTF-8 bytes in justification", raw: invalidUTF8Raw, intendedFailure: true},
		{name: "unpaired high surrogate escape", raw: `{"action":"allow","justification":"\ud800"}`, intendedFailure: true},
		{name: "unpaired low surrogate escape", raw: `{"action":"allow","justification":"\udc00"}`, intendedFailure: true},

		// Invalid action values (must never reflect the attacker-controlled value).
		{name: "invalid action is marker prompt", raw: `{"action":"` + decisionMarkerPrompt + `","justification":"j"}`},
		{name: "empty action", raw: `{"action":"","justification":"j"}`},
		{name: "case-variant allow action", raw: `{"action":"Allow","justification":"j"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := parseStrictDecision(tc.raw)
			if err == nil {
				if tc.intendedFailure {
					t.Errorf("[INTENDED-FAILURE] ambiguous/malformed decision accepted: %+v", dec)
				} else {
					t.Errorf("malformed decision accepted without error: %+v", dec)
				}
			}
			// SECURITY: even when rejection is expected to be missing today, a
			// zero Decision is the only safe parse outcome; allow must never leak.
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

// TestParseStrictDecisionBounded — excessive nesting and oversized structured
// output must be handled within bounded memory/time. [REGRESSION] for the
// current policy: wrong-typed deep values are rejected, oversized
// justifications are bounded (sanitized/truncated to <= 2000 runes) rather
// than reflected or buffered without limit.
func TestParseStrictDecisionBounded(t *testing.T) {
	t.Parallel()

	t.Run("excessive nesting rejected without panic or hang", func(t *testing.T) {
		deep := strings.Repeat("[", 10000) + "1" + strings.Repeat("]", 10000)
		raw := `{"action":"allow","justification":` + deep + `}`
		start := time.Now()
		dec, err := parseStrictDecision(raw)
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Fatalf("deeply nested payload took %v (unbounded)", elapsed)
		}
		if err == nil {
			t.Errorf("[REGRESSION] deeply nested wrong-typed value accepted: %+v", dec)
		}
		if dec.Action == ActionAllow {
			t.Errorf("SECURITY VIOLATION: nested payload decoded as allow")
		}
	})

	t.Run("oversized justification bounded", func(t *testing.T) {
		huge := strings.Repeat("x", 5<<20) // 5 MiB, beyond any sane response cap
		raw := `{"action":"deny","justification":"` + huge + `"}`
		start := time.Now()
		dec, err := parseStrictDecision(raw)
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Fatalf("oversized payload took %v (unbounded)", elapsed)
		}
		if err != nil {
			// Rejection is also acceptable; bounding is the requirement.
			return
		}
		if got := len([]rune(dec.Justification)); got > 2000 {
			t.Errorf("[REGRESSION] oversized justification not bounded: %d runes, want <= 2000", got)
		}
		if dec.Action != ActionDeny {
			t.Errorf("[REGRESSION] action changed on oversized justification: %q", dec.Action)
		}
	})
}

// TestParseStrictDecisionJustificationSanitization — [REGRESSION]: control and
// Cf characters are stripped and the result stays within the 2000-rune bound.
func TestParseStrictDecisionJustificationSanitization(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("y", 2500) + "\u202E" + strings.Repeat("z", 100)
	raw := `{"action":"allow","justification":"` + long + `"}`
	dec, err := parseStrictDecision(raw)
	if err != nil {
		t.Fatalf("[REGRESSION] unexpected error: %v", err)
	}
	if got := len([]rune(dec.Justification)); got != 2000 {
		t.Errorf("[REGRESSION] justification runes = %d, want 2000 (bounded)", got)
	}
	if strings.Contains(dec.Justification, "\u202E") {
		t.Errorf("[REGRESSION] bidi override survived sanitization")
	}
}
