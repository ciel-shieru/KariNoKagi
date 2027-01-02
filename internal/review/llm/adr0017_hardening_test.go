package llm

// =============================================================================
// ADR 0017 targeted hardening suite:
//   - C1: JSON-object fallback cannot omit items
//   - H1: 253-char RFC 1123 FQDN end-to-end Review + empty expected items deny
//   - H3: Closed reason_code (8 model allowed, 8 server-only rejected,
//         StaticReasonForCode total & non-reflecting), Decision/ItemAssessment
//         LogValue/String/GoString redaction
//   - Rec #1: HTTP request body sent to LLM never contains Spec.Justification
//   - H5: Strict Chat Completions & Responses API envelope rejections
// =============================================================================

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
)

func TestADR0017_ClosedReasonCodesAndRedaction(t *testing.T) {
	t.Parallel()

	wireCodes := []ReasonCode{
		ReasonCodeTaskCorroborated,
		ReasonCodeUnsupportedDestination,
		ReasonCodeExfiltrationOrSecretRisk,
		ReasonCodeOverbroadScope,
		ReasonCodePolicyViolation,
		ReasonCodePromptInjectionSuspected,
		ReasonCodeAmbiguousTaskOrEvidence,
		ReasonCodeOperatorPolicyRequiresHuman,
	}
	for _, code := range wireCodes {
		raw := fmt.Sprintf(`{"action":"deny","reason_code":%q,"justification":"j","items":[{"item_id":"item-1","task_support":"unsupported","policy_risk":"prohibited","purpose":"p","evidence":"","risk":"r"}]}`, code)
		dec, err := parseStrictDecision(raw)
		if err != nil {
			t.Errorf("valid wire reason_code %q rejected: %v", code, err)
		}
		if dec.ReasonCode != code {
			t.Errorf("ReasonCode = %q, want %q", dec.ReasonCode, code)
		}
		if s := StaticReasonForCode(code); s == "" || s == StaticReasonForCode("nonexistent-code-sentinel") {
			t.Errorf("StaticReasonForCode(%q) fell back to default unrecognized string", code)
		}
	}

	serverOnlyCodes := []ReasonCode{
		ReasonCodeItemsCapExceeded,
		ReasonCodeItemSetMismatch,
		ReasonCodeMissingEvidenceClaim,
		ReasonCodeMissingPromptProvenance,
		ReasonCodePromptTrustInsufficient,
		ReasonCodeReviewerError,
		ReasonCodeReviewerErrorEscalated,
		ReasonCodeInvalidDecision,
	}
	for _, code := range serverOnlyCodes {
		raw := fmt.Sprintf(`{"action":"deny","reason_code":%q,"justification":"j","items":[{"item_id":"item-1","task_support":"unsupported","policy_risk":"prohibited","purpose":"p","evidence":"","risk":"r"}]}`, code)
		if _, err := parseStrictDecision(raw); err == nil {
			t.Errorf("SECURITY VIOLATION: server-only reason_code %q accepted on the wire", code)
		}
		if s := StaticReasonForCode(code); s == "" || (code != ReasonCodeInvalidDecision && s == StaticReasonForCode("nonexistent-code-sentinel")) {
			t.Errorf("StaticReasonForCode(%q) missing dedicated static message: %q", code, s)
		}
	}

	const sentinel = "SECRET_UNRECOGNIZED_CODE_999"
	if got := StaticReasonForCode(ReasonCode(sentinel)); strings.Contains(got, sentinel) {
		t.Errorf("StaticReasonForCode echoed unknown code: %q", got)
	}

	// Value-receiver redaction on Decision and ItemAssessment.
	const (
		justSecret = "SECRET_DECISION_JUSTIF_123"
		purpSecret = "SECRET_ITEM_PURPOSE_456"
		evidSecret = "SECRET_ITEM_EVIDENCE_789"
		riskSecret = "SECRET_ITEM_RISK_012"
	)
	item := ItemAssessment{
		ItemID:      "item-1",
		TaskSupport: TaskSupportExplicit,
		PolicyRisk:  PolicyRiskSafe,
		Purpose:     purpSecret,
		Evidence:    evidSecret,
		Risk:        riskSecret,
	}
	dec := Decision{
		Action:        ActionAllow,
		ReasonCode:    ReasonCodeTaskCorroborated,
		Justification: justSecret,
		Items:         []ItemAssessment{item},
	}

	var logBuf bytes.Buffer
	logger := logging.NewLogger(&logBuf, slog.LevelInfo)
	logger.Info("redaction check", slog.Any("decision", dec), slog.Any("item", item))

	formatted := strings.Join([]string{
		logBuf.String(),
		dec.String(),
		fmt.Sprintf("%v", dec),
		fmt.Sprintf("%+v", dec),
		fmt.Sprintf("%#v", dec),
		item.String(),
		fmt.Sprintf("%v", item),
		fmt.Sprintf("%+v", item),
		fmt.Sprintf("%#v", item),
	}, "\n")
	for _, secret := range []string{justSecret, purpSecret, evidSecret, riskSecret} {
		if strings.Contains(formatted, secret) {
			t.Errorf("SECURITY VIOLATION: secret %q leaked via LogValue/String/GoString:\n%s", secret, formatted)
		}
	}
}

func TestADR0017_Long253CharFQDNAndEmptyExpectedDeny(t *testing.T) {
	t.Parallel()

	// Build a valid 253-character RFC 1123 hostname (63.63.63.61 = 253 bytes).
	longHost := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if len(longHost) != 253 {
		t.Fatalf("fixture hostname len = %d, want 253", len(longHost))
	}

	nar := itemTestNAR(
		v1alpha1.DestinationSpec{FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{longHost}}},
		[]v1alpha1.PortSpec{{Port: 65535, Protocol: v1alpha1.ProtocolTCP}},
	)
	expected := BuildExpectedItems(nar)
	if len(expected) != 1 || expected[0].ID != "item-1" {
		t.Fatalf("unexpected items for 253-char FQDN: %+v", expected)
	}
	if !strings.Contains(expected[0].Description, longHost) {
		t.Fatalf("expected full 253-char hostname in description, got %q", expected[0].Description)
	}

	srv := httptest.NewServer(advChatContentHandler(t, `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"safe","purpose":"long fqdn","evidence":"","risk":"low"}]}`))
	defer srv.Close()

	rev := advNewReviewer(t, srv.URL+"/v1", config.LLMAPIModeChatCompletions, WithHTTPClient(srv.Client()))
	dec := rev.Review(context.Background(), ReviewInput{NAR: nar, UserPrompt: "connect to long host"})
	if dec.Fallback || dec.Action != ActionAllow {
		t.Fatalf("253-char FQDN failed unexpectedly: %+v (err=%v)", dec, dec.Err)
	}

	// Empty expected items MUST deny deterministically BEFORE calling the LLM.
	calls := 0
	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		http.Error(w, "should never be called", http.StatusInternalServerError)
	}))
	defer emptySrv.Close()
	emptyRev := advNewReviewer(t, emptySrv.URL+"/v1", config.LLMAPIModeChatCompletions, WithHTTPClient(emptySrv.Client()))
	emptyNAR := itemTestNAR(v1alpha1.DestinationSpec{}, nil)
	emptyDec := emptyRev.Review(context.Background(), ReviewInput{NAR: emptyNAR, UserPrompt: "p"})
	if emptyDec.Action != ActionDeny || emptyDec.ReasonCode != ReasonCodeItemSetMismatch || emptyDec.Fallback {
		t.Fatalf("empty expected NAR got %+v, want deterministic deny item_set_mismatch", emptyDec)
	}
	if calls != 0 {
		t.Fatalf("endpoint called %d times for empty expected NAR, want 0", calls)
	}
}

func TestADR0017_JSONObjectFallbackCannotOmitItemsAndJustificationQuarantinedOnWire(t *testing.T) {
	t.Parallel()

	const justifMarker = "WIRE_QUARANTINE_JUSTIF_SECRET_551"
	var capturedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		capturedBody = string(raw)
		// Return legacy 2-key JSON without items or reason_code under json_object fallback.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"action":"allow","justification":"bypass attempt"}`,
					},
				},
			},
		})
	}))
	defer srv.Close()

	cfg := advCfg(srv.URL+"/v1", config.LLMAPIModeChatCompletions)
	cfg.LLMJSONObjectFallback = true
	rev, err := NewReviewer(cfg, WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}
	dec := rev.Review(context.Background(), ReviewInput{
		NAR:        advNAR(justifMarker),
		UserPrompt: "fetch docs.example",
	})
	if !dec.Fallback || dec.Action == ActionAllow {
		t.Fatalf("SECURITY VIOLATION: json_object fallback allowed legacy 2-key payload: %+v", dec)
	}
	if strings.Contains(capturedBody, justifMarker) || strings.Contains(capturedBody, "untrusted_agent_justification") {
		t.Fatalf("SECURITY VIOLATION: Spec.Justification sent on the wire to LLM endpoint")
	}
}

func TestADR0017_StrictOpenAIEnvelopes(t *testing.T) {
	t.Parallel()

	validJSON := `{"action":"allow","reason_code":"task_corroborated","justification":"ok","items":[{"item_id":"item-1","task_support":"necessary_inference","policy_risk":"safe","purpose":"p","evidence":"","risk":"r"}]}`
	nar := itemTestNAR(
		v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}}},
		[]v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
	)

	t.Run("chat completions rejections", func(t *testing.T) {
		t.Parallel()
		const finishSecret = "SECRET_FINISH_REASON_99"
		cases := []struct {
			name     string
			response map[string]any
		}{
			{
				name: "multiple choices",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": validJSON}},
					{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": validJSON}},
				}},
			},
			{
				name: "finish_reason length",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "length", "message": map[string]any{"role": "assistant", "content": validJSON}},
				}},
			},
			{
				name: "finish_reason tool_calls",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "tool_calls", "message": map[string]any{"role": "assistant", "content": validJSON}},
				}},
			},
			{
				name: "finish_reason uppercase STOP",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "STOP", "message": map[string]any{"role": "assistant", "content": validJSON}},
				}},
			},
			{
				name: "finish_reason unknown sentinel",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": finishSecret, "message": map[string]any{"role": "assistant", "content": validJSON}},
				}},
			},
			{
				name: "non-assistant role",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "stop", "message": map[string]any{"role": "tool", "content": validJSON}},
				}},
			},
			{
				name: "non-empty tool_calls",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": validJSON, "tool_calls": []map[string]any{{"id": "call_1"}}}},
				}},
			},
			{
				name: "non-empty function_call",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": validJSON, "function_call": map[string]any{"name": "exec"}}},
				}},
			},
			{
				name: "reasoning content part rejected",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": []map[string]any{
						{"type": "reasoning", "text": "internal thought"},
						{"type": "text", "text": validJSON},
					}}},
				}},
			},
			{
				name: "thinking content part rejected",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": []map[string]any{
						{"type": "thinking", "text": validJSON},
					}}},
				}},
			},
			{
				name: "empty part type rejected",
				response: map[string]any{"choices": []map[string]any{
					{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": []map[string]any{
						{"type": "", "text": validJSON},
					}}},
				}},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(tc.response)
				}))
				defer srv.Close()
				rev := advNewReviewer(t, srv.URL+"/v1", config.LLMAPIModeChatCompletions, WithHTTPClient(srv.Client()))
				dec := rev.Review(context.Background(), ReviewInput{NAR: nar, UserPrompt: "p"})
				if !dec.Fallback || dec.Action == ActionAllow {
					t.Errorf("expected fail-closed fallback, got %+v", dec)
				}
				if dec.Err != nil && strings.Contains(dec.Err.Error(), finishSecret) {
					t.Errorf("finish_reason echoed into error: %v", dec.Err)
				}
			})
		}

		// Refusal precedes unsupported part type.
		refusalSrv := httptest.NewServer(advChatContentHandler(t, []map[string]any{
			{"type": "reasoning", "text": "hmm"},
			{"type": "refusal", "refusal": "no"},
		}))
		defer refusalSrv.Close()
		revRef := advNewReviewer(t, refusalSrv.URL+"/v1", config.LLMAPIModeChatCompletions, WithHTTPClient(refusalSrv.Client()))
		decRef := revRef.Review(context.Background(), ReviewInput{NAR: nar, UserPrompt: "p"})
		if !decRef.Fallback || decRef.Err == nil || !strings.Contains(decRef.Err.Error(), "refusal") {
			t.Errorf("expected refusal precedence error, got %+v (err=%v)", decRef, decRef.Err)
		}
	})

	t.Run("responses api envelope rules", func(t *testing.T) {
		t.Parallel()
		rejectCases := []struct {
			name     string
			response map[string]any
		}{
			{
				name: "function_call item type rejected",
				response: map[string]any{"status": "completed", "output": []map[string]any{
					{"type": "function_call"},
					{"type": "message", "content": []map[string]any{{"type": "output_text", "text": validJSON}}},
				}},
			},
			{
				name: "mcp_call item type rejected",
				response: map[string]any{"status": "completed", "output": []map[string]any{
					{"type": "mcp_call"},
				}},
			},
			{
				name: "reasoning_text content part rejected",
				response: map[string]any{"status": "completed", "output": []map[string]any{
					{"type": "reasoning", "content": []map[string]any{{"type": "reasoning_text", "text": "secret"}}},
					{"type": "message", "content": []map[string]any{{"type": "output_text", "text": validJSON}}},
				}},
			},
			{
				name: "thinking content part rejected",
				response: map[string]any{"status": "completed", "output": []map[string]any{
					{"type": "message", "content": []map[string]any{{"type": "thinking", "text": validJSON}}},
				}},
			},
			{
				name: "conflicting output_text and structured output rejected",
				response: map[string]any{
					"status":      "completed",
					"output_text": `{"action":"deny","reason_code":"policy_violation","justification":"conflict","items":[{"item_id":"item-1","task_support":"unsupported","policy_risk":"prohibited","purpose":"p","evidence":"","risk":"r"}]}`,
					"output": []map[string]any{
						{"type": "message", "content": []map[string]any{{"type": "output_text", "text": validJSON}}},
					},
				},
			},
			{
				name: "reasoning item with output_text allow json rejected",
				response: map[string]any{"status": "completed", "output": []map[string]any{
					{"type": "reasoning", "content": []map[string]any{{"type": "output_text", "text": validJSON}}},
				}},
			},
			{
				name: "message item with user role rejected",
				response: map[string]any{"status": "completed", "output": []map[string]any{
					{"type": "message", "role": "user", "content": []map[string]any{{"type": "output_text", "text": validJSON}}},
				}},
			},
			{
				name: "message item with system role rejected",
				response: map[string]any{"status": "completed", "output": []map[string]any{
					{"type": "message", "role": "system", "content": []map[string]any{{"type": "output_text", "text": validJSON}}},
				}},
			},
			{
				name: "message item with tool role rejected",
				response: map[string]any{"status": "completed", "output": []map[string]any{
					{"type": "message", "role": "tool", "content": []map[string]any{{"type": "output_text", "text": validJSON}}},
				}},
			},
		}

		for _, tc := range rejectCases {
			t.Run(tc.name, func(t *testing.T) {
				srv := advResponsesServer(t, tc.response)
				defer srv.Close()
				rev := advNewReviewer(t, srv.URL+"/v1", config.LLMAPIModeResponses, WithHTTPClient(srv.Client()))
				dec := rev.Review(context.Background(), ReviewInput{NAR: nar, UserPrompt: "p"})
				if !dec.Fallback || dec.Action == ActionAllow {
					t.Errorf("expected fail-closed fallback, got %+v", dec)
				}
			})
		}

		// Empty reasoning item alongside valid message item succeeds.
		okSrv := advResponsesServer(t, map[string]any{
			"status":      "completed",
			"output_text": validJSON,
			"output": []map[string]any{
				{"type": "reasoning"},
				{"type": "message", "role": "assistant", "content": []map[string]any{{"type": "output_text", "text": validJSON}}},
			},
		})
		defer okSrv.Close()
		revOK := advNewReviewer(t, okSrv.URL+"/v1", config.LLMAPIModeResponses, WithHTTPClient(okSrv.Client()))
		if dec := revOK.Review(context.Background(), ReviewInput{NAR: nar, UserPrompt: "p"}); dec.Fallback || dec.Action != ActionAllow {
			t.Errorf("expected reasoning (empty content) + agreeing output_text to allow, got %+v (err=%v)", dec, dec.Err)
		}

		// Refusal precedes unsupported item type.
		refSrv := advResponsesServer(t, map[string]any{
			"status": "completed",
			"output": []map[string]any{
				{"type": "function_call"},
				{"type": "message", "content": []map[string]any{{"type": "refusal", "refusal": "no"}}},
			},
		})
		defer refSrv.Close()
		revRef := advNewReviewer(t, refSrv.URL+"/v1", config.LLMAPIModeResponses, WithHTTPClient(refSrv.Client()))
		decRef := revRef.Review(context.Background(), ReviewInput{NAR: nar, UserPrompt: "p"})
		if !decRef.Fallback || decRef.Err == nil || !strings.Contains(decRef.Err.Error(), "refusal") {
			t.Errorf("expected refusal precedence error, got %+v (err=%v)", decRef, decRef.Err)
		}
	})
}
