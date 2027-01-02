# ADR 0017: Hardened LLM Reviewer Wire Contract, Orthogonal Risk/Support Aggregation, Closed Reason Codes & Agent-Justification Quarantine

- **Status:** Accepted
- **Date:** 2027-01-02
- **Related:** Partially amends [`ADR 0005`](./0005-dual-review-engines-and-hardened-human-channels.md) (removal of `<untrusted_agent_justification>` from LLM input, closed enum `reason_code` for persistence, strict outer OpenAI API envelopes) and [`ADR 0016`](./0016-prompt-provenance-trust-levels-and-fail-closed-reviewer-escalation.md) §6 (mandatory `items`, short `item-N` IDs with rendered descriptions, orthogonal `task_support` + `policy_risk`, `ActionDeny`-dominates aggregation); preserves ADR 0016 §3 `Unverified` prompt-trust coercion pending Phase 3 (`PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`). Also relates to [`ADR 0009`](./0009-strict-json-anti-smuggling-across-trust-boundaries.md) and [`AGENTS.md`](../../../AGENTS.md) rules 1–2.

## Context

Following [ADR 0016](./0016-prompt-provenance-trust-levels-and-fail-closed-reviewer-escalation.md), an adversarial audit of KariNoKagi's automated Reviewer LLM boundary (`internal/review/llm`, `internal/mcpserver`) uncovered six structural weaknesses in the wire contract, aggregation precedence, item representation, output persistence, prompt input surface, and outer API envelope parsing:

1. **C1 — Legacy two-key `items == nil` bypass:** `parseStrictDecision`, `Reviewer.Review`, and `mcpserver` still accepted the legacy `{action, justification}` payload when `items` was omitted (`dec.Items == nil`). Under a prompt-injected or misbehaving model — especially when `LLM_JSON_OBJECT_FALLBACK=true` removes JSON-schema enforcement — omitting `items` bypassed per-item completeness matching, verbatim evidence-excerpt integrity checks, and item-level `Unverified` prompt-trust routing.
2. **C2 — `ActionDeny` downgraded to `ActionAskHuman` + overloaded `support`:** `AggregateDecision` evaluated `SupportUncertain` before `parsed.Action == ActionDeny`. Combined with ADR 0016 §3 coercing `explicit` → `uncertain` under `Unverified` trust, an explicit model denial — including for an explicitly named exfiltration destination — was silently upgraded into a human escalation rather than denied. At the same time, a single `support` field conflated two orthogonal questions: whether the claimed task corroborates the permission (`task_support`), and whether the permission is safe under operator policy (`policy_risk`).
3. **H1 — Long-FQDN length breakage & opaque Pod hashes:** Embedding full canonical keys directly as `item_id` broke valid RFC 1123 hostnames: a 253-character FQDN produced a 268-rune key (`fqdn:<253>|65535|TCP`), exceeding `maxItemFieldRunes = 200` and causing legitimate requests to fail closed at parse time. Conversely, Pod destination keys carried 64-hex SHA-256 digests of JCS-canonical `PodTarget` structs, giving the Reviewer LLM no human-readable mapping to multi-target namespace/Pod label selectors.
4. **H3 — Free-text model prose echo channel & `O(N·M·W)` check:** Persisting model-authored `Decision.Justification` (up to 2,000 runes) into `Status.DecisionReason`, `Status.LLMEscalationReason`, MCP tool results, and outbound notifiers created a persistent exfiltration channel for captured prompt content. The existing 40-rune sliding-window check (`minJustificationEchoRunes = 40`) could not stop shorter secrets, paraphrasing, or whitespace/casing reformatting, and cost `O(N·M·W)` CPU via repeated `strings.Contains` scans over `promptEvidence`.
5. **Rec #1 — Attacker-controlled `Spec.Justification` in LLM context:** Feeding `<untrusted_agent_justification>` directly into the Reviewer LLM placed arbitrary, attacker-controlled agent prose inside the model's context window. That field remained the primary indirect prompt-injection channel capable of fabricating approvals, urgency, or reframed objectives despite XML delimiter escaping and system-prompt warnings.
6. **H5 — Permissive outer OpenAI API envelopes:** `callChatCompletions` checked only `len(Choices) == 0` and `finish_reason == "content_filter"`, neither enforcing a single choice, `"stop"` finish reason, assistant role, and absence of tool/function calls, nor validating content-part `type` (risking `"reasoning"`/`"thinking"` segments from local reasoning models such as Qwen4 being parsed as decision JSON or leaking internal text). `callResponsesAPI` returned a single structured segment while silently ignoring a conflicting non-empty `output_text` field and did not reject unexpected item or content-part types.

Decision drivers: fail-closed enforcement across every trust boundary (AGENTS.md rule 1); zero persistence or reflection of captured prompts or model-authored free text (AGENTS.md rule 2); unambiguous separation between task corroboration and policy safety; eliminating the primary indirect prompt-injection vector from LLM input; and preserving deterministic compatibility with valid RFC 1123 requests and OpenAI-compatible providers.

## Decision

1. **Mandatory 4-key wire contract (`action`, `reason_code`, `justification`, `items`):**
   - `parseStrictDecision` requires EXACTLY the four top-level keys `{action, reason_code, justification, items}` — case-exact, duplicate-free at every depth, bounded, and trailing-data-free via `internal/jsonstrict` (consistent with [ADR 0009](./0009-strict-json-anti-smuggling-across-trust-boundaries.md)).
   - `items` MUST be non-nil and non-empty (`minItems: 1` in the JSON schema and enforced in `parseStrictDecision`, `Reviewer.Review`, and `mcpserver`), regardless of `LLM_JSON_OBJECT_FALLBACK`. The legacy two-key `items == nil` path is removed completely; any fallback decision synthesized server-side carries no items and never enters the allow path.

2. **Short server-assigned `ItemRef.ID` (`item-1`, `item-2`, …) with rendered targets:**
   - `BuildExpectedItems` sorts derived items deterministically by `CanonicalKey` before assigning short sequential server-owned IDs (`item-1`, `item-2`, …). `exactItemSetMatch` validates exact case-sensitive ID equality and explicitly rejects `len(expected) == 0` so an empty item set can never match.
   - `maxItemIDRunes = 16` bounds wire `item_id` values independently of `maxItemFieldRunes = 200`, eliminating the 253-character FQDN overflow.
   - Each `ItemRef` carries a human- and LLM-readable `Description` rendered from the validated destination element and port/protocol: FQDNs, canonical CIDRs, and `pod(ns={...}, pod={...})` selectors reusing the exported `human.FormatLabelSelector` helper (`internal/review/human/format.go`). The LLM matches strictly on short `item-N` IDs while reading the full selector context without needing to correlate SHA-256 digests.

3. **Orthogonal `task_support` + `policy_risk` & `ActionDeny`-dominates aggregation:**
   - Replace the overloaded per-item `support` field with two orthogonal case-exact enums:
     - `task_support`: `explicit | necessary_inference | unsupported | uncertain` (whether captured task evidence corroborates needing this permission).
     - `policy_risk`: `safe | prohibited | uncertain` (whether the permission complies with the Operator Security Posture and baseline safety rules).
   - Aggregation enforces strict **`ActionDeny` dominance**: any global `ActionDeny`, any item with `policy_risk == prohibited`, any item with `task_support == unsupported`, or any deny-category `reason_code` ALWAYS resolves to `ActionDeny` and dominates `uncertain` / `ask-human`.
   - [ADR 0016](./0016-prompt-provenance-trust-levels-and-fail-closed-reviewer-escalation.md) §3 `Unverified` prompt-trust coercion (`explicit` → `uncertain` when prompt provenance is `Unverified`) is preserved verbatim and isolated inside `effectiveTaskSupport`, evaluated strictly **after** `ActionDeny` dominance so an explicit denial is never downgraded to `ask-human`. Phase 3 will revisit operator configurability via `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`.

4. **Closed enum `reason_code` persisted via `StaticReasonForCode`:**
   - Every decision carries a closed-enum `reason_code`: 8 wire-allowed model reason codes plus distinct server-synthesized internal codes (which `parseStrictDecision` rejects if emitted by the model, preventing spoofing of server-determined outcomes such as cap violations or internal fallbacks).
   - `mcpserver` persists and emits **ONLY** static server-mapped strings returned by `StaticReasonForCode` to `Status.DecisionReason`, `Status.LLMEscalationReason`, outbound notifiers, and MCP tool results — eliminating model-authored prose from every persistence and notification sink.
   - `Decision.Justification` stays strictly in-RAM for diagnostics, redacted in `LogValue()`, `String()`, and `GoString()`, and is still screened by an `O(N+M)` Rabin-Karp verbatim-echo withholding check as defense-in-depth (replacing the `O(N·M·W)` sliding-window scan).

5. **Strict single-pass `<untrusted_agent_justification>` quarantine:**
   - `Reviewer.BuildPrompts` MUST NEVER include `NAR.Spec.Justification` (nor any `<untrusted_agent_justification>` block) in the LLM prompt.
   - The Reviewer LLM evaluates each request strictly in a single pass from server-verified caller identity, `<request_metadata>` (excluding justification), `<expected_permission_items>`, and `<captured_user_prompt>`. When those inputs leave genuine ambiguity, the model escalates directly to a human operator via `ask-human`.
   - Human operators continue to see `Spec.Justification` clearly labeled as untrusted on the HTML review card and outbound notification alerts, where contextual judgment is not vulnerable to automated prompt injection.

6. **Strict outer OpenAI API envelopes:**
   - **Chat Completions (`/chat/completions`):** Enforce `len(Choices) == 1`, `FinishReason ∈ {"", "stop"}`, assistant message role, absence of tool/function calls, refusal precedence, and text-only content part types (`"text"` / `"output_text"`), failing closed on `"reasoning"`, `"thinking"`, or any unknown part type.
   - **Responses API (`/responses`):** Enforce non-error status (`""` / `"completed"`), refusal precedence across all items, rejection of unexpected item or content-part types, and exact agreement when both top-level `output_text` and structured output segments are non-empty (failing closed on disagreement rather than silently dropping `output_text`).

## Alternatives Considered (Rejected)

- **Legacy 2-key compatibility shim (`items == nil` allowed):** Rejected — leaves a live bypass whenever an injected model or `LLM_JSON_OBJECT_FALLBACK=true` endpoint omits `items`, defeating item completeness, evidence-excerpt checks, and trust routing.
- **Two-pass LLM review incorporating `Spec.Justification` (allow-upgrade or deny-only):** Rejected — any allow-upgrade pass reopens the indirect prompt-injection channel; even a deny-only second pass doubles latency/cost and exposes the model to attacker-controlled prompt-injection text that could cause false denials or denial-of-service. Human escalation handles genuine ambiguity without putting attacker prose in front of the LLM.
- **Persisting free-text `Decision.Justification` with regex/substring echo filtering:** Rejected — substring windows (including 40-rune windows) cannot defend against short secrets, paraphrasing, encoding, or spacing changes; only removing model-authored free text from persisted/notified sinks closes the echo channel structurally.
- **`DisallowUnknownFields()` on outer OpenAI API envelopes:** Rejected — OpenAI-compatible backends (OpenAI, OpenRouter, vLLM, llama.cpp, `llmkube`) routinely add benign envelope metadata (`id`, `created`, `usage`, `system_fingerprint`, `service_tier`). Strictness is applied to the inner decision JSON (`internal/jsonstrict`) and to all security-relevant envelope invariants (choice count, finish reason, role, tool calls, content/item types, cross-field agreement).
- **Dropping ADR 0016 §3 `Unverified` coercion before Phase 3:** Rejected — silently relaxing fail-closed prompt-trust routing without an explicit operator-facing setting (`PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`) would weaken the security posture ahead of operator opt-in and review.

## Security & Operational Consequences

- **Positive:** Eliminates the `items == nil` bypass across parser, reviewer, and server; prevents explicit denials from degrading to human escalation; separates task corroboration from policy safety; supports full 253-character RFC 1123 FQDNs and readable multi-target Pod selectors; closes the persistent model-prose prompt-exfiltration channel structurally with `O(N+M)` in-RAM echo withholding; removes attacker-controlled `Spec.Justification` from LLM context; and hardens both OpenAI wire envelopes against multi-choice ambiguity, truncated/tool-call outputs, reasoning-token leakage, and conflicting response fields.
- **Trade-offs:** Any LLM endpoint that does not return the mandatory 4-key schema with `items` (`minItems: 1`) and a valid wire-allowed `reason_code` now fails closed (even with `LLM_JSON_OBJECT_FALLBACK=true`). Persisted CR status and alerts show concise static server-mapped reasons rather than free-form model prose; operators inspecting ambiguous escalations review the full untrusted justification on the human review card and alerts.
- **Compatibility & Follow-up:** Existing `Unverified` prompt-trust coercion remains active until Phase 3 adds explicit operator configuration (`PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`). Any future change adding or renaming a wire-allowed `reason_code` requires synchronized updates to the JSON schema, strict parser, `StaticReasonForCode`, and unit tests.

## Implementation References

- `internal/review/human/format.go` (exported `FormatLabelSelector` reused for Pod item descriptions)
- `internal/review/llm/items.go` (`ItemRef` with short `item-N` IDs & `Description`, `maxItemIDRunes`, orthogonal `task_support` / `policy_risk`, `exactItemSetMatch` empty rejection, `ActionDeny`-dominates `AggregateDecision` with isolated `effectiveTaskSupport`)
- `internal/review/llm/llm.go` (mandatory 4-key contract, closed `reason_code` + `StaticReasonForCode`, `Decision` redaction, `O(N+M)` Rabin-Karp echo withholding, `<untrusted_agent_justification>` removal, strict Chat Completions and Responses API envelopes)
- `internal/mcpserver/server.go` (mandatory non-empty `items` enforcement, `StaticReasonForCode` persistence to `Status.DecisionReason` / `Status.LLMEscalationReason`, notifier alerts, and MCP tool results)
- `internal/review/llm/*_test.go`, `internal/mcpserver/*_test.go` (contract, aggregation, envelope, quarantine, redaction, and privacy regression tests)

*(Supersedes nothing; partially amends ADR 0005 and ADR 0016 §6. ADR 0005 and ADR 0016 remain Accepted and unmodified.)*
