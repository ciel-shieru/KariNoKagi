# ADR 0019: Unified jsonstrict Parser Across All Five Untrusted JSON Boundaries

- **Status:** Accepted
- **Date:** 2027-01-02
- **Related:** Amends [`ADR 0009`](./0009-strict-json-anti-smuggling-across-trust-boundaries.md) (replaces the duplicate `internal/admission/strict_json.go` token walker with `internal/jsonstrict.ParseObject` using `PreserveNumbers: true`); also relates to [`ADR 0002`](./0002-four-layer-admission-and-vap-cel-hardening.md), [`ADR 0016`](./0016-prompt-provenance-trust-levels-and-fail-closed-reviewer-escalation.md), [`ADR 0017`](./0017-llm-reviewer-contract-hardening-and-justification-quarantine.md), and [`AGENTS.md`](../../../AGENTS.md) rules 1–2.

## Context

[ADR 0009](./0009-strict-json-anti-smuggling-across-trust-boundaries.md) established fail-closed, token-level strict JSON pre-parsing across KariNoKagi's untrusted ingress boundaries to eliminate `encoding/json` smuggling differentials (duplicate exact keys, Unicode case-folded struct matching, lone UTF-16 surrogates, unbounded nesting, and trailing data).

Subsequent consolidation introduced the shared `internal/jsonstrict` package (`Parse` / `ParseObject`) for four of KariNoKagi's five untrusted JSON trust boundaries:

1. `internal/identity` (`/api/v1/attest` hook attestation envelopes),
2. `internal/attest` (RFC 8785 JCS canonicalization input),
3. `internal/mcpserver` (MCP tool call and `/api/v1/lifecycle/*` arguments), and
4. `internal/review/llm` (Reviewer LLM decision payloads).

However, the fifth untrusted JSON boundary — `internal/admission/strict_json.go` (`/mutate-pod` `AdmissionReview` and `Pod` JSON) — remained the sole standalone `encoding/json.Decoder` token walker. Leaving a duplicate parser at `/mutate-pod` left three security and maintenance gaps:

1. **Missing unpaired UTF-16 surrogate rejection:** `decodeStrictJSONMap` did not scan JSON string literals for lone UTF-16 surrogate escapes (`\uD800`..`\uDFFF` without a valid high+low pair) before `json.Unmarshal`, allowing `encoding/json` to silently coerce them into `U+FFFD` instead of rejecting them fail-closed with `ErrUnpairedSurrogate`.
2. **Untrusted input reflection in error messages:** The standalone walker returned `fmt.Errorf("duplicate JSON key %q", key)`, `fmt.Errorf("unexpected JSON delimiter %q", delim)`, and raw `encoding/json` syntax errors (which can quote offending input fragments). In `PodMutator.Handle`, those errors were logged via `slog` and formatted into `AdmissionResponse.Result.Message`, violating the static-error/non-reflection posture enforced by `internal/jsonstrict` and [`AGENTS.md`](../../../AGENTS.md) rule 2.
3. **Parser-differential drift risk:** Maintaining two separate `encoding/json.Decoder.Token()` walkers meant any future hardening fix (such as escape handling, limit checks, or EOF/truncation rules) had to be applied twice and could silently diverge between `/mutate-pod` and the other four boundaries.

**Critical admission constraint:** `PodMutator.Handle` (`internal/admission/mutator.go`) mutates the decoded `rawDoc` (`map[string]any`) in place via `applyMutationsToRawDoc`, re-marshals `rawDoc` with `json.Marshal`, and computes the RFC 6902 JSONPatch via `cradmission.PatchResponseFromRaw(req.Object.Raw, mutatedRawJSON)`. If `rawDoc` decoded JSON numbers to `float64` (as `internal/jsonstrict` did by default for RFC 8785 JCS compatibility), two failures would occur on untouched Pod fields:

- 64-bit integers exceeding IEEE-754 double precision (`|n| > 2^53`, e.g., `9007199254740993`) would lose precision during decode/re-marshal and emit data-corrupting JSONPatch `replace` operations.
- Lexically distinct finite decimals (e.g., `1.50` vs. `1.5`, or exponent formatting) would normalize upon re-marshaling and produce spurious JSONPatch `replace` operations on untouched fields.

Decision drivers: uniform fail-closed JSON anti-smuggling guarantees across all five untrusted boundaries; static, non-reflecting sentinel errors; zero precision loss or spurious JSONPatch diffs on untouched Pod fields; zero behavioral or byte-level drift for RFC 8785 JCS and existing `jsonstrict` callers; and minimal, zero-dependency Go code.

## Decision

Unify all five untrusted JSON trust boundaries onto `internal/jsonstrict` while preserving exact numeric literals for admission patching:

1. **Add opt-in `PreserveNumbers bool` to `jsonstrict.Limits` (`internal/jsonstrict/jsonstrict.go`):**
   - Defaults to `false`, preserving `float64` decoding and 100% byte-identical behavior for RFC 8785 JCS (`internal/attest`) and all existing `internal/identity`, `internal/mcpserver`, and `internal/review/llm` callers.
   - When `PreserveNumbers: true`, numeric tokens still undergo strict finiteness validation via `strconv.ParseFloat(t.String(), 64)` (rejecting overflow such as `1e999`, `NaN`, and `±Inf` with static `ErrMalformedJSON`), and are then returned verbatim as `json.Number` so subsequent `json.Marshal` preserves exact integer precision (`int64 > 2^53`) and original decimal syntax.

2. **Delegate `internal/admission/strict_json.go` (`decodeStrictJSONMap`) to `jsonstrict.ParseObject`:**
   - Replace the duplicate `parseStrictJSONTokens` / `readStrictJSONValue` / `parseTokenValue` token walker in `internal/admission/strict_json.go` with a direct call to `jsonstrict.ParseObject(raw, admissionJSONLimits)` configured with:
     - `MaxBytes: MaxAdmissionBodyBytes`,
     - `MaxDepth: maxJSONDepth`, and
     - `PreserveNumbers: true`.
   - Retain the admission-specific Kubernetes canonical-key case-folding checks (`validateAdmissionReviewSchemaKeys`, `validatePodSchemaKeys`, `validateStrictStructObject`, and `validateObjectArrayField`) unchanged on top of the parsed map.
   - Everything else in [ADR 0009](./0009-strict-json-anti-smuggling-across-trust-boundaries.md) (in-place `applyMutationsToRawDoc` + `PatchResponseFromRaw`, structural exact-key allowlisting, single-value/depth/duplicate-key enforcement, and free-form `metadata.labels`/`metadata.annotations` handling) remains valid and unchanged.

3. **Uniform five-boundary strict JSON contract:**
   - All five untrusted JSON trust boundaries (`internal/admission`, `internal/identity`, `internal/attest`, `internal/mcpserver`, and `internal/review/llm`) now share one parser implementation enforcing:
     - valid UTF-8 (`ErrInvalidUTF8`),
     - unpaired UTF-16 surrogate rejection before decoder coercion (`ErrUnpairedSurrogate`),
     - exact decoded (post-`\u`-unescape) duplicate-key rejection at every object level (`ErrDuplicateKey`),
     - single JSON value with zero trailing data (`ErrTrailingData`),
     - bounded raw byte size and nesting depth (`ErrTooLarge`, `ErrDepthExceeded`),
     - non-finite number and syntax rejection (`ErrMalformedJSON`), and
     - exclusively static sentinel errors that never reflect attacker-controlled keys, values, or syntax fragments into `slog` or HTTP/`AdmissionResponse` bodies.

## Alternatives Considered (Rejected)

- **Converting admission numbers to `float64` (using `jsonstrict.ParseObject` as-is):** Rejected — corrupts 64-bit integers above `2^53` (such as `9007199254740993`) and alters lexical decimals (such as `1.50`), causing `PatchResponseFromRaw` to emit spurious or data-corrupting RFC 6902 JSONPatch `replace` operations on untouched Pod fields.
- **Retaining a separate token walker in `internal/admission/strict_json.go` (status quo):** Rejected — perpetuates duplicate token-walking logic, leaves `/mutate-pod` without unpaired UTF-16 surrogate rejection, continues reflecting untrusted duplicate keys and stdlib syntax fragments into logs and `AdmissionResponse.Result.Message`, and risks future parser-differential drift between admission and the other four boundaries.
- **Switching all `internal/jsonstrict` callers to `json.Number` unconditionally:** Rejected — breaks the byte-identical RFC 8785 JCS numeric normalization contract pinned by `internal/attest/jcs_compatibility_test.go` and forces unnecessary type-assertion churn across `internal/attest`, `internal/identity`, `internal/mcpserver`, and `internal/review/llm`.

## Security & Operational Consequences

- **Positive:**
  - Closes the unpaired UTF-16 surrogate gap at `/mutate-pod` before `json.Unmarshal`.
  - Eliminates untrusted key/syntax reflection from strict JSON parsing errors into `slog` and `AdmissionResponse.Result.Message`.
  - Establishes a single audited strict JSON parser (`internal/jsonstrict`) across all five untrusted JSON ingress boundaries, eliminating parser-drift surface area and removing redundant token-walker code.
  - Preserves exact `int64 > 2^53` values and lexical numeric representations during Pod admission mutation so `PatchResponseFromRaw` only patches intended fields.
- **Trade-offs & Compatibility:**
  - `jsonstrict.Limits` gains one boolean field (`PreserveNumbers`) whose zero value (`false`) preserves full backwards compatibility for all existing callers.
  - `PreserveNumbers: true` still rejects non-finite JSON numbers (e.g., `1e999`) via `strconv.ParseFloat` finiteness checks; valid finite IEEE-754 numbers and arbitrary-precision integers within float64 magnitude bounds pass through verbatim as `json.Number`.
  - Admission rejection messages for malformed/duplicate Pod JSON now surface static `jsonstrict` sentinel descriptions (e.g., `"duplicate JSON object key"`, `"malformed JSON payload"`) rather than echoing the offending key name, improving log hygiene at a minor reduction in diagnostic specificity for malformed requests.

## Implementation References

- `internal/jsonstrict/jsonstrict.go` (`Limits.PreserveNumbers`, `Parse`, `ParseObject`, `decodeFromToken`, `rejectUnpairedSurrogates`, static sentinel errors)
- `internal/jsonstrict/jsonstrict_test.go` (unit tests covering `PreserveNumbers`, `int64 > 2^53` and lexical decimal preservation, non-finite number rejection, and static error invariants)
- `internal/admission/strict_json.go` (`admissionJSONLimits`, `decodeStrictJSONMap` delegating to `jsonstrict.ParseObject`, `validateAdmissionReviewSchemaKeys`, `validatePodSchemaKeys`)
- `internal/admission/mutator_test.go` (admission strict JSON, unpaired surrogate rejection, non-reflection, and exact numeric JSONPatch preservation tests)
- Existing consolidated boundaries unchanged in behavior: `internal/identity/attestor.go`, `internal/attest/canonical.go`, `internal/attest/jcs_compatibility_test.go`, `internal/mcpserver/strict_json.go`, `internal/review/llm/llm.go`

*(Supersedes nothing; amends ADR 0009. ADRs 0002, 0009, 0016, and 0017 remain Accepted and unmodified.)*
