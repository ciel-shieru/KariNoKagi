# ADR 0009: Strict JSON Anti-Smuggling Across Trust Boundaries

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §§3.1, 4.2, 5, [`REVIEWER-SEC.md`](../REVIEWER-SEC.md), [`REVIEWER-W3A.md`](../REVIEWER-W3A.md), [`PLAN-COMMENTS.md`](../PLAN-COMMENTS.md) §§5, 6, 9, [`ADR 0002`](./0002-four-layer-admission-and-vap-cel-hardening.md)

## Context

Go's standard `encoding/json` decoder has three well-known permissive behaviors that create parser-differential smuggling vulnerabilities at security boundaries where KariNoKagi validates untrusted JSON against another parser (such as `kube-apiserver`, `jq`, Python/Node hooks, or RFC 8785 JCS):

1. **Duplicate exact keys (last-wins):** `{"volumeMounts":[...], "volumeMounts":[]}` or `{"_attestation_id":"a", "_attestation_id":"b"}` decodes silently in `encoding/json` with the last key winning, while another parser or JSONPatch diff may observe the first key or merge differently.
2. **Case-insensitive struct field matching (Unicode case folding):** `encoding/json` matches `"VolumeMounts"` to Go field `VolumeMounts` (`json:"volumeMounts"`) and `"_ATTESTATION_ID"` to `AttestationID` (`json:"_attestation_id"`). A malicious Pod spec could pass colliding mounts under `"VolumeMounts"` (ignored by Go checks or overwritten in struct decoding while surviving in `req.Object.Raw`), or an MCP client could send `"_ATTESTATION_ID"` that bypasses exact-key JCS stripping in `CanonicalizeAndHash` while still populating the Go struct field.
3. **Silent UTF-16 lone surrogate replacement (`U+FFFD`):** `encoding/json` silently coerces unpaired `\uD800`..`\uDFFF` escapes into `U+FFFD`, allowing distinct wire payloads to collide onto the same RFC 8785 JCS hash.

## Decision

Reject all JSON smuggling differentials fail-closed across every untrusted ingress boundary using dedicated token-level strict JSON pre-parsers before typed Go decoding:

1. **Pod Admission Webhook (`internal/admission/strict_json.go`, `mutator.go`, `http.go`):**
   - `decodeStrictJSONMap` enforces `utf8.Valid`, single root JSON object, nesting depth `<= 64` (`maxJSONDepth`), zero duplicate exact keys at any depth, zero trailing tokens, and `dec.UseNumber()` to preserve exact numeric literals.
   - `validateAdmissionReviewSchemaKeys` and `validatePodSchemaKeys` (`validateStrictStructObject`) reject any non-canonical case-folded alias of a Kubernetes schema key (e.g., `"VolumeMounts"`, `"MountPath"`, `"SubResource"`) and any pair of case-colliding keys in the same structural object, while legitimately permitting arbitrary mixed-case user keys inside `metadata.labels` and `metadata.annotations`.
   - `PodMutator.applyMutationsToRawDoc` applies the `pod-id` label and projected token volume/mounts directly onto the validated `map[string]any` before computing `PatchResponseFromRaw`, preserving unknown fields and exact JSON numbers without struct-roundtrip drift.

2. **MCP Tool Calls & Lifecycle HTTP Endpoints (`internal/mcpserver/strict_json.go`, `server.go`, `lifecycle.go`):**
   - Generic `decodeStrictJSONObject[T]` enforces `utf8.Valid`, single root object, nesting depth `<= 64`, zero duplicate exact keys at any depth, exact case-sensitive structural key allowlisting (`validateAllowedExactKeys` for all 5 MCP tools and `/api/v1/lifecycle/{turn-end,session-end}`), `DisallowUnknownFields()`, and zero trailing tokens.
   - Lifecycle handlers read the entire bounded body via `io.ReadAll(http.MaxBytesReader(...))` so oversized trailing payloads deterministically return HTTP `413` rather than silently succeeding or returning `400`.

3. **RFC 8785 JCS Canonicalizer & Attestation (`internal/attest/canonical.go`, `internal/identity/attestor.go`):**
   - `parseStrictJSON` validates `utf8.Valid`, runs `rejectUnpairedSurrogates` before `json.NewDecoder` can coerce lone `\uD800`..`\uDFFF` escapes to `U+FFFD`, rejects duplicate keys at every nesting level, caps depth at `64`, rejects non-finite numbers, and enforces zero trailing tokens.
   - `HandleAttest` enforces `DisallowUnknownFields()`, single JSON value (`dec.Decode(&struct{}{}) == io.EOF`), `415` JSON `Content-Type`, and `413` body limit (`256 KiB`).

4. **Reviewer LLM Output (`internal/review/llm/llm.go`):**
   - `parseStrictDecision` uses `DisallowUnknownFields()`, rejects trailing tokens, validates exact enum membership (`allow`/`deny`/`ask-human`), bounds `Justification` to `2000` runes, and returns **static error strings** so untrusted LLM output can never reflect sensitive prompt content into logs.

## Alternatives Considered

- **Relying solely on `json.Decoder.DisallowUnknownFields()`:** Still permits duplicate exact keys, case-folded struct field names (`"VolumeMounts"`, `"_ATTESTATION_ID"`), unbounded nesting, and lone UTF-16 surrogates.
- **Adding a third-party JSON parser dependency:** Increases supply-chain surface area; Go's stdlib `encoding/json.Decoder.Token()` stream handles strict depth/duplicate/case-exact validation in ~200 lines of zero-dependency, race-tested Go.

## Security & Operational Consequences

- **Positive:** Eliminates parser-differential smuggling across admission, JCS attestation, MCP tools, and lifecycle endpoints without adding external dependencies.
- **Trade-offs:** Adding a new structural field to an MCP tool or Pod admission schema requires updating the corresponding exact key list in `internal/mcpserver/strict_json.go` or `internal/admission/strict_json.go` (caught immediately by unit tests).

## Implementation References

- `internal/admission/strict_json.go` (`decodeStrictJSONMap`, `validateAdmissionReviewSchemaKeys`, `validatePodSchemaKeys`)
- `internal/mcpserver/strict_json.go` (`decodeStrictJSONObject`, `validateAllowedExactKeys`, `validateRequestNetworkAccessKeys`)
- `internal/attest/canonical.go` (`parseStrictJSON`, `rejectUnpairedSurrogates`)
- `internal/admission/mutator_test.go` (`TestPodMutatorStrictJSONAndAntiSmuggling`), `internal/mcpserver/mcpserver_test.go` (`TestStrictJSONAntiSmugglingMCP`), `internal/attest/attest_test.go` (`TestCanonicalizeAndHash`)
