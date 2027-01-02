# ADR 0018: Explicit Prompt-Trust Auto-Allow Policy, Deterministic Human-Escalation Gates, Invisible-Unicode Defense, Honest Card Provenance & Transport Hardening

- **Status:** Accepted
- **Date:** 2027-01-02
- **Related:** Amends [`ADR 0016`](./0016-prompt-provenance-trust-levels-and-fail-closed-reviewer-escalation.md) §3 (replaces `Unverified` `explicit → uncertain` coercion with explicit `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`) and [`ADR 0017`](./0017-llm-reviewer-contract-hardening-and-justification-quarantine.md) (completes the Phase 3 trust-policy follow-up; replaces `ReasonCodeUnverifiedExplicit` with `ReasonCodePromptTrustInsufficient`). Also relates to [`ADR 0005`](./0005-dual-review-engines-and-hardened-human-channels.md), [`ADR 0001`](./0001-active-active-ha-and-ram-peer-mesh.md), and [`AGENTS.md`](../../../AGENTS.md) rules 1–2.

## Context

Following [ADR 0016](./0016-prompt-provenance-trust-levels-and-fail-closed-reviewer-escalation.md) and [ADR 0017](./0017-llm-reviewer-contract-hardening-and-justification-quarantine.md), Phase 3 addressed five remaining trust-policy, escalation, input-hygiene, UI-honesty, and transport-hardening defects across KariNoKagi's prompt, review, peer-mesh, and LLM client boundaries:

1. **C3 — Asymmetry of `Unverified` `explicit → uncertain` coercion:** Under ADR 0016 §3, `necessary_inference` permissions could auto-allow on an `Unverified` in-pod hook prompt, while `explicit` (prompt-cited) permissions were coerced to `uncertain` and forced to human escalation. Because both classifications derive from the exact same unverified hook-captured prompt, coercing only `explicit` offered zero resistance to prompt fabrication (an attacker inside the agent boundary can craft a prompt that implies the desired destination just as easily as naming it) while breaking benign auto-allow whenever a user explicitly named a host (e.g., *"fetch docs from example.com"*).
2. **Rec #5b — Lack of deterministic, LLM-bypass-proof human escalation gates:** Relying solely on natural-language instructions inside `LLM_SECURITY_POSTURE` to require human approval for high-sensitivity destinations, ports, or Pod targets leaves those gates exposed whenever the Reviewer LLM is prompt-injected, misclassified, or inconsistent.
3. **C4 — Whitespace-only & invisible-Unicode prompt bypass:** Bare non-empty checks (`req.UserPrompt != ""`, `userPrompt == ""`) and pre-sanitize `strings.TrimSpace` allowed payloads consisting solely of whitespace, NUL bytes, control characters, line/paragraph separators, or Unicode `Cf` format characters (e.g., `"\u200B \u202E"` or `"   "`) to stamp `PromptTrustUnverified`, survive `effectivePromptTrust`, bypass the `PromptTrustMissing` veto, and create `PendingReview` review cards displaying `(not available)`.
4. **H2 — Misleading `"Verified User Prompt"` HTML card heading:** `human.HandleReviewCard` (`internal/review/human/http.go`) rendered `<h2>Verified User Prompt</h2>` for prompts captured by in-pod hooks whose provenance is `Unverified`. That overstated heading actively aided social engineering by compromised agents seeking human approval of fabricated task prompts.
5. **H5 / Rec #6 — Plaintext `LLM_BASE_URL`, unbounded `LLM_SECURITY_POSTURE_FILE`, and unlogged prompt/schema version:** `LLM_BASE_URL` permitted bearer tokens (`LLM_API_KEY`) and captured user prompts to traverse plaintext `http://` by default; `ResolveLLMSecurityPosture()` read `LLM_SECURITY_POSTURE_FILE` via unbounded `os.ReadFile` without checking that the path is a regular file; and operators could not observe the active reviewer prompt or output-schema version in startup logs during incident response or rollout verification.

Decision drivers: fail-closed enforcement across every trust boundary (AGENTS.md rule 1); zero persistence or reflection of captured prompts or credentials (AGENTS.md rule 2); honest provenance labeling in both LLM inputs and human UIs; symmetric, explicit operator-controlled trust policy without unnecessary approval fatigue; deterministic Go-enforced human gates immune to LLM prompt injection; and rolling-upgrade safety across the `:8444` Active-Active peer mesh ([ADR 0001](./0001-active-active-ha-and-ram-peer-mesh.md)).

## Decision

1. **Explicit `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW` (`verified | unverified`, default `unverified`):**
   - Replaces ADR 0016 §3's `Unverified` `explicit → uncertain` coercion inside `effectiveTaskSupport` so `explicit` and `necessary_inference` are treated symmetrically under `Unverified` provenance.
   - Replaces `ReasonCodeUnverifiedExplicit` (ADR 0017) with **`ReasonCodePromptTrustInsufficient`** (server-synthesized internal code, rejected if emitted on the wire by the LLM).
   - **Rationale for `"unverified"` default:** `REVIEW_MODE` already defaults fail-closed to `"alert"` (human approval for every request). Operators who explicitly enable `REVIEW_MODE=llm` opt into automated LLM allow decisions (LLM Reviewer Hardening `PLAN.md §0.1`). Because `PromptTrustVerified` is unreachable until a future out-of-container witness lands, defaulting to `"verified"` would prevent `REVIEW_MODE=llm` from ever auto-allowing out of the box.
   - **Hard fail-closed invariants preserved:**
     - `PromptTrustMissing` **ALWAYS** vetoes auto-allow regardless of `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`.
     - Any unknown or zero value for `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW` **ALWAYS** fails closed to `verified`.
     - Setting `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=verified` deterministically escalates every `Unverified` would-be allow to `ActionAskHuman` (or static deny if escalation is unavailable) with `ReasonCodePromptTrustInsufficient`, while keeping `ActionDeny` strictly terminal (`ActionDeny` still dominates per ADR 0017).

2. **Deterministic Go-enforced human-escalation gates (`REQUIRE_HUMAN_*`), evaluated post-LLM on `ActionAllow`:**
   - Adds three operator-configurable deterministic escalation gates enforced strictly in Go:
     - `REQUIRE_HUMAN_FQDN_PATTERNS` — FQDN / wildcard patterns requiring human review.
     - `REQUIRE_HUMAN_PORTS` — destination ports requiring human review.
     - `REQUIRE_HUMAN_POD_DESTINATIONS` — boolean gate escalating any Pod-selector destination to human review.
   - Extracts shared FQDN pattern validation and overlap matching into `internal/config/fqdn.go`, preserving `BLOCKED_FQDN_PATTERNS` bare-wildcard semantics while ensuring bare `*` / `**` in `REQUIRE_HUMAN_FQDN_PATTERNS` matches and escalates **all** FQDNs.
   - **Evaluation placement:** Gates execute *after* LLM review strictly inside the `ActionAllow` branch. Clearly malicious or policy-prohibited requests still auto-deny immediately instead of spamming human operators, while even a completely prompt-injected `ActionAllow` from the LLM can never bypass an operator's human-escalation gate. Triggered gates escalate with `ReasonCodeOperatorPolicyRequiresHuman` (or fail closed to a static deny if escalation is unavailable).

3. **Shared `attest.HasVisiblePromptContent` across all 6 boundaries + post-sanitize trim:**
   - Centralizes visible-content detection in `attest.HasVisiblePromptContent`, rejecting empty strings, whitespace-only strings, NUL bytes, ASCII/Unicode control characters, Unicode line/paragraph separators (`U+2028`/`U+2029`), and Unicode `Cf` format-only payloads (e.g., zero-width spaces and bidi overrides such as `"\u200B \u202E"`).
   - Enforces `attest.HasVisiblePromptContent` consistently across all six prompt boundaries:
     1. `OutOfBandHookAttestor.HandleAttest` (`internal/identity/attestor.go`) — stamps `PromptTrustMissing` and clears `UserPrompt` (without rejecting the attestation itself with HTTP 400).
     2. `OutOfBandHookAttestor.ResolveMCPCall` (`internal/identity/attestor.go`).
     3. `attest.PromptStore.Put` / `PutWithTrust` (`internal/attest/prompt_store.go`).
     4. `boundedSanitizedEvidence` (with **post-sanitize** trimming, closing the pre-sanitize `TrimSpace` bypass), `effectivePromptTrust`, and `promptProvenanceLine` (`internal/review/llm/llm.go`).
     5. `mcpserver.runHumanReview` (`internal/mcpserver/server.go`).
     6. `human.HandleReviewCard` (`internal/review/human/http.go`).

4. **Honest human review card provenance via backwards-compatible `PromptTrust` plumbing:**
   - Extends `attest.PromptStore` with `PutWithTrust` and `GetWithTrust` so each RAM-only pending review entry retains its server-derived `PromptTrust` alongside the captured prompt text.
   - Extends `peer.PromptResponse` on `:8444` (`internal/peer/{server,client}.go`) with `prompt_trust` using `omitempty` for rolling-upgrade compatibility across mixed-version replicas; any unknown wire string downgrades fail-closed to `Unverified`.
   - Defines an optional `human.PromptTrustProvider` interface (`internal/review/human/{coordinator,http}.go`) so `HandleReviewCard` renders honest provenance headings — never `"Verified User Prompt"`:
     - **`"Captured User Prompt (Unverified — In-Pod Hook)"`** for `Unverified` (and unknown/legacy peer responses).
     - **`"Captured User Prompt (Verified)"`** reserved for future out-of-container witness `Verified` entries.
     - **`"Captured User Prompt (Not Available)"`** when no visible prompt content is available.

5. **Transport, posture-file, version observability & Helm hardening:**
   - **HTTPS-by-default for `LLM_BASE_URL`:** Requires `https://` unless `LLM_ALLOW_INSECURE_HTTP=true` is explicitly set, enforced identically in both `config.Validate()` (`internal/config/config.go`) and `llm.NewReviewer()` (`internal/review/llm/llm.go`) so direct library callers cannot bypass validation.
   - **Bounded regular-file `LLM_SECURITY_POSTURE_FILE`:** `ResolveLLMSecurityPosture()` checks that the target is a regular file via both `os.Stat` and open-descriptor `f.Stat()` (preventing symlink/FIFO/device blocking or unbounded reads) and caps reads at **64 KiB** via `io.LimitReader`.
   - **Startup prompt/schema version logging:** `cmd/karinokagi/app.go` logs `reviewer_prompt_version` (`llm.ReviewerPromptVersion`) and `reviewer_schema_version` (`llm.ReviewerSchemaVersion`) at startup with zero secrets or prompt content.
   - **Helm chart wiring:** Wires all new environment variables and knobs (`PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`, `REQUIRE_HUMAN_FQDN_PATTERNS`, `REQUIRE_HUMAN_PORTS`, `REQUIRE_HUMAN_POD_DESTINATIONS`, `LLM_ALLOW_INSECURE_HTTP`) into `deploy/helm/values.yaml`, `deploy/helm/values.karinokagi.schema.json`, `deploy/helm/templates/common.yaml`, and the composed offline `deploy/helm/values.schema.json`.

## Alternatives Considered (Rejected)

- **Defaulting `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW` to `"verified"`:** Rejected — because no out-of-container witness currently emits `PromptTrustVerified`, defaulting to `"verified"` would prevent `REVIEW_MODE=llm` from ever auto-allowing out of the box even after an operator explicitly opted out of the fail-closed `REVIEW_MODE=alert` default.
- **Evaluating `REQUIRE_HUMAN_*` before LLM review:** Rejected — pre-LLM short-circuiting shifts obvious policy denials onto human operators, increasing alert fatigue and weakening defense-in-depth compared to letting the LLM deny malicious requests while deterministically intercepting any `ActionAllow` on gated targets.
- **Hardcoding `"Unverified"` on the HTML review card without `PromptTrust` plumbing:** Rejected — hides missing-prompt state distinctions, prevents seamless future adoption of an out-of-container `Verified` witness, and loses parity with the peer mesh and `PromptStore` provenance model.
- **Rejecting blank or invisible-Unicode `user_prompt` with HTTP 400 in `HandleAttest`:** Rejected — breaks the existing `"" → PromptTrustMissing` attestation contract (where legitimate hooks may submit without a captured prompt and downstream policy enforces the `Missing` veto).

## Security & Operational Consequences & Upgrade Notes

- **Positive:** Eliminates the illogical `Unverified` `explicit` vs. `necessary_inference` asymmetry while keeping `Missing` unconditionally vetoed and giving strict operators `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=verified`; adds LLM-bypass-proof human gates for sensitive FQDNs, ports, and Pod targets; closes the invisible-Unicode/whitespace prompt-trust bypass across all 6 boundaries; ends misleading `"Verified User Prompt"` headings on human review cards; protects `LLM_API_KEY` and captured prompts from accidental plaintext HTTP transmission; bounds posture-file reads against special files and oversized payloads; and makes active reviewer prompt/schema versions auditable in startup logs.
- **Trade-offs:** Under the default `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=unverified` with `REVIEW_MODE=llm`, requests whose `Unverified` hook prompt explicitly names a host are now eligible for LLM auto-allow on parity with `necessary_inference` (operators requiring witness-grade prompt authenticity before any auto-allow set `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=verified`). Code or tests matching the retired `ReasonCodeUnverifiedExplicit` constant must update to `ReasonCodePromptTrustInsufficient`.
- **Upgrade notes:**
  - **Plaintext in-cluster LLM endpoints:** Operators pointing `LLM_BASE_URL` at plaintext `http://` services (e.g., local `llmkube`, vLLM, or `llama.cpp` without TLS) MUST explicitly set `LLM_ALLOW_INSECURE_HTTP=true` (`karinokagi.llm.allowInsecureHTTP: true` in Helm values) or migrate `LLM_BASE_URL` to `https://`. Startup validation fails closed otherwise.
  - **Rolling upgrades across `:8444` peer mesh:** `peer.PromptResponse.prompt_trust` uses `omitempty` and unknown/empty wire strings downgrade fail-closed to `Unverified`, so mixed-version replicas safely serve review cards during rolling updates without dropping prompts or overclaiming `Verified`.

## Implementation References

- `internal/config/config.go`, `internal/config/fqdn.go` (`PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`, `REQUIRE_HUMAN_*`, `LLM_ALLOW_INSECURE_HTTP`, shared FQDN validation/overlap, bounded regular-file `ResolveLLMSecurityPosture`)
- `internal/validation/validator.go` (shared FQDN pattern helpers from `internal/config/fqdn.go`)
- `internal/attest/prompt_store.go` (`HasVisiblePromptContent`, `PutWithTrust`, `GetWithTrust`)
- `internal/identity/attestor.go` (`HandleAttest` and `ResolveMCPCall` visible-content checks)
- `internal/peer/server.go`, `internal/peer/client.go` (`PromptResponse.prompt_trust` with `omitempty` and fail-closed unknown downgrade)
- `internal/review/human/coordinator.go`, `internal/review/human/http.go` (`PromptTrustProvider`, honest card provenance headings, visible-content guard)
- `internal/review/llm/items.go`, `internal/review/llm/llm.go` (symmetric `Unverified` handling, `ReasonCodePromptTrustInsufficient`, `ReasonCodeOperatorPolicyRequiresHuman`, post-sanitize trim in `boundedSanitizedEvidence`, `effectivePromptTrust`, `promptProvenanceLine`, `https://` enforcement in `NewReviewer`, `ReviewerPromptVersion`, `ReviewerSchemaVersion`)
- `internal/mcpserver/server.go` (post-LLM `REQUIRE_HUMAN_*` gate on `ActionAllow`, `runHumanReview` visible-content guard)
- `cmd/karinokagi/app.go` (startup logging of `reviewer_prompt_version` and `reviewer_schema_version`)
- `deploy/helm/` (`values.yaml`, `values.karinokagi.schema.json`, `values.schema.json`, `templates/common.yaml`)

*(Supersedes nothing; amends ADR 0016 §3 and ADR 0017. ADRs 0001, 0005, 0016, and 0017 remain Accepted and unmodified.)*
