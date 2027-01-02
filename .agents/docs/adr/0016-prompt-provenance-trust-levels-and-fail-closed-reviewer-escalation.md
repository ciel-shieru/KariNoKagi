# ADR 0016: Prompt-Provenance Trust Levels & Fail-Closed Reviewer Escalation

- **Status:** Accepted
- **Date:** 2027-01-02
- **Related:** LLM Reviewer Hardening `PLAN.md` §§0, 2.3, 2.4, 2.6, 2.7, 5.1, 5.5, 5.6, 8 (authoritative requirements, planning-phase document), [`ADR 0003`](./0003-out-of-band-hook-attestation-and-tokenreview-identity.md) (partially amended — see below), [`ADR 0005`](./0005-dual-review-engines-and-hardened-human-channels.md), [`ADR 0009`](./0009-strict-json-anti-smuggling-across-trust-boundaries.md), [`SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md`](../SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md) (correction pending, later phase)

## Context

The LLM Reviewer Hardening effort (PLAN.md) hardened KariNoKagi's automated network-access reviewer against direct and indirect prompt injection, fabricated user intent, missing human escalation, and loss of review evidence. Auditing the existing chain against that plan surfaced a trust-boundary defect in the prompt-attestation path that [ADR 0003](./0003-out-of-band-hook-attestation-and-tokenreview-identity.md) overclaimed:

1. **`TokenReview` authenticates the caller, not the prompt.** `OutOfBandHookAttestor.HandleAttest` (`internal/identity/attestor.go`) validates the Pod's projected service-account JWT via Kubernetes `TokenReview` plus live Pod UID→`pod-id` binding, then stores the client-submitted `user_prompt` field in the single-use attestation record. The server proves *which Pod/ServiceAccount* made the call; it does **not** prove the truth of the `user_prompt` field.
2. **The entire prompt path lives inside the untrusted boundary.** The hook credential (projected JWT), the staged prompt file (`/tmp/karinokagi/${SESSION_ID}.prompt`, container tmpfs), and the `POST /api/v1/attest` submission all live inside the same agent container/UID. A prompt-injected or fully compromised agent can read the credential, replace the staged prompt, and submit a fabricated prompt. This is the **impossibility boundary** (PLAN §2.4): a one-time nonce only prevents replay, not fabrication by a client that can obtain a fresh nonce; a signature only proves key possession, not event authenticity, when the attacker can use the signing key.
3. **ADR 0003 overclaims.** ADR 0003's Security Consequences state that attacker-controlled agents "cannot … fabricate `<verified_user_prompt>`". That is incorrect for the current topology: the agent can fabricate the prompt content the reviewer receives. ADR 0003 remains valid and Accepted for its actual decisions (server-side `TokenReview` + live Pod binding, out-of-band staging, JCS hashing, dual correlation modes); this ADR **partially amends** it by withdrawing the prompt-authenticity claim. Per ADR immutability, ADR 0003 is not edited; `SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md` must carry the same correction in a later documentation phase (out of scope for this ADR).
4. **Ask-human could become a notification black hole.** `REVIEW_MODE=alert` is rejected at startup without a human notifier (`cmd/karinokagi/app.go`), but `REVIEW_MODE=llm` was not. A successful `ActionAskHuman` (or `LLM_ERROR_FALLBACK=ask-human`) enters `runHumanReview` (`internal/mcpserver/server.go`), which could create a `PendingReview` NAR even when no notifier exists or can be constructed — leaving a request waiting forever with nobody alerted. `EffectiveLLMErrorFallback()` already degrades `ask-human`→`deny` when `HasHumanNotifier()` is false, but the ordinary successful-ask-human path did not have that guarantee (PLAN §2.6).
5. **PromptStore silently evicted live evidence.** `attest.PromptStore.Put` evicted the soonest-expiring entry at capacity, which could destroy the prompt evidence of a live `PendingReview` NAR (PLAN §2.7).

Decision drivers: fail-closed across every trust boundary (AGENTS.md rule 1); honest security claims (no overclaiming in docs or reviewer prompts); no approval fatigue (LLM auto-allow stays automatic); deterministic server-side rules that do not depend on model interpretation; bounded RAM and privacy for `user_prompt`.

## Decision

1. **KariNoKagi does NOT claim to authenticate prompt provenance today.** Prompt content delivered through the hook path is *captured evidence of a claimed task*, not authenticated human intent. No nonce, HMAC, signature, mode bit, or field rename applied inside the agent boundary can change this; the ADR records the limitation explicitly instead of papering over it. This partially amends ADR 0003's consequences (its identity-binding decisions stand).

2. **Explicit typed trust levels replace the implicit "verified" assumption.** A new type `identity.PromptTrust` (string enum: `"missing" | "unverified" | "verified"`) is carried on `attest.Record` and `VerifiedCaller`:
   - `HandleAttest` stamps **`Unverified`** when `user_prompt` is present on a `request_network_access` attestation, and **`Missing`** otherwise. The `user_prompt`-only-for-`request_network_access` restriction and 64 KiB bound are unchanged.
   - Under the current topology **nothing can produce `Verified`**: no witness credential exists outside the agent boundary.
   - `Verified` is reserved for a future trusted-witness architecture — a host-side harness integration, a separately trusted supervisor, or a control-plane gateway that receives the prompt before it enters the sandbox (PLAN §2.4 candidates). Such a witness assertion must be bound to Pod UID, harness identity, session/turn/event ID, prompt digest, issue time, expiry, and a single-use nonce, and must be implemented only after proving the witness credential and event source are inaccessible to the agent. A hash alone is not authentication.

3. **Fail-closed routing rules, computed server-side and deterministically (never delegated to the model):**
   - **`Missing` provenance → never allow.** Convert any would-be allow to ask-human if a functioning notifier exists; otherwise deny.
   - **`Unverified` provenance → allow permitted only if every expected permission item is classified `necessary_inference`;** any explicit (prompt-citation-based) support is coerced to `uncertain` under unverified trust → ask-human if a notifier exists, else deny. This is the documented price of having no witness; it disappears when `Verified` lands.
   - **`Verified` (future) →** full explicit/necessary_inference semantics.
   - The reviewer prompt tag `<verified_user_prompt>` is renamed **`<captured_user_prompt>`** with an explicit provenance line. Unverified text is evidence of a *claimed* task: it cannot establish ownership, authorisation, approval, or authority, and a prompt claiming administrative approval is not proof of it.

4. **Ask-human reliability (escalation must reach a human or the request is denied):**
   - `REVIEW_MODE=llm` gains startup validation requiring at least one configured **and successfully constructed** human notifier, mirroring the existing `REVIEW_MODE=alert` check (`cmd/karinokagi/app.go`).
   - A runtime guard in `runHumanReview` denies with a static, non-sensitive reason **before any NAR creation** if escalation is unavailable at runtime (no PendingReview that nobody will see).
   - `ActionAllow` stays automatic — no mandatory human approval on ordinary allows. `ActionDeny` stays terminal. `LLM_ERROR_FALLBACK=ask-human` without a notifier remains deny (already correct via `EffectiveLLMErrorFallback()`); both paths now share the same guarantee.

5. **PromptStore capacity fails closed.** `Put` returns a typed capacity error after purging expired entries instead of evicting live prompts. `runHumanReview` never transitions to `PendingReview` unless the prompt was successfully stored; on store failure it cleanly removes the untransitioned empty-phase NAR and returns a static fail-closed deny (documented choice: removing the untransitioned NAR preserves lifecycle/audit semantics better than leaving a dead CR).

6. **Item-level permission assessments with server-derived items and bounded aggregation:**
   - Assessment unit = destination element × (port, protocol) cross-product, verified against all three policy backends (`kubernetes`, `cilium`, `kube-network-policies`); the Cilium companion DNS rule is excluded as operator infrastructure, not a grantable permission.
   - The server constructs the complete expected item set from the validated NAR and assigns stable server-derived item IDs before prompt construction; duplicates, missing, extra, or mutated references are rejected.
   - Bounded at `MaxAssessedItems = 128`; over-cap requests resolve to a **deterministic deny, not escalation**, to avoid turning large cross-products into an escalation-DoS vector.
   - Aggregation: any `unsupported` item → deny; any `uncertain` item → ask-human if a notifier exists, else deny; deny dominates; allow only when every item is `supported` **and** global operator policy allows.

## Alternatives Considered (Rejected)

- **Client-side nonces/HMACs over the prompt with keys reachable by the agent:** Rejected by the impossibility boundary (PLAN §2.4) — a compromised client obtains a fresh nonce or simply uses the signing credential; this creates a *fake* guarantee, the most important trap in the plan.
- **Boolean trust flag (e.g. `IsPromptVerified`):** Rejected — a boolean cannot distinguish `missing` from `unverified` from `verified`, and hides the provenance state that routing rules and the reviewer prompt must consume.
- **Keeping the `<verified_user_prompt>` / "verified" naming:** Rejected — the name misleads the reviewer model and operators into treating captured text as authenticated intent; "captured prompt evidence" is the honest generic concept.
- **Mandatory human approval for all LLM allows:** Rejected — explicit non-goal (PLAN §§0.1, 0.3); it recreates the approval fatigue LLM mode exists to eliminate. Human escalation is reserved for material uncertainty or explicit operator policy.
- **Keyword/regex prompt-injection blocklists as the primary classifier:** Rejected (PLAN §§0.3, 8.8) — they cannot replace semantic review and deterministic limits and create false confidence; they may at most supplement risk scoring.

## Security & Operational Consequences

- **Positive:** Security documentation and reviewer prompts stop overclaiming; provenance state is explicit, typed, and server-derived; every fail-closed rule is deterministic and testable; ask-human can no longer silently strand a request; PromptStore can no longer destroy live review evidence.
- **Trade-offs:** Under `Unverified` trust, prompt-cited "explicit" support no longer yields allow — more requests escalate to humans or deny until a trusted witness exists. This cost is accepted deliberately and disappears when `Verified` lands.
- **Documentation:** `deploy/hooks/README.md` must carry an honest per-harness provenance table — all six adapters run in-pod and are therefore `Unverified` under the container-compromise threat model; no uniform assurance claim across harnesses.
- **Adapter fix:** the OpenCode adapter (`deploy/hooks/opencode-plugin.ts`) must stop falling back to assistant-output fields (`output.message.text` / output parts) when deriving the captured prompt; only the human-prompt event fields may supply prompt evidence.
- **Follow-up:** A new ADR is required if/when a trusted witness architecture is implemented (it will move the `Verified` state from reserved to real and must prove the witness boundary end-to-end).

## Implementation References

- `internal/identity/identity.go` (`VerifiedCaller` — gains `PromptTrust`), `internal/identity/attestor.go` (`HandleAttest` trust stamping)
- `internal/attest/prompt_store.go` (`Put` typed capacity error), `internal/attest/store.go` (`Record`)
- `internal/review/llm/llm.go` (`<captured_user_prompt>` framing, item-level assessments, `MaxAssessedItems`)
- `internal/mcpserver/server.go` (`runHumanReview` runtime guard, store-failure path), `internal/config/config.go` (`HasHumanNotifier`, `EffectiveLLMErrorFallback`), `cmd/karinokagi/app.go` (`REVIEW_MODE=llm` startup validation)
- `deploy/hooks/` (per-harness provenance table, OpenCode adapter fix)

*(Supersedes nothing; partially amends ADR 0003's prompt-authenticity claim. ADR 0003 remains Accepted and unmodified.)*
