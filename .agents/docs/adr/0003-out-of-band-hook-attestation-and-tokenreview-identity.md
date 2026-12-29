# ADR 0003: Out-of-Band Harness Hook Attestation & Server-Side `TokenReview` Identity Binding

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §§3.2–3.3, 4, [`REVIEWER-FOUNDATION.md`](../REVIEWER-FOUNDATION.md), [`REVIEWER-SEC.md`](../REVIEWER-SEC.md), [`ADR 0001`](./0001-active-active-ha-and-ram-peer-mesh.md)

## Context

AI agent harnesses (Claude Code, Qwen Code, Codex, DeepSeek Harness, Hermes Agent, OpenCode) often connect to KariNoKagi's `/mcp` endpoint through a shared MCP aggregator such as ToolHive `vmcp`, which strips or normalizes client transport metadata and prevents direct per-pod bearer token injection on `/mcp` requests. Furthermore:

1. An agent running inside a pod may be prompt-injected and therefore **cannot be trusted** to self-report its pod identity, session ID, or the human user's original prompt.
2. Sending every user prompt off-pod on `UserPromptSubmit` would leak unrelated private conversations to the controller even when no network egress is ever requested.
3. Harnesses differ in capabilities: some (`Claude Code`, `Qwen Code`, `Hermes`, `OpenCode`) support `PreToolUse` input rewriting (`updatedInput`), while others (`DeepSeek Harness`) forward the model's `tool_input` verbatim to `/mcp`.

## Decision

1. **Abstract caller identity behind `identity.Resolver` (`internal/identity/identity.go`):**
   - MCP handlers depend solely on `ResolveMCPCall(ctx, r, toolName, rawArgs)` and `ResolveDirectToken(ctx, bearerToken)` returning `*VerifiedCaller` (`Namespace`, `PodName`, `PodUID`, `PodID`, `ServiceAccount`, `SessionID`, and RAM-only `UserPrompt` redacted in `LogValue`/`String`/`GoString`).

2. **Server-Side `TokenReview` + Live Pod UID-to-`pod-id` Binding (Layers 2 & 3):**
   - `ResolveDirectToken` validates the rotated projected JWT (`/var/run/secrets/karinokagi/token`, `expirationSeconds` in `600..3600`, default `900`, keeping `automountServiceAccountToken: false` viable) via Kubernetes `TokenReview` with `Spec.Audiences: cfg.AllowedAudiences` (verifying `Authenticated == true`, matching audience in response, and bounded `MaxBearerTokenBytes = 16384`).
   - Parses `system:serviceaccount:<ns>:<sa>`, enforces `cfg.IsAuthorizedSubject(ns, sa)`, extracts `pod-name` and `pod-uid` from `status.user.extra`, fetches `Pod(ns, podName)` from the informer cache (falling back to uncached `APIReader` on miss or UID mismatch), and asserts `pod.UID == tokenPodUID`, `pod.DeletionTimestamp == nil`, `pod.Status.Phase == Running`, `enrolled == "true"`, and a valid lowercase UUIDv4 `pod-id` read exclusively server-side. Client IP, headers, and tool args are never trusted for identity.

3. **Default `OutOfBandHookAttestor` + Local RAM Prompt Staging (`internal/identity/attestor.go`, `internal/attest/`, `deploy/hooks/`):**
   - **`UserPromptSubmit`:** `karinokagi-hook.sh` (`set -euo pipefail`, `umask 077`, strict allowlist `SESSION_ID` rejecting `/`, `\`, `..`, leading dots, symlink/directory guards, `mv -f -T`) stages the current turn's prompt locally in container RAM tmpfs (`/tmp/karinokagi/${SESSION_ID}.prompt`) with **zero network calls**.
   - **`PreToolUse` (filtered strictly to KariNoKagi's 5 tools):** Reads the rotated JWT via fd-3 `curl --config` (never exposing bearer tokens on `/proc/<pid>/cmdline`), rejects any model-supplied pre-set `_attestation_id` fail-closed (both in `karinokagi-hook.sh` exit `2` and in `HandleAttest` HTTP `400`), attaches `user_prompt` **only** for `request_network_access`, and sends `POST /api/v1/attest`.
   - **RFC 8785 JCS Canonical Hashing (`internal/attest/canonical.go`):** Normalizes tool names (stripping `mcp__karinokagi__` / `karinokagi_` prefixes and validating against the exact 5 tools), rejects unpaired UTF-16 surrogate `\uD800..\uDFFF` escapes before `encoding/json` decoding (preventing `U+FFFD` hash collisions), strips optional top-level `_attestation_id` on MCP consumption, and computes a deterministic UTF-16-sorted JCS SHA-256 hash.
   - **Dual Correlation Modes:** Harnesses supporting `updatedInput` inject `"_attestation_id"` (128-bit CSPRNG hex) for exact O(1) lookup (burning the record on tamper mismatch); hash-only harnesses (`DeepSeek`) correlate via 2-phase non-destructive `(tool_name, canonical_input_hash)` inspection across local + all peer replicas, failing closed (`ErrHashCollision`) if `>= 2` distinct `PodUID`s collide.
   - **`Stop` / `SessionEnd`:** Shreds/deletes the local prompt file and calls `POST /api/v1/lifecycle/{turn-end,session-end}` (including fail-closed OpenCode `session.deleted` handling of `properties.info.id`).

## Alternatives Considered

- **Trusting MCP HTTP headers (`X-Forwarded-For`, custom pod headers, or MCP tool args):** Trivially spoofable by prompt-injected agents or collapsed by MCP aggregators (`vmcp`).
- **Direct mTLS client certificates from agent pods to `/mcp`:** Breaks when traffic traverses ToolHive `vmcp` or standard HTTP MCP proxies and still cannot supply a verified `user_prompt` from outside the model's context.
- **Sending `UserPromptSubmit` directly to KariNoKagi on every turn:** Leaks unrelated user prompts off-pod and creates unnecessary controller load.

## Security & Operational Consequences

- **Positive:** Works uniformly across 6 harnesses and behind MCP aggregators; zero unrelated user prompts ever leave the pod; attacker-controlled agents cannot forge pod identity or fabricate `<verified_user_prompt>`; pluggable behind `identity.Resolver` if native MCP auth extensions mature later.
- **Trade-offs:** Requires installing lightweight harness hook configs in enrolled agent pods; `DeepSeek`-style hash-only calls fail closed under simultaneous identical-argument requests from two distinct pods (by design).

## Implementation References

- `internal/identity/identity.go` (`VerifiedCaller`, `Resolver`, `ResolveDirectToken`), `internal/identity/attestor.go` (`OutOfBandHookAttestor`, `HandleAttest`, `ResolveMCPCall`)
- `internal/attest/canonical.go` (`NormalizeToolName`, `CanonicalizeJSON`, `CanonicalizeAndHash`, `rejectUnpairedSurrogates`), `internal/attest/store.go`
- `deploy/hooks/karinokagi-hook.sh`, `deploy/hooks/opencode-plugin.ts`, `deploy/hooks/hermes_plugin.py`, `deploy/hooks/*.json`, `deploy/hooks/test_hooks.sh`
