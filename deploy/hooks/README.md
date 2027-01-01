# KariNoKagi Reference Harness Hooks

All 6 supported AI agent harnesses share a single fail-closed helper script ([`karinokagi-hook.sh`](./karinokagi-hook.sh)) to eliminate duplicated security logic. The adapters stay thin: every security-critical decision (field extraction, staging, size bounds, correlation, deletion, attestation HTTP) lives in the shared script or in one documented adapter-specific mapping.

## Security Properties

- **Local-only prompt staging (`prompt-submit`)**: Creates `0700` prompt dir and `<session_id>.prompt` with `0600` (`umask 077`, atomic `mktemp`+rename, symlink rejection) and makes **zero** network calls.
  - **Exact-field extraction**: only the audited human field `prompt` is accepted from the `UserPromptSubmit` payload (absent/non-string => exit 2). Assistant-ish fallbacks (`.message`, `.input.prompt`, ...) were removed (PLAN 2.8/3.2.2/3.2.10): model output must never be attested as human intent.
  - **Empty fail-closed**: empty or whitespace-only prompts exit 2; nothing is staged or transmitted (PLAN 3.1.5/3.2.6).
  - **Size bound**: `KARINOKAGI_MAX_PROMPT_BYTES` (default `65536`, matching the server's `maxUserPromptBytes` in `internal/identity/attestor.go`) is enforced BEFORE staging: oversized => exit 2, nothing staged, no network call, no temp litter (PLAN 3.2.7).
- **Strict `SESSION_ID` sanitization**: Rejects empty values, `/`, backslash, `..`, leading dots, whitespace, and non-`[A-Za-z0-9._-]` characters fail-closed (exit 2).
- **Tool-filtered attestation (`pre-tool-use`)**: Matches only `^(mcp__karinokagi__|karinokagi_)?(request|list_active|list_denied|list_expired|revoke)_network_access$`. Reads and transmits `user_prompt` **only** when the tool ends with `request_network_access` (never on `list_*` or `revoke_network_access`).
- **Token hygiene & fail-closed HTTP**: Reads `/var/run/secrets/karinokagi/token`, passes `Authorization: Bearer <jwt>` to `curl` over `/dev/fd/3` (keeping tokens out of `/proc/<pid>/cmdline`), enforces connect/request timeouts, and exits non-zero (exit `2`) on any error.
- **Turn correlation (`turn-end`)**: `prompt-submit` stages a per-session staged-turn marker `<session_id>.turn` (0600 sequence counter). `turn-end` deletes the staged prompt only while the counter is exactly `1`; if a newer turn was staged, the counter decrements (each Stop ends one turn) but the possibly-newer evidence is kept, so a delayed Stop for an earlier turn cannot erase a newer turn's prompt (PLAN 3.2.4). `session-end` always purges ALL of the session's evidence (prompt + marker).
- **Deletion guarantees (honest wording)**: overwrite + `shred`/unlink of staged prompts is **best-effort removal, NOT guaranteed secure erasure**. Shred semantics do not hold on SSDs, copy-on-write, overlay, or memory-backed (tmpfs/RAM) filesystems — old blocks may survive at physically different locations. The primary controls are: minimal persistence (RAM-only server-side storage, bounded local lifetime), restricted access (`0700` dir / `0600` file), and turn/session-end removal. No claim of cryptographic erasure is made (PLAN 5.7 / watch-out 19).

## Per-Harness Prompt Provenance (PLAN 5.7, watch-out 24, ADR 0014)

No uniform assurance claim is made across harnesses. **Every adapter runs inside the agent Pod**, so under a container-compromise threat model an attacker can read the staged prompt, replace it, forge hook events, and submit `/api/v1/attest` with the Pod's own credential. Per [ADR 0014](../../.agents/docs/adr/0014-prompt-provenance-trust-levels-and-fail-closed-reviewer-escalation.md) the server stamps all such prompts **`unverified`** (never `verified`); under unverified trust the reviewer may only allow items classified `necessary_inference`, everything else escalates to a human or denies. This is the PLAN 2.4 impossibility boundary, not an implementation gap.

| Harness | User-prompt event | Exact human field | Once per turn? | Forgeable from agent sandbox? | Missing / oversized behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Claude Code | `UserPromptSubmit` hook (fires per submitted prompt — including Claude-initiated turns: scheduled tasks, subagent reports, cross-session messages) | `prompt` (documented: "UserPromptSubmit hooks receive the `prompt` field containing the submitted text"; see [hooks reference](https://code.claude.com/docs/en/hooks)) | Yes per prompt submission; payload carries `session_id`, no turn id | Yes (in-pod) => trust `unverified` | missing/non-string `prompt` => exit 2 (Claude Code rejects the prompt); oversized => exit 2 before staging, nothing transmitted |
| Qwen Code | `UserPromptSubmit` (same wiring as Claude Code family, `--format=qwen`) | `prompt` per the audited per-harness mapping (planner audit, PLAN 5.7) | Yes per prompt submission | Yes (in-pod) => trust `unverified` | same fail-closed behavior via the shared hook |
| Codex | `UserPromptSubmit` (same wiring, `--format=codex`) | `prompt` per the audited per-harness mapping (planner audit, PLAN 5.7) | Yes per prompt submission | Yes (in-pod) => trust `unverified` | same fail-closed behavior via the shared hook |
| DeepSeek Harness | `UserPromptSubmit` (same wiring, `--format=deepseek`; tool correlation via `(tool_name, canonical_input_hash)`) | `prompt` per the audited per-harness mapping (planner audit, PLAN 5.7) | Yes per prompt submission | Yes (in-pod) => trust `unverified` | same fail-closed behavior via the shared hook |
| Hermes Agent | `on_user_prompt(session_id, prompt)` plugin callback (wired by the host harness) | caller-supplied `prompt` parameter — a function argument, not a witnessed harness event | Depends on host wiring; caller decides | Yes — any caller in the Pod can pass any prompt => trust `unverified` | empty/oversized rejected by the shared hook (exit 2, exception raised in Python) |
| OpenCode | `chat.message` plugin hook | **No provably human field exists in the documented API** — see verification below; adapter accepts only explicitly supplied `input.prompt`/`input.text` and throws otherwise | Fires once per received user message | Yes (in-pod) => trust `unverified` | no human field => throw (fail closed, turn blocked); empty/oversized rejected by the shared hook |

### OpenCode `chat.message` field-mapping verification (PLAN 2.8 / 3.2, watch-out 24)

Verified against the supported OpenCode plugin API (`@opencode-ai/plugin`, v1.18.x stable series; repo now `anomalyco/opencode`, formerly `sst/opencode`):

1. `Hooks["chat.message"]` signature — `input` carries `sessionID`, `agent?`, `model?`, `messageID?`, `variant?`; `output` carries `{ message: UserMessage; parts: Part[] }`. **There is no `prompt` or `text` field in the hook input.** Source: https://github.com/anomalyco/opencode/blob/v1.18.23/packages/plugin/src/index.ts
2. `UserMessage` (SDK generated type) has fields `id`, `sessionID`, `role: "user"`, `time`, `summary?`, `agent`, `model`, `system?`, `tools?` — **no `text` field**. The old adapter's `output?.message?.text` fallback was reading a field that does not exist in the API. Source: https://github.com/anomalyco/opencode/blob/v1.18.23/packages/sdk/js/src/gen/types.gen.ts
3. The hook is triggered in `session/prompt.ts` when a new user message is received, with `output.message` = the user message info and `output.parts` = resolved parts. Those parts **mix human-typed text with system-injected synthetic parts** (`synthetic: true`, e.g. "Called the Read tool with the following input: …", agent hints), so `parts`/`partsText` cannot be proven exclusively human-authored. Source: https://github.com/anomalyco/opencode/blob/v1.18.23/packages/opencode/src/session/prompt.ts

**Conclusion (recorded per PLAN 2.8)**: no documented `chat.message` field is provably and exclusively human-authored. The adapter therefore removed all `output.message.text` / parts fallbacks and silently-staged `""`; it accepts only explicitly supplied human input fields (`input.prompt ?? input.text`, used by integrations/tests that wrap OpenCode) and **throws fail-closed** when none is present — never staging assistant text and never staging an empty prompt. Against a stock OpenCode server this means the hook blocks the turn rather than attesting guessed content; that is the honest fail-closed outcome until a trusted witness boundary exists (ADR 0014).

### Cross-turn risks & mitigations

- **Delayed Stop erasing a newer turn**: mitigated by the staged-turn marker counter (see Security Properties). Stop payloads carry no turn identity in the Claude-family harnesses, so this is a mitigation, not a cryptographic proof.
- **Residual same-UID check-then-use race (accepted)**: the `-L`/`-f`/`-O` checks before `--rawfile` reads are not atomic with the open. A same-UID attacker who owns the prompt directory can still swap the file between check and open; fully closing that needs `O_NOFOLLOW`/`openat2`-style opens that bash+curl cannot express. Staging itself is safe against predictable-path races (`mktemp` inside the target dir + atomic rename). The marker counter is likewise read-modify-write. All of this is accepted under the PLAN 2.4 impossibility boundary: a same-UID process can already read the staged prompt and the hook credential directly.
- **Concurrent same-turn requests**: the staged prompt is read (not consumed) by each attestation, so all calls in one turn attach the same turn's prompt; server-side single-use ticket consumption prevents replay.

## Harness Files

| Harness | File | Correlation Mode |
| :--- | :--- | :--- |
| Claude Code | `claude-code.settings.json` | `updatedInput._attestation_id` |
| Qwen Code | `qwen-code.settings.json` | `updatedInput._attestation_id` |
| Codex | `codex.hooks.json` | `updatedInput._attestation_id` |
| DeepSeek Harness | `deepseek-harness.hooks.json` | `(tool_name, canonical_input_hash)` |
| Hermes Agent | `hermes_plugin.py` | `updated_input._attestation_id` |
| OpenCode | `opencode-plugin.ts` | `output.args._attestation_id` |

## Environment Variables

- `KARINOKAGI_URL` (default: `http://karinokagi.karinokagi.svc.cluster.local:8080`)
- `KARINOKAGI_TOKEN_FILE` (default: `/var/run/secrets/karinokagi/token`)
- `KARINOKAGI_PROMPT_DIR` (default: `/tmp/karinokagi`)
- `KARINOKAGI_MAX_PROMPT_BYTES` (default: `65536`; staging size bound matching the server's `maxUserPromptBytes`)
- `KARINOKAGI_CACERT` (optional CA bundle path for HTTPS)

## Running Tests

```bash
bash deploy/hooks/test_hooks.sh
```

The suite includes the original 12 suites plus the PLAN Stage B §3.2 part-2 suites (13), covering exact-field capture, no-assistant-fallback, capture-before-tool, turn cross-association, same-turn concurrency, malformed-event fail-closed, empty/oversized prompt rejection, symlink/race extensions, turn-end vs session-end scoping, blocking behavior, reserved-field rejection, and missing-prompt fail-closed for all output formats.
