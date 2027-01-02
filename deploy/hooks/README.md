# KariNoKagi Reference Harness Hooks

All 6 supported AI agent harnesses share a single fail-closed helper script ([`karinokagi-hook.sh`](./karinokagi-hook.sh)) to eliminate duplicated security logic. The adapters stay thin: every security-critical decision (field extraction, staging, size bounds, correlation, deletion, attestation HTTP) lives in the shared script or in one documented adapter-specific mapping.

## Security Properties

- **Local-only prompt staging (`prompt-submit`)**: Creates `0700` prompt dir and `0600` staged prompt file (`umask 077`, atomic `mktemp`+rename, symlink/directory rejection) and makes **zero** network calls.
  - **Exact-field extraction**: only the audited human field `prompt` is accepted from the `UserPromptSubmit` payload (absent/non-string => exit 2). Assistant-ish fallbacks (`.message`, `.input.prompt`, ...) were removed (PLAN 2.8/3.2.2/3.2.10): model output must never be attested as human intent.
  - **Empty fail-closed**: empty or whitespace-only prompts exit 2; nothing is staged or transmitted (PLAN 3.1.5/3.2.6).
  - **Size bound & pre-tool-use re-validation (H4a)**: `KARINOKAGI_MAX_PROMPT_BYTES` (default `65536`, matching the server's `maxUserPromptBytes` in `internal/identity/attestor.go`) and non-empty/non-whitespace validation are enforced via shared `validate_prompt_file_content` BOTH before staging in `prompt-submit` AND under lock before reading/transmitting in `pre-tool-use`: oversized or tampered staged files exit 2 with zero network calls and zero temp litter (PLAN 3.2.7). All large JSON payloads (`payload`, `tool_input`, `user_prompt`) travel over stdin/files rather than CLI argv (zero Linux `MAX_ARG_STRLEN` hazard).
- **Strict `SESSION_ID` & `TURN_ID` sanitization**: Rejects empty values, `/`, backslash, `..`, leading dots, `@`, whitespace, control characters, and non-`[A-Za-z0-9._-]` characters fail-closed (exit 2). Non-string `turn_id` values also fail closed (exit 2).
- **Portable locking & `@`-keyed per-turn isolation (H4b)**:
  - All staging, attestation prompt reads, turn-counter updates, and cleanup critical sections serialize on `<prompt_dir>/.karinokagi.lock` (never unlinked to avoid `flock` inode races), using `flock -x -w 10` when available and falling back to an atomic `mkdir` spin-lock (10s timeout, fail closed exit 2). The lock is **always** released before any HTTP call.
  - When an optional per-turn identifier (`.turn_id` / `.turnId` / `.message_id` / `.messageID`) is provided, the prompt is staged to `<session_id>@<turn_id>.prompt`, mathematically disjoint from unkeyed `<session_id>.prompt` and sibling dot-containing sessions (e.g. `foo@bar.prompt` cannot collide with `foo.bar.prompt`).
  - `pre-tool-use` resolves `<sid>@<tid>.prompt` strictly when keyed; when unkeyed, it resolves the single unambiguous active prompt file (`<sid>.prompt` or a single `<sid>@*.prompt`) and fails closed (exit 2) if `>= 2` concurrent active prompt files exist for the session.
  - `turn-end` shreds ONLY `<sid>@<tid>.prompt` when keyed. When unkeyed, it applies the lock-serialized `<sid>.turn` counter (`pending == 1` => shred + remove marker; `pending > 1` => decrement & keep) for unkeyed staging, shreds a single unambiguous keyed file if no unkeyed file exists, or warns and leaves multiple keyed files in place. `session-end` always purges ALL session evidence (`<sid>.prompt`, all `<sid>@*.prompt`, and `<sid>.turn`).
- **Tool-filtered attestation (`pre-tool-use`)**: Matches only `^(mcp__karinokagi__|karinokagi_)?(request|list_active|list_denied|list_expired|revoke)_network_access$`. Reads and transmits `user_prompt` **only** when the tool ends with `request_network_access` (never on `list_*` or `revoke_network_access`).
- **Token hygiene & fail-closed HTTP**: Reads `/var/run/secrets/karinokagi/token`, passes `Authorization: Bearer <jwt>` to `curl` over `/dev/fd/3` (keeping tokens out of `/proc/<pid>/cmdline`), enforces connect/request timeouts, and exits non-zero (exit `2`) on any error.
- **Deletion guarantees (honest wording)**: overwrite + `shred`/unlink of staged prompts is **best-effort removal, NOT guaranteed secure erasure**. Shred semantics do not hold on SSDs, copy-on-write, overlay, or memory-backed (tmpfs/RAM) filesystems — old blocks may survive at physically different locations. The primary controls are: minimal persistence (RAM-only server-side storage, bounded local lifetime), restricted access (`0700` dir / `0600` file), and turn/session-end removal. No claim of cryptographic erasure is made (PLAN 5.7 / watch-out 19).

## Per-Harness Prompt Provenance (PLAN 5.7, watch-out 24, ADR 0016)

No uniform assurance claim is made across harnesses. **Every adapter runs inside the agent Pod**, so under a container-compromise threat model an attacker can read the staged prompt, replace it, forge hook events, and submit `/api/v1/attest` with the Pod's own credential. Per [ADR 0016](../../.agents/docs/adr/0016-prompt-provenance-trust-levels-and-fail-closed-reviewer-escalation.md) the server stamps all such prompts **`unverified`** (never `verified`); under unverified trust the reviewer may only allow items classified `necessary_inference`, everything else escalates to a human or denies. This is the PLAN 2.4 impossibility boundary, not an implementation gap.

| Harness | User-prompt event | Exact human field | Once per turn? | Forgeable from agent sandbox? | Missing / oversized behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Claude Code | `UserPromptSubmit` hook (fires per submitted prompt — including Claude-initiated turns: scheduled tasks, subagent reports, cross-session messages) | `prompt` (documented: "UserPromptSubmit hooks receive the `prompt` field containing the submitted text"; see [hooks reference](https://code.claude.com/docs/en/hooks)) | Yes per prompt submission; payload carries `session_id`, no turn id | Yes (in-pod) => trust `unverified` | missing/non-string `prompt` => exit 2 (Claude Code rejects the prompt); oversized => exit 2 before staging, nothing transmitted |
| Qwen Code | `UserPromptSubmit` (same wiring as Claude Code family, `--format=qwen`) | `prompt` per the audited per-harness mapping (planner audit, PLAN 5.7) | Yes per prompt submission | Yes (in-pod) => trust `unverified` | same fail-closed behavior via the shared hook |
| Codex | `UserPromptSubmit` (same wiring, `--format=codex`) | `prompt` per the audited per-harness mapping (planner audit, PLAN 5.7) | Yes per prompt submission | Yes (in-pod) => trust `unverified` | same fail-closed behavior via the shared hook |
| DeepSeek Harness | `UserPromptSubmit` (same wiring, `--format=deepseek`; tool correlation via `(tool_name, canonical_input_hash)`) | `prompt` per the audited per-harness mapping (planner audit, PLAN 5.7) | Yes per prompt submission | Yes (in-pod) => trust `unverified` | same fail-closed behavior via the shared hook |
| Hermes Agent | `on_user_prompt(session_id, prompt, turn_id=None)` plugin callback (wired by the host harness) | caller-supplied `prompt` parameter (plus optional `turn_id` for `@`-keyed isolation) — a function argument, not a witnessed harness event | Depends on host wiring; caller decides | Yes — any caller in the Pod can pass any prompt => trust `unverified` | empty/oversized rejected by the shared hook (exit 2, exception raised in Python) |
| OpenCode | `chat.message` plugin hook | Priority 1: explicit `input.prompt`/`input.text` (wrapper/test integrations; non-string throws without fallback). Priority 2: stock OpenCode `output` (`message.role === "user"`, `sessionID` cross-checked, strictly filtered `parts` where `type === "text"`, `synthetic !== true`, `ignored !== true`; `output.message.text` is NEVER consulted). Forwards optional `turn_id ?? messageID`. | Fires once per received user message (`messageID` available on `chat.message`, not on stock `tool.execute.before`) | Yes (in-pod) => trust `unverified` | non-user role, `sessionID` mismatch, non-string explicit field, or zero non-synthetic/non-ignored human text parts => throw fail-closed; queued concurrent turns without per-tool `messageID` fail closed on `pre-tool-use`; empty/oversized rejected by shared hook |

### OpenCode `chat.message` field-mapping verification (PLAN 2.8 / 3.2, watch-out 24, H4c)

Verified against the supported OpenCode plugin API (`@opencode-ai/plugin`, v1.18.x stable series; repo now `anomalyco/opencode`, formerly `sst/opencode`):

1. `Hooks["chat.message"]` signature — `input` carries `sessionID`, `agent?`, `model?`, `messageID?`, `variant?`; `output` carries `{ message: UserMessage; parts: Part[] }`. **There is no `prompt` or `text` field in the stock hook input.** Source: https://github.com/anomalyco/opencode/blob/v1.18.23/packages/plugin/src/index.ts
2. `UserMessage` (SDK generated type) has fields `id`, `sessionID`, `role: "user"`, `time`, `summary?`, `agent`, `model`, `system?`, `tools?` — **no `text` field**. The adapter NEVER consults `output.message.text`. Source: https://github.com/anomalyco/opencode/blob/v1.18.23/packages/sdk/js/src/gen/types.gen.ts
3. The hook is triggered in `session/prompt.ts` when a new user message is received, with `output.message` = the user message info (`role: "user"`) and `output.parts` = resolved parts. Those parts mix human-typed text with system-injected synthetic parts (`synthetic: true`, e.g. tool summaries, agent hints), ignored parts (`ignored: true`), and non-text parts (`type: "file"`, etc.). Source: https://github.com/anomalyco/opencode/blob/v1.18.23/packages/opencode/src/session/prompt.ts

**Implementation (`extractHumanPrompt` in `opencode-plugin.ts`)**:
- **Priority 1**: If `input.prompt` or `input.text` is explicitly supplied, it must be a `string` (otherwise throws fail-closed without falling through to `output`).
- **Priority 2 (stock OpenCode)**: Requires `output.message.role === "user"`, cross-checks `output.message.sessionID` against `input.sessionID` when both are non-empty, NEVER reads `output.message.text`, and retains ONLY parts matching `type === "text"`, `synthetic !== true`, and `ignored !== true`, joined with `"\n"`. If no non-empty human text parts remain, throws fail-closed (never stages `""`).
- **Queued-message fail-closed behavior**: `chat.message` forwards `input.turn_id ?? input.messageID` so each stock OpenCode turn stages to `<sessionID>@<messageID>.prompt`. Because stock OpenCode's `tool.execute.before` does not carry `messageID`, a single active turn resolves unambiguously while **two or more concurrently queued messages fail closed** (`ambiguous concurrent active turns`) until a keyed `turn-end` or `session.deleted` clears them. As with all in-pod hooks, the server stamps these prompts `unverified` (ADR 0016).

### Cross-turn risks & mitigations

- **Keyed per-turn isolation (`@`-delimited)**: When a harness supplies `turn_id` / `turnId` / `message_id` / `messageID` (Hermes optional `turn_id`, OpenCode `messageID`), each turn stages to `<session_id>@<turn_id>.prompt` — disjoint from unkeyed `<session_id>.prompt` and sibling dot-containing session IDs (`foo@bar.prompt` vs `foo.bar.prompt`). Keyed `turn-end` removes only its own file; unkeyed `pre-tool-use` fails closed whenever `>= 2` active prompt files exist for the same session.
- **Delayed Stop erasing a newer turn (unkeyed harnesses)**: Mitigated by the lock-serialized `<session_id>.turn` counter (see Security Properties). Stop payloads carry no turn identity in the Claude-family harnesses, so this is a mitigation, not a cryptographic proof.
- **Process locking & residual same-UID race**: All prompt-directory mutations, counter updates, and pre-tool-use reads are serialized under `<prompt_dir>/.karinokagi.lock` (`flock` or portable `mkdir` fallback, always released before HTTP), eliminating concurrent hook race conditions and lost counter updates. A malicious same-UID process that bypasses the lock could still swap files between check and open (`O_NOFOLLOW`/`openat2` cannot be expressed in bash+curl); that residual threat is accepted under the PLAN 2.4 impossibility boundary because a same-UID process can already read the staged prompt and hook credential directly.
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
- `KARINOKAGI_MAX_PROMPT_BYTES` (default: `65536`; staging and pre-tool-use size bound matching the server's `maxUserPromptBytes`)
- `KARINOKAGI_CACERT` (optional CA bundle path for HTTPS)

## Running Tests

```bash
bash deploy/hooks/test_hooks.sh
```

The suite includes the original 12 suites plus the PLAN Stage B §3.2 & Phase 4 part-2 suites (15), covering exact-field capture, no-assistant-fallback, capture-before-tool, turn cross-association, same-turn concurrency, malformed-event fail-closed, empty/whitespace/oversized prompt rejection (at both staging and `pre-tool-use`, plus zero `MAX_ARG_STRLEN`), symlink/race extensions, turn-end vs session-end scoping, blocking behavior, reserved-field rejection, missing-prompt fail-closed for all output formats, `@`-keyed per-turn isolation + portable `flock`/`mkdir` lock stress + Hermes optional `turn_id`, and stock OpenCode `UserMessage` part filtering + negative fail-closed cases.
