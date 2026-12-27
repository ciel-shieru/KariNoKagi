# KariNoKagi Reference Harness Hooks

All 6 supported AI agent harnesses share a single fail-closed helper script ([`karinokagi-hook.sh`](./karinokagi-hook.sh)) to eliminate duplicated security logic.

## Security Properties

- **Local-only prompt staging (`prompt-submit`)**: Creates `/tmp/karinokagi` with `0700` and `/tmp/karinokagi/<session_id>.prompt` with `0600` (`umask 077`, atomic temp-file swap, symlink rejection) and makes **zero** network calls.
- **Strict `SESSION_ID` sanitization**: Rejects empty values, `/`, `\`, `..`, leading dots, whitespace, and non-`[A-Za-z0-9._-]` characters fail-closed (exit 2).
- **Tool-filtered attestation (`pre-tool-use`)**: Matches only `^(mcp__karinokagi__|karinokagi_)?(request|list_active|list_denied|list_expired|revoke)_network_access$`. Reads and transmits `user_prompt` **only** when the tool ends with `request_network_access` (never on `list_*` or `revoke_network_access`).
- **Token hygiene & fail-closed HTTP**: Reads `/var/run/secrets/karinokagi/token`, passes `Authorization: Bearer <jwt>` to `curl` over `/dev/fd/3` (keeping tokens out of `/proc/<pid>/cmdline`), enforces connect/request timeouts, and exits non-zero (exit `2`) on any error.
- **Prompt shredding & lifecycle revocation (`turn-end`, `session-end`)**: Overwrites/deletes `/tmp/karinokagi/<session_id>.prompt` unconditionally before calling `POST /api/v1/lifecycle/turn-end` or `/session-end`.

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
- `KARINOKAGI_CACERT` (optional CA bundle path for HTTPS)

## Running Tests

```bash
bash deploy/hooks/test_hooks.sh
```
