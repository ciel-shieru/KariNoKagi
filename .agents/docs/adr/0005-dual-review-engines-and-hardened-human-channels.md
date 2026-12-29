# ADR 0005: Dual Review Engines (LLM & Human) & Hardened 6-Channel Notification Plane

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §8, [`REVIEWER-CORE.md`](../REVIEWER-CORE.md), [`ADR 0001`](./0001-active-active-ha-and-ram-peer-mesh.md)

## Context

After deterministic guardrails pass, KariNoKagi must obtain an authorization decision from either an automated Reviewer LLM (`REVIEW_MODE=llm`) or a human operator (`REVIEW_MODE=alert`, or LLM `ask-human` escalation) across diverse homelab/enterprise chat and push tools—many operating behind NAT/firewalls with zero public inbound ingress. This decision boundary faces acute adversarial threats:

1. **Prompt injection & log exfiltration:** An agent's justification is untrusted input that could attempt delimiter breakout, BPE invisible-character ASCII smuggling (`U+E0000..U+E007F`), or tricking the LLM into echoing `<verified_user_prompt>` into a JSON error field that gets logged.
2. **Callback token theft & state oracles:** Pre-checking phase/expiry before constant-time token comparison leaks CR state (`410` vs `403`); posting capability URLs into shared chat rooms leaks single-use tokens to non-allowlisted users and link-preview bots; link scanners following `GET` URLs could auto-approve requests.
3. **Cross-channel/cross-chat spoofing & long-poll breakage:** Sharing a short RPC timeout across 30s long-polls aborts idle Matrix `/sync` and Telegram `getUpdates` loops; missing `channel_id` / `chat.id` checks allow out-of-channel interactions to collide with tracked message IDs.

## Decision

1. **Prompt-Injection-Hardened LLM Auto-Reviewer (`internal/review/llm/llm.go`):**
   - Supports both OpenAI-compatible wire protocols (`LLM_API_MODE=chat_completions` with `json_schema` + optional `LLMJSONObjectFallback`, and `responses` with `text.format`) against any configurable `LLM_BASE_URL` (local `llmkube`/vLLM/llama.cpp, OpenRouter, OpenAI).
   - Embeds operator `LLM_SECURITY_POSTURE` (validated eagerly at startup when loaded from `LLM_SECURITY_POSTURE_FILE`) and isolates `<request_metadata>`, `<verified_user_prompt>`, and `<untrusted_agent_justification>` via `SanitizeUntrustedText`: escapes `&`, `<`, `>`, and fullwidth `＜`/`＞`, and strips ASCII control chars, Unicode `Cf` (Tag block `U+E0000..U+E007F`, Bidi overrides `U+202A..U+202E`/`U+2066..U+2069`, zero-width chars), and `U+2028`/`U+2029`.
   - Enforces strict JSON `{ "action": "allow"|"deny"|"ask-human", "justification": "..." }` with **static parse error strings** (never echoing raw LLM unknown keys or invalid actions into `slog` so `<verified_user_prompt>` cannot be reflected into logs), sanitizes/bounds `Decision.Justification` (`<= 2000` runes), fails closed on `finish_reason == "content_filter"`, disables HTTP redirects (`http.ErrUseLastResponse`), scrubs `*url.Error`, and routes all errors/timeouts through `cfg.EffectiveLLMErrorFallback()` (`ask-human` if a human provider is configured, otherwise `deny`—never `allow`).

2. **Signed Single-Use Human Coordinator & 2-Form Strict-CSP HTML Card (`internal/review/human/`):**
   - Generates 256-bit `crypto/rand` callback tokens (`GenerateCallbackToken`), storing only the hex SHA-256 hash in `status.callbackTokenHash` and clearing it immediately on decision or timeout.
   - `VerifyCallbackToken` performs `subtle.ConstantTimeCompare` **first** whenever `CallbackTokenHash` is present (and a dummy 64-byte compare otherwise), eliminating pre-token `410` expiry oracles.
   - `GET /review/{namespace}/{narName}?token=...` never mutates state (link-scanner safe), renders an auto-escaped `html/template` with strict headers (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`), and splits Approve and Deny into **two separate `<form>` elements** (preventing draft custom deny reasons from leaking into Approve or being silently discarded by a pre-checked preset radio).
   - `POST /api/v1/reviews/{namespace}/{narName}/decide` accepts token only via `Authorization: Bearer` or POST body (never query string), rejects simultaneous preset + custom reason (`ErrAmbiguousDenyReason` → `400`), maps `*http.MaxBytesError` to `413`, uses optimistic-concurrency `Status().Update` (`maxConflictRetries = 5`, returning conflict rather than false `ErrAlreadyDecided` if still `PendingReview`) so first valid decision across all channels wins atomically, clamps `ExpiresAt` to `MAX_GRANT_TTL`, and fires registered observers (`DeletePromptAll` + `UpdateAll` concurrently with independent `context.WithoutCancel` timeouts).

3. **6 Outbound Notification Channels (`internal/review/notifier/`):**
   - Common `Provider` / `UpdatableProvider` / `ConsumerProvider` interfaces coordinated by `Dispatcher` (with `ConsumerProvider` loops running under leader election so rooms never receive duplicate bot actions):
     1. **`webhook`:** JSON POST with `deny_reason_presets`, `review_card_url`, `decide_api_url`, `callback_token`, and optional `X-KariNoKagi-Signature-256` (`HMAC-SHA256`), never including `user_prompt`.
     2. **`ntfy`:** Bearer/Basic auth with 3-button `Actions` header (Approve HTTP POST, Quick-Deny preset HTTP POST, View Review Card).
     3. **`matrix`:** Continuwuity-compatible v3 room alerts omitting capability-bearing `ReviewCardURL` (preventing RBAC bypass by non-allowlisted room members or homeserver URL-preview crawlers), tracking strictly qualified `<namespace>/<name>` refs, filtering scrollback via `origin_server_ts < sentAtMs`, and running `/_matrix/client/v3/sync` over `cloneClientForLongPoll` (`Timeout: 0` + per-request `pollDuration + 10s` deadline) enforcing `MATRIX_ALLOWED_USERS`.
     4. **`discord`:** Outbound Gateway v10 WebSocket (`github.com/coder/websocket`, zero public inbound ingress) + REST v10 Embed with `[Approve]` button, Preset Deny String Select Menu + `Custom message...` Modal (type 9 → submit type 5), enforcing `in.ChannelID == p.channelID` + `DISCORD_ALLOWED_USER_IDS`/`DISCORD_ALLOWED_ROLE_IDS`, patching original message components on both button and modal decisions, bounding Opcode 10 `Hello` read (`15s`), rejecting cleartext `ws://` `resume_gateway_url` downgrades, tracking `hasSeq`, and applying `math/rand/v2` heartbeat jitter.
     5. **`telegram`:** Outbound `getUpdates` long-poll (`cloneClientForLongPoll`) with Inline Keyboard + `ForceReply` custom deny, enforcing both `TELEGRAM_ALLOWED_USER_IDS` and `TELEGRAM_CHAT_ID` (`chat.id` / `@username`), preserving pending `ForceReply` on empty/sticker replies, and scrubbing bot tokens from errors.
     6. **`pushover`:** Push notification linking to the signed HTML review card (requiring `PUBLIC_BASE_URL` at startup).
   - Default HTTP clients across `llm` and `notifier` disable redirects (`http.ErrUseLastResponse`) and scrub `*url.Error` so credentials/tokens never leak into logs.

## Alternatives Considered

- **Inbound Discord/Telegram webhook receivers:** Requires exposing a public HTTPS endpoint from private homelab/airgapped clusters; outbound Discord Gateway WS and Telegram `getUpdates` long-poll work behind NAT with zero inbound exposure.
- **Single `<form>` HTML review card or `GET` approve links:** Single form caused cross-panel input leakage/discard bugs (`#37`); `GET` approve links are trivially triggered by email/chat link-preview scanners.
- **Sharing one 15s `http.Client.Timeout` across RPCs and long-polls:** Aborts every 30s Matrix `/sync` and Telegram `getUpdates` poll mid-wait in production (`#37`).

## Security & Operational Consequences

- **Positive:** Defense-in-depth against LLM prompt injection and log exfiltration; zero inbound exposure needed for Discord/Telegram/Matrix; atomic multi-channel first-decision-wins semantics with zero stale buttons.
- **Trade-offs:** Matrix alerts do not embed one-click review card URLs (operators approve/deny via authenticated room reply commands, protecting room RBAC and `user_prompt` confidentiality).

## Implementation References

- `internal/review/llm/llm.go` (`Reviewer`, `SanitizeUntrustedText`, `parseStrictDecision`)
- `internal/review/human/token.go`, `internal/review/human/coordinator.go`, `internal/review/human/http.go`, `internal/review/human/format.go`
- `internal/review/notifier/{notifier,webhook,ntfy,matrix,discord,telegram,pushover}.go`
