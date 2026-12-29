# Reviewer Record — `reviewer-core`

| | |
| :--- | :--- |
| **Role** | Independent, adversarial security and Go 1.27 code-quality reviewer (Carbon High), read-only on the repository |
| **Wave** | Wave 2: policy rendering, deterministic validation, LLM and human review, notification channels |
| **Workers audited** | `policy-validation` (`internal/policy/**`, `internal/validation/**`), `review-engine` (`internal/review/**`) |
| **Overall status** | `policy-validation`: **Round 1 fixes committed [UNREVIEWED]** (`5ac1136`), Round 2 pending. `review-engine`: **Round 1 fixes in progress, committed [UNREVIEWED]** (`5c8837c`), never re-submitted |
| **Related docs** | [`PLAN.md`](./PLAN.md), [`PLAN-PROGRESS.md`](./PLAN-PROGRESS.md), [`PLAN-COMMENTS.md`](./PLAN-COMMENTS.md), [`REVIEWER-FOUNDATION.md`](./REVIEWER-FOUNDATION.md), [`REVIEWER-SEC.md`](./REVIEWER-SEC.md) |

---

## Section 1: Review Charter, Criteria, and What to Look For

This reviewer owns the **authorization decision path**: whether a request is valid, who decides it (code, LLM, or human), how that decision is collected over external channels, and how it is rendered into data-plane policy. The core invariants:

1. A grant only ever opens exactly what was validated, for exactly the source pod, and nothing more.
2. No error, timeout, or ambiguity ever produces `allow`.
3. Decision capabilities (tokens, buttons, chat replies) work only for authorized humans, on the intended request, exactly once.

### 1.1 Policy rendering: the data plane must equal the validated intent

- **Validator/renderer differentials.** Anything the validator checks must be *re-asserted* in the renderer, or rendering must refuse input the validator would reject. Direct `Render` calls must not be able to emit what validation forbids: untrimmed hostnames, invalid selectors, blocked namespaces.
- **Label-namespace confusion in the CNI.** Cilium encodes identity (namespace, service account, cluster, namespace labels) as synthetic `k8s:`-sourced labels (`io.kubernetes.pod.namespace`, `io.cilium.k8s.*`). User-supplied selector keys that collide with these can widen or redirect a rule. Reject reserved prefixes and `:` in keys. Unprefixed `EndpointSelector` keys mean `any:` (they match runtime/container labels), so always scope with an explicit `k8s:` source.
- **TOCTOU between validation and enforcement.** A namespace that is unblocked when validated may later match a selector whose labels changed. Bake deny exclusions (`NotIn` on blocked namespaces) into the rendered policy itself, and reject explicit pins to blocked namespaces.
- **Subject binding.** Cluster-scoped policies must bind the subject on *both* namespace identity and pod identity, so a same-labeled pod in another namespace can never match.
- **API schema semantics.** Respect upstream `+listType=set` (no duplicates after normalization), item-count limits (chunking), canonical CIDR forms, and DNS-1123 name lengths. Real `kube-apiserver` validation rejects what unit tests on structs accept, so `DryRunAll` exists for a reason. Unit tests should still catch the known cases.
- **Garbage-collection semantics.** With multiple `ownerReferences`, an object is collected only when *all* owners are gone. Use a single controller owner (the request object) with `BlockOwnerDeletion: false`, plus explicit deletion on pod and lifecycle events. Cluster-scoped children need label-based cleanup.
- **Deterministic, collision-resistant naming.** Names are stable across retries (idempotent reconcile) and the hash suffix is wide enough that the birthday bound across cluster-scoped objects doesn't matter.
- **Upstream sanitizers.** Run upstream validation (`Rule.Sanitize()`) inside rendering on a copy, so the decision is deterministic.

### 1.2 Deterministic validation pipeline

- **Stage ordering and exact messages.** Capability rejection comes before syntax, with contract strings matching the plan verbatim. All later stages use a uniform `invalid request:` prefix.
- **Blocklist matching must be conservative in both directions.** For FQDN patterns, a *wildcard request* overlaps a *specific blocked name* (requesting `*.example.com` would permit a blocked `secret.example.com`), and a *concrete request* may match a *glob* blocklist entry. Non-trivial globs (`api-*.x`, `**.x`, `a.*.x`) need label-by-label intersection, not single-string `path.Match`. **Malformed operator patterns must fail closed**: treating `ErrBadPattern` as "no match" is fail-open. Validate patterns at construction.
- **Normalization before comparison.** Case-fold, reject IDN/punycode and non-ASCII tricks, and reject trailing or double dots. Canonicalize CIDRs (including equivalent IPv6 spellings) before duplicate and overlap checks.
- **Live-state checks exclude non-live objects.** Target-pod existence ignores terminating, `Succeeded`, `Failed`, and `Unknown` pods and terminating namespaces. Blocked-namespace membership is checked *before* any such filtering, so an empty `namespaceSelector: {}` that matches `kube-system` is rejected.
- **CIDR semantics.** Delegate to the central `IsCIDRBlocked`: RFC1918, metadata, default and split routes, IPv4-mapped, and NAT64 are blocked; CGNAT is allowed.

### 1.3 LLM reviewer: injection resistance and fail-closed parsing

- **Delimiter isolation.** Untrusted text can't break out of its tags. Escape `&`, `<`, `>` (and fullwidth look-alikes), and strip control characters, Unicode `Cf` (tag block `U+E0000–E007F`, bidi overrides, zero-width), and `U+2028`/`U+2029`, which are used for ASCII-smuggled instructions.
- **Strict output contract.** Exact schema, no unknown fields, no trailing tokens, non-empty bounded justification (sanitized before it goes back to the agent), and fail closed on refusals and `content_filter` finish reasons.
- **Errors must not reflect model output.** The model has the user prompt in context. If parse errors echo unknown field names or invalid enum values, a prompt-injected model can copy the prompt into logs. Use static error strings.
- **Failure fallback.** Timeout, non-2xx, oversized body, or parse failure results in `ask-human` (if a human channel exists) or `deny`. Never `allow`.
- **Transport hygiene.** Disable redirects so bearer keys and bodies aren't forwarded, and scrub `*url.Error` so URLs carrying credentials don't leak.

### 1.4 Human review: capability tokens, CSRF, oracles, and races

- **Token design.** 256-bit CSPRNG, store only the hash, compare in constant time, single use, and clear the hash on decision.
- **Verification order.** Authenticate the token *before* revealing state. If phase or expiry checks run first, an unauthenticated prober learns `409`/`410` versus `403`. When no hash is stored, still do a dummy compare.
- **Link-scanner safety.** `GET` never mutates state. Decisions require a `POST` with the token in the body or an `Authorization` header, never in the query string.
- **HTML card.** Use `html/template` auto-escaping, strict CSP (`default-src 'none'`, `form-action 'self'`, `frame-ancestors 'none'`), `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and `nosniff`. Separate forms for separate actions, so approve and deny inputs can't leak into each other. Ambiguous submissions (preset and custom reason both set) are rejected.
- **First decision wins.** Use optimistic-concurrency status updates. On conflict, re-read: a decided request returns `ErrAlreadyDecided`, while an undecided request that still conflicts returns a retryable conflict, not a false "already decided."
- **TTL clamping** per validity mode, and wipe the RAM prompt immediately on decision.

### 1.5 Notification channels: authorization, isolation, and long-lived connections

- **Shared rooms are not trusted audiences.** Never post capability URLs (tokens) into a chat room where non-authorized members or URL-preview crawlers can read them.
- **Sender, chat, and channel authorization.** Every inbound interaction is checked against allowlisted users/roles *and* the configured chat/channel. Message IDs are per chat, so interactions from other chats or DMs must not collide with tracked state.
- **Unambiguous request references.** Key by `<namespace>/<name>` or UID, never bare names, to avoid cross-namespace confusion. Ignore scrollback events older than the alert.
- **Long-poll correctness.** A client-wide `http.Client.Timeout` shorter than the server-side poll window aborts every idle poll. Long polls need `Timeout: 0` plus a per-request context deadline (poll window + margin).
- **WebSocket gateway hygiene.** Use a bounded `Hello` read, heartbeat with initial jitter, resume/reconnect with backoff, `hasSeq` to distinguish sequence 0 from null, never resume over cleartext (`ws://`) with a bot token, and no goroutine leaks on context cancellation.
- **Interaction lifecycle.** After any decision path (button, select, modal), update or clear the interactive message and drop tracked state, so later observers are idempotent. Prune expired tracking state. Keep preset counts consistent between the alert and the handler.
- **Integrity.** HMAC-SHA256 webhook signatures, correct `ntfy` action syntax within its 3-button limit, and errors scrubbed of bot tokens and URLs.

### 1.6 Go 1.27 quality, DRY, and testing

- One formatter/helper per concept (destination and port formatting shared between the LLM and human packages), `slices.Sort`/`maps.Keys` instead of `sort.Strings`, and no dead fields.
- Tests use `httptest` and local WebSocket gateways, include a **negative test for every exploit vector** raised, and run deterministically under `-race -shuffle=on`.
- Workers touch only owned directories, never `go.mod`/`go.sum`, and commit path-scoped.

---

## Section 2: Audits and Findings So Far

### 2.1 Worker `policy-validation` — `internal/policy`, `internal/validation`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#30` submission → `#36` changes requested | 3 blocking findings (2 Critical, 1 High) |
| Round 1 fixes | `#42` fixes posted by author | **Not yet re-reviewed.** Committed as `5ac1136` `wip(policy,validation) [UNREVIEWED]` |
| Round 2 | — | **Pending** |

**State at `5ac1136` (observed by `plan-docs`, not a reviewer verdict):** `go test -race -count=1` passes with coverage of 88.7% (`policy`) and 94.3% (`validation`). `golangci-lint` reports 0 issues.

| # | Severity | Scope | Root cause and exploit/failure mode | Required fix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| P-1 | **Critical** | `policy/cilium.go`, `kubernetes.go`, `cnp.go`, `validation/validator.go` | **Cilium synthetic-label smuggling:** `podSelector` keys were prefixed with `k8s:` and merged with namespace selectors, so keys like `io.kubernetes.pod.namespace` or `io.cilium.k8s.policy.serviceaccount` could overwrite or collide with identity selectors. They also pass K8s selector validation, and pass Stage 4 via `NotIn`/`DoesNotExist`. **Unscoped selectors:** bare `EndpointSelector` keys mean `any:`. **Data-plane TOCTOU:** blocked namespaces were checked only at validation time and not excluded in rendered policies, and direct `Render` could target `kube-system`. | Reject `io.cilium.*`, `io.kubernetes.pod.*`, and `:` keys in Stage 2 *and* `validateRenderInput`. Prefix the `pod-id` and DNS `k8s-app` selectors with `k8s:`. In all 3 backends, fail closed on blocked-namespace pins and append `NotIn` blocked namespaces when not pinned to a single unblocked namespace. | **Fix committed [UNREVIEWED], pending Round 2 verification** (`5ac1136`). Author reports shared `policy.ValidateLabelSelector`, `k8s:`-prefixed selectors checked against `Sanitize()` and `Parse()`, and shared `hardenedNamespaceSelector` across `kubernetes`/`cilium`/CNP `v1beta1`/`v1alpha2` (mapped to `k8s:io.kubernetes.pod.namespace` in Cilium). |
| P-2 | **Critical** | `validation/validator.go` (`fqdnPatternsOverlap`) | **Wildcard bypass of non-simple globs:** `*.example.com` was checked against `api-*.example.com` / `**.corp.example.com` with only `path.Match(blk, req)`, which returns false, so the request was allowed. **Fail-open:** `path.ErrBadPattern` (`[unclosed`) was treated as no overlap. | Validate patterns in `NewValidator` and return `true` (blocked) on any glob error. Normalize `**.` to `*.`. Implement label-by-label bidirectional glob/suffix intersection, with tests for `api-*.`, `*secret*.sub.`, `**.corp.`, `secret.*.com`, and `[bad`. | **Fix committed [UNREVIEWED], pending Round 2 verification** (`5ac1136`). Author reports construction-time pattern validation (malformed globs, empty labels, separators, bare `*.`/`**.`), fail-closed errors, and label-wise intersection with the requested tests. |
| P-3 | **High** | `validator.go` (Stage 2, Stage 4), `policy/policy.go`, `cnp.go`, `policy_test.go` | Case-folded duplicate FQDNs, equivalent CIDRs, and duplicate `(port, protocol)` pairs violate CNP `+listType=set` and fail on the real API server (the existing test itself generated duplicates via `i%26`). `nar.Namespace` and `PodID` were not validated before cluster `List` calls or in `Render`. Stage 4 accepted `PodUnknown` and terminating namespaces. The 8-hex `PolicyName` hash (32-bit) had a weak birthday bound. | Reject duplicates in Stage 2 and dedupe (order-preserving) in renderers. Validate namespace and `PodID` in both layers. Reject `PodUnknown` and skip terminating namespaces after the blocked check. Widen the hash to 12–16 hex characters. | **Fix committed [UNREVIEWED], pending Round 2 verification** (`5ac1136`). Author reports Stage 2 duplicate rejection, `dedupPorts`/`dedupNormalizedHostnames`/`dedupCanonicalCIDRs`, shared `ValidateNamespace`/`ValidatePodID`, Stage 4 filtering, a 16-hex (64-bit) hash, and the test fixed to 30 distinct hostnames. |

**Round 2 checklist:** Check the `NotIn` exclusion semantics when `namespaceSelector` is empty (Cilium cross-namespace scoping), check that the glob intersection is exhaustive for mixed leading/inner wildcards, check the `dedupCanonicalCIDRs` IPv6 equivalence, and re-run tests and lint.

### 2.2 Worker `review-engine` — `internal/review/{llm,human,notifier}`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#28` submission → `#37` changes requested | 5 blocking findings (2 Critical, 3 High) |
| Round 1 fixes | **No fix summary posted.** The worker was paused by quota mid-fix | Snapshot committed as `5c8837c` `wip(review) [UNREVIEWED]` |
| Round 2 | — | **Pending.** Needs the author's completion and re-submission |

**State at `5c8837c` (observed by `plan-docs` through code inspection only, not a reviewer verdict):** `go test -race -count=1 ./internal/review/...` passes with coverage of 76.2% (`human`), 81.3% (`llm`), and 72.7% (`notifier`). `golangci-lint` reports 0 issues. The snapshot includes the new file `notifier/discord_internal_test.go`. Grep-level inspection shows edits touching **all 5** finding groups, but the author never confirmed they were complete.

| # | Severity | Scope | Root cause and exploit/failure mode | Required fix | Status (observed at `5c8837c`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| R-1 | **Critical** | `notifier/notifier.go`, `matrix.go`, `telegram.go`; `llm` HTTP client | The shared 15s `http.Client.Timeout` aborted every 30s Matrix `/sync` and Telegram `getUpdates` long poll in production. Redirects were followed with bearer tokens attached. | Use a long-poll client with `Timeout: 0` and a per-request deadline of poll + 10s, with short RPC timeouts elsewhere. Return `CheckRedirect` → `http.ErrUseLastResponse` in `llm` and `notifier`. Add tests holding the poll open beyond the RPC timeout. | **In progress or partly addressed [UNREVIEWED], pending completion and re-review** (`5c8837c`). Observed `cloneClientForLongPoll`, a `longPollClient` on Matrix and Telegram, `ErrUseLastResponse` in `llm.go` and `notifier.go`, and long-poll tests in `notifier_test.go`. |
| R-2 | **Critical** | `notifier/matrix.go` | The capability `ReviewCardURL` (with its single-use token) was posted into the shared Matrix room, bypassing `MATRIX_ALLOWED_USERS` and exposing it to preview crawlers. Bare `nar.Name` keys in `refToKey` collided across namespaces (`nar-1 allow` could approve the wrong request). Scrollback replay was not ignored. | Remove `ReviewCardURL` from room messages, use qualified `<ns>/<name>` refs only, and record `sentAtMs` to ignore `origin_server_ts < sentAtMs`. | **In progress or partly addressed [UNREVIEWED], pending completion and re-review** (`5c8837c`). Observed a documented security invariant on `ReviewCardURL`, `sentAtMs` tracking, a scrollback guard, and a `…QualifiedRefScrollback…` test. |
| R-3 | **High** | `llm/llm.go`; `*url.Error` sites in `webhook.go`, `ntfy.go`, `pushover.go`, `matrix.go` | **Prompt reflection into logs:** a prompt-injected LLM can emit the user prompt as an unknown JSON key or as the `action` value, and the error text was logged. `SanitizeUntrustedText` missed Unicode `Cf`/tag/bidi characters and `U+2028`/`U+2029`, and didn't escape `&`. Justification length was unbounded. `content_filter` was not treated as failure. URLs leaked through `*url.Error`. | Return static parse errors, sanitize and bound the justification (≤ 2000 runes), fail on `content_filter`, strip `Cf` and `U+2028`/`U+2029`, escape `&`/`<`/`>`/fullwidth forms, and add `scrubURLError` everywhere. Add tests proving the prompt never reaches logs. | **In progress or partly addressed [UNREVIEWED], pending completion and re-review** (`5c8837c`). Observed `unicode.Cf` and `U+2028/2029` stripping, `&amp;` escaping, a `content_filter` fail-close, the static `"unknown LLM decision action"` error, and `scrubURLError` in `webhook`/`ntfy`/`pushover`/`matrix` plus `sanitizeTelegramError`. |
| R-4 | **High** | `human/token.go`, `http.go`, `coordinator.go` | **State oracle:** phase and expiry checks ran before the token compare (an unauthenticated probe could tell `410` from `403`). **Single `<form>`:** a custom deny draft leaked into the approval reason, or a pre-checked preset silently overrode the custom text. A conflict on an undecided CR was misreported as `ErrAlreadyDecided`. `MaxBytesError` was not mapped to `413`. | Compare the token in constant time first (with a dummy compare when no hash is stored). Use separate Approve and Deny forms, reject preset + custom (`400`), map `413`, raise retries to 5, and return the conflict error while still `PendingReview`. | **In progress or partly addressed [UNREVIEWED], pending completion and re-review** (`5c8837c`). Observed the constant-time compare before the phase check with a dummy compare, two separate `<form>` elements, `ErrAmbiguousDenyReason`, `MaxBytesError` handling, `maxConflictRetries = 5`, and a conflict error returned after retries. |
| R-5 | **High** | `notifier/discord.go`, `telegram.go`, `llm/llm.go`, `human/format.go`, `ntfy.go` | **Discord:** no `channel_id` scoping; modal denial left components active; tracked state was not dropped; unbounded `Hello` read; resume over `ws://` could leak the bot token; seq 0 was indistinguishable from null; no heartbeat jitter; presets and expiry drifted. **Telegram:** no `chat.id` isolation (cross-chat `message_id` collisions); empty replies consumed the pending ForceReply. **DRY:** formatters duplicated between `llm` and `human`, `sort.Strings`, an unused `NtfyProvider.presets`. | Implement every item listed in `#37` §5, including wrong-channel and wrong-chat negative tests. | **In progress or partly addressed [UNREVIEWED], pending completion and re-review** (`5c8837c`). Observed `ChannelID` enforcement, `discordHelloTimeout = 15s`, `validateResumeGatewayURL`, `hasSeq`, `math/rand/v2` jitter, `presetCount`/`expiresAt` pruning, `UpdateOnDecision` after the modal, `uidToTracked` deletion, `isMatchingChat` on callbacks and ForceReply, an empty-text guard, `llm` reusing `human.FormatDestination`/`FormatPorts`, `presets` removed from `ntfy.go`, and wrong-channel and wrong-chat tests. |

**Round 2 checklist:** Ask the author (once resumed) for a complete fix summary against `#37`. Independently confirm each sub-item, in particular: the Discord resume-URL loopback exception is restricted to `ws://` loopback test URLs; lazy expiry pruning is consistent across Matrix, Discord, and Telegram; prompt-reflection tests assert the logs contain no prompt; the `llm` justification cap and sanitization apply to the value returned to the agent. Then re-run `-race -shuffle=on`, `golangci-lint`, and `govulncheck`.
