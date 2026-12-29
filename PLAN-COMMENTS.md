# KariNoKagi — Engineering & Security Review Log

**Last Updated:** 2026-12-28. Covers Wave 1 (`7ce4a34`, `65f1029`, `475f85e`) and Wave 2 through board `#43`: approved `029d633`, plus [UNREVIEWED] snapshots `3ae36ce`, `5ac1136`, `5c8837c`.  
**Companion Tracker:** [`PLAN-PROGRESS.md`](./PLAN-PROGRESS.md) · **Per-Reviewer Records:** [`REVIEWER-FOUNDATION.md`](./REVIEWER-FOUNDATION.md), [`REVIEWER-SEC.md`](./REVIEWER-SEC.md), [`REVIEWER-CORE.md`](./REVIEWER-CORE.md)

> [!NOTE]
> Sections marked **[UNREVIEWED]** describe fixes as reported by the authoring worker (or as seen by `plan-docs` in code inspection). Carbon High Round 2 review has not yet verified them.

This document records non-obvious architectural decisions, dependency/toolchain constraints, and subtle security bugs uncovered during implementation and adversarial **Carbon High** security reviews (`@reviewer-foundation`, `@reviewer-sec`, `@reviewer-core`).

---

## 1. Toolchain, Dependency Alignment & Reproducible Builds (`mise.toml`, `go.mod`)

- **Single DRY Toolchain via `mise` (`7ce4a34`)**:
  - All dev, lint, security-scan, SBOM, signing, and E2E tools are pinned in `mise.toml`: `go 1.27.5`, `golangci-lint 2.16.0`, `govulncheck v1.11.0`, `kind v0.33.0`, `kubectl v1.38.0`, `shellcheck 0.12.0`, `syft 1.58.0`, and `cosign v3.1.7`.
  - `.github/workflows/ci.yaml` and `release.yaml` consume `mise.toml` via SHA-pinned `jdx/mise-action@a5ec3d509d64a7ab52a24d42140b1d69468bb72d` (`v5.7.1`), eliminating tool-version drift between local dev and CI/release pipelines.
- **Ambient `CGO_ENABLED=0` Hazard on `-race` (`#7`, `#8`)**:
  - Because static release builds set `CGO_ENABLED=0` (and container/CI environments frequently export it), `go test -race` will hard-fail unless overridden. Both `[tasks.test]` and `[tasks.e2e]` in `mise.toml` explicitly set `env = { CGO_ENABLED = "1" }`, and `[tasks.e2e]` sets `-timeout=20m` to prevent flakes during `kind` + CNI + active-active failover runs.
  - `[tasks.build]` and `Dockerfile` both pass `-trimpath -buildvcs=false -ldflags="-s -w"` with `CGO_ENABLED=0` for bit-for-bit reproducible static binaries regardless of worktree VCS state.
- **Go 1.27.5 Upstream Dependency Alignment (`475f85e`, `#12`, `#14`)**:
  - Pinning all 8 `PLAN.md` §9 dependency families required aligning `k8s.io/*@v0.37.4` + `k8s.io/kube-openapi@v0.0.0-20260721132016-d427ff9ee9ad` with `sigs.k8s.io/controller-runtime@v0.25.3` (`structured-merge-diff/v6`) and `github.com/cilium/cilium@v1.20.6`.
  - `internal/tools/deps.go` (`//go:build tools`) also pre-pins `k8s.io/apiserver/pkg/cel/environment` (`k8s.io/apiserver@v0.37.4`), `k8s.io/apimachinery/pkg/util/validation`, and `sigs.k8s.io/controller-runtime/pkg/envtest` so parallel Wave 2/3 workers compile real Kubernetes CEL tests and `envtest` suites without ever touching `go.mod`/`go.sum`.
  - CI runs `go mod tidy -diff` after `go mod verify` to fail closed on module drift.

---

## 2. Structured Logging & Reflection-Safe Secret Redaction (`internal/logging`)

- **Go `fmt` Reflection Leak on Unexported `type Secret string` (`#14` -> Fixed in `475f85e`)**:
  - Go's `fmt` package **never invokes `String()` or `GoString()` on unexported struct fields**. If `Secret` is defined as `type Secret string`, formatting a struct containing `apiKey logging.Secret` with `%v`, `%+v`, or `%#v` falls back to `reflect.String` and dumps raw secret bytes in plaintext.
  - **Fix**: `logging.Secret` (`type Redacted = Secret`) is implemented as an opaque struct wrapping an unexported closure (`type Secret struct { getter func() string }`) with `NewSecret`, `Value()`, `IsSet()`, and `ConstantTimeEqual` (`crypto/subtle.ConstantTimeCompare`). Zero-value `Secret{}` remains safe, copy-by-value works unchanged, and reflection formatting only ever sees a function pointer (`0x...`) with zero secret bytes in any reflect-readable field.
- **`slog.Any` Map & `http.Header` Redaction Bypass (`#14` -> Fixed in `475f85e`)**:
  - Key-based `ReplaceAttr` alone misses secrets nested inside `slog.Any("headers", http.Header{"Authorization": ...})` or `slog.Any("body", map[string]any{"user_prompt": ...})`.
  - **Fix**: `redactSensitiveAttr` calls `a.Value.Resolve()` first, includes `jwt`/`cookie`/`setcookie` in `isSensitiveKey`, and recursively scrubs `http.Header`, `map[string][]string`, `map[string]string`, and `map[string]any` without mutating caller maps.

---

## 3. CIDR Blocklists, CGNAT Preservation & IPv4-in-IPv6 / NAT64 Bypass (`internal/config`)

- **Why Literal `0.0.0.0/0` & `::/0` Break `DefaultBlockedCIDRs()` (`#14` -> Fixed in `475f85e`)**:
  - Including `0.0.0.0/0` and `::/0` directly in `DefaultBlockedCIDRs()` causes `netip.Prefix.Overlaps()` to reject **100% of all IPv4 and IPv6 addresses**, breaking both public egress (`1.1.1.1/32`) and CGNAT (`100.64.0.0/10`, explicitly required for Tailscale/WireGuard VPNs).
  - **Fix**: Removed `0.0.0.0/0` and `::/0` from `DefaultBlockedCIDRs()`. Default routes (`0.0.0.0/0`, `::/0`) and split-default tricks (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`) are deterministically blocked by BOTH `MinIPv4PrefixLen=8` / `MinIPv6PrefixLen=16` AND overlap with RFC1918, loopback, link-local, multicast, and ULA—while allowing an operator who explicitly sets `BLOCKED_CIDRS="0.0.0.0/0"` to enforce total IPv4 lockdown.
- **IPv4-Mapped IPv6 & RFC 6052 NAT64 Metadata Bypass (`#14` -> Fixed in `475f85e`)**:
  - In Go's `net/netip`, `::ffff:169.254.169.254/128` (IPv4-mapped IPv6) and `64:ff9b::a9fe:a9fe/128` (NAT64 well-known prefix) have prefix length `128 >= MinIPv6PrefixLen` and return `Overlaps() == false` against 4-byte IPv4 `169.254.0.0/16` or `10.0.0.0/8`.
  - **Fix**: Added `::ffff:0:0/96` and `64:ff9b::/96` to `DefaultBlockedCIDRs()`, and centralized `(*Config).IsCIDRBlocked(pfx netip.Prefix)` with a defense-in-depth `addr.Is4In6()` unmapped IPv4 re-check.
- **Startup Fail-Closed Config Hardening (`#14` -> Fixed in `475f85e`)**:
  - Validated `DomainPrefix` and cleaned `LegacyDomainPrefixes` via `IsDNS1123Subdomain`; enforced `PeerTokenPath != ""`; eagerly validated `LLMSecurityPostureFile` via `ResolveLLMSecurityPosture()` at startup; required `PUBLIC_BASE_URL != ""` whenever `ntfy` or `pushover` is enabled.

---

## 4. HA PKI, Admission Subresources & Multi-Harness Hooks (`deploy/base`, `deploy/hooks`)

- **2-Tier ECDSA P-256 `cert-manager` PKI & RFC 5480 KeyUsage (`#13` -> Fixed in `65f1029`)**:
  - Issuing the leaf `Certificate` directly from a `selfSigned: {}` `Issuer` with `rotationPolicy: Always` means `ca.crt == tls.crt` with no shared CA across rotations. During kubelet's 60–90s asynchronous Secret volume propagation skew across `replicas: 2` (and `cainjector` propagation to `MutatingWebhookConfiguration` with `failurePolicy: Fail`), peers reject each other's `:8444` TLS handshakes and `kube-apiserver` fails pod admission.
  - Additionally, pairing `algorithm: ECDSA` with `key encipherment` violates RFC 5480 §4.2 (`keyEncipherment` is RSA-only).
  - **Fix**: Upgraded `deploy/base/cert-manager.yaml` to a 2-tier ECDSA P-256 PKI: `karinokagi-selfsigned` bootstrap `Issuer` -> `karinokagi-ca` (`isCA: true`, `usages: [digital signature, cert sign, crl sign]`) -> `karinokagi-ca-issuer` -> `karinokagi-serving-cert` leaf (`usages: [server auth, digital signature]`).
- **`ValidatingAdmissionPolicy` Subresource Label-Tampering Vector (`#13` -> Fixed in `65f1029`)**:
  - In `kube-apiserver` (`pkg/registry/core/pod/strategy.go`), `UPDATE` on `pods/status` and `pods/ephemeralcontainers` resets `Spec` but does **not** reset `metadata.labels`. Matching only `resources: ["pods"]` allows any principal with `pods/status` or `pods/ephemeralcontainers` update/patch rights to mutate `enrolled` or `pod-id` on a running Pod.
  - **Fix**: Added a second `matchConstraints.resourceRules` entry matching `UPDATE` on `pods/status` and `pods/ephemeralcontainers`. All 5 CEL rules also use nil-safe `has(*.metadata.labels)` guards without relying on `spec.variables`.
- **`_attestation_id` Pre-Set Smuggling & OpenCode Lifecycle Fail-Close (`#13` -> Fixed in `65f1029`)**:
  - In `--format=deepseek` (where the harness forwards model `tool_input` verbatim to `/mcp`), allowing a prompt-injected model to pre-set `_attestation_id` in `tool_input` would route `/mcp` to ID lookup with an attacker-chosen string while `/api/v1/attest` stripped it. `karinokagi-hook.sh` now fails closed (exit `2`) before any HTTP call if `tool_input` already has `_attestation_id`, guards against directory paths at `$prompt_file` using `mv -f -T`, and passes Bearer JWTs over fd-3 `curl --config` so tokens never appear in `/proc/<pid>/cmdline`.
  - In `opencode-plugin.ts`, checking `if (!sessionId) return;` before filtering `event.type` and omitting `event.properties?.info?.id` (used by `session.deleted`) caused silent fail-open leaving staged prompts on disk and grants active. Fixed early-return ordering, added `info?.id` resolution, and added live Node.js `--experimental-strip-types` runtime tests in `deploy/hooks/test_hooks.sh` (12 suites, `shellcheck` 0 warnings).

---

## 5. Pod Mutating Webhook Hardening (`internal/admission` — Round 1 Fixes Committed `3ae36ce` [UNREVIEWED])

Findings raised by `reviewer-sec` in `#32`; Round 1 fixes reported by `admission` in `#41` and committed as `3ae36ce` (`wip(admission) [UNREVIEWED]`, pending Round 2 verification; `go test -race` PASS at 85.7%, `golangci-lint` 0 issues):
- **Go `encoding/json` Duplicate-Key & Case-Folded Field Smuggling Bypass (CRITICAL)**:
  - Standard `encoding/json.Decoder.Decode` silently accepts duplicate exact JSON keys (`{"volumes":[...],"volumes":[]}`) and matches struct fields case-insensitively (`"volumeMounts"` followed by `"VolumeMounts"`). A malicious Pod payload can place a colliding mount in `"volumeMounts"` and overwrite the decoded Go struct slice with a benign `"VolumeMounts"`, passing `checkVolumeAndMountCollisions` while `PatchResponseFromRaw` leaves the colliding mount intact at index 0 in `req.Object.Raw`.
  - **Implemented Fix (`#41`, [UNREVIEWED])**: Added stdlib `decodeStrictJSONMap` (`internal/admission/strict_json.go`) validating `utf8.Valid`, single root JSON object, nesting depth `<= 64`, zero duplicate exact keys across every nested JSON object, and no trailing tokens (`UseNumber()`). Added `validateAdmissionReviewSchemaKeys` and `validatePodSchemaKeys` (`validateStrictStructObject`) rejecting non-canonical case-folded Kubernetes schema keys and case-colliding keys on `AdmissionReview`, `request`, `kind`/`resource`/`requestKind`/`requestResource`, Pod root, `metadata`, `spec`, `volumes[]`, `containers[]`, `initContainers[]`, `ephemeralContainers[]`, `volumeMounts[]`, and `volumeDevices[]`, while keeping mixed-case user keys allowed inside `metadata.labels` and `metadata.annotations`. Mutates `rawDoc` (`map[string]any` with `UseNumber()`) directly and computes `cradmission.PatchResponseFromRaw(req.Object.Raw, mutatedRawJSON)` so unknown fields and exact integer literals survive untouched.
- **Relative `mountPath` Normalization Bypass & Unchecked `VolumeDevices` (HIGH)**:
  - Prepending `"/"` to relative paths turns `mountPath: "karinokagi"` into `"/karinokagi"`, bypassing collision detection against `"/var/run/secrets/karinokagi"`.
  - **Implemented Fix (`#41`, [UNREVIEWED])**: `pathsCollide` rejects empty, relative (non-`/`-prefixed), leading/trailing-whitespace-padded, and ASCII control-character (`< 0x20` or `0x7f`) paths before `path.Clean` ancestor/equal/descendant checks. Extended `checkVolumeAndMountCollisions` to check `VolumeDevices` (`Name == config.TokenVolumeName` and `DevicePath`) across `Containers`, `InitContainers`, and `EphemeralContainers`.
- **Strict `AdmissionReview` Typing & VAP CEL Edge Vectors (MEDIUM)**:
  - **Implemented Fix (`#41`, [UNREVIEWED])**: `NewHTTPHandler` requires exact `apiVersion == "admission.k8s.io/v1"` and `kind == "AdmissionReview"` (`400` fail-closed if empty/mismatched), emits `Cache-Control: no-store` on both normal and fallback error paths, and `vap_cel_test.go` adds denial vectors for `enrolled="true"` with `pod-id: ""` and trailing-newline UUIDv4.

---

## 6. Active-Active Attestation, RFC 8785 JCS & `:8444` Peer RAM (`internal/attest`, `internal/peer`, `internal/identity` — Verified & Committed `029d633`)

Findings raised by `@reviewer-sec` in `#31`, fixed in `#35`, and approved in `#38`:
- **Cross-Replica Hash-Only Attestation Hijack & Destructive Multi-Pop (CRITICAL)**:
  - Popping locally by `(toolName, canonicalInputHash)` before querying peers allowed Pod B's `/mcp` call landing on Replica 1 to silently hijack Pod A's local attestation (wrong `PodUID`, `PodID`, and `UserPrompt`) when Pod B had attested on Replica 2. Additionally, ignoring a peer 500/timeout when another peer matched failed open, and broadcasting destructive pops across all peers destroyed sibling pods' `_attestation_id` records or consumed 2 same-pod attestations on 1 call.
  - **Fix**: Preserved `attest.Store` (`Put`, `PopByID`, `PopByInputHash`) and added non-destructive 2-phase lookup via `attest.HashInspector` (`InspectByInputHash` returning `{ID, PodUID, ExpiresAt, Seq}` with zero `UserPrompt` and zero mutation) + `POST /internal/v1/peer/inspect-hash`. Hash-only `ResolveMCPCall` inspects local + **all** peers first (failing closed on any peer error or `>= 2` distinct `PodUID`s without deleting anything), then consumes **only one** chosen candidate by exact ID.
- **RFC 8785 JCS Unpaired UTF-16 Surrogates & Pre-Set `_attestation_id` (HIGH)**:
  - `utf8.Valid` passes ASCII `\uD800`..`\uDFFF` escapes, and Go's `encoding/json` silently maps lone surrogates to `U+FFFD`, causing distinct JSON inputs to collide. Added `rejectUnpairedSurrogates` before JSON decoding while allowing valid surrogate pairs and escaped `\\uD800` literals. `HandleAttest` also rejects pre-set `_attestation_id` with `400 Bad Request`.
- **Peer TLS DNS-SAN-Only Certs, SSRF Filtering & Defense-in-Depth (HIGH / MEDIUM-HIGH)**:
  - `deploy/base/cert-manager.yaml` mints leaf certs with **DNS SANs only (zero IP SANs)**; `peer.Client` enforces non-empty `ServerName`, validates every target via `netip.ParseAddrPort` (literal IP + port, no DNS/zones), and `EndpointSliceDiscoverer` filters out loopback (`127.0.0.1`, `::1`), link-local/IMDS (`169.254.169.254`, `fe80::1`), multicast, and unspecified IPs. Tests verify dialing `127.0.0.1:<port>` against DNS-SAN-only certs plus live `ca.crt` + new-CA leaf hot rotation.
  - Added value-receiver `GoString()`/`LogValue()`/`String()` prompt redaction on `VerifiedCaller`, `attest.Record`, `AttestRequest`, and `PromptResponse`; bounded `parseJWTExpiry` float64 (`exp: 1e300`) before `int64` cast; capped Bearer tokens at `16384` bytes; enforced `415` `Content-Type: application/json`; joined `<-errCh` after `srv.Shutdown` in `peer.Server.ListenAndServe`.

---

## 7. Multi-Backend Policy Rendering & 5-Stage Validator (`internal/policy`, `internal/validation` — Round 1 Fixes Committed `5ac1136` [UNREVIEWED])

Design notes and findings raised by `reviewer-core` in `#36`; Round 1 fixes reported by `policy-validation` in `#42` and committed as `5ac1136` (`wip(policy,validation) [UNREVIEWED]`, pending Round 2 verification; `go test -race` PASS at 88.7% / 94.3%, `golangci-lint` 0 issues):
- **Kubernetes Multi-`ownerReferences` AND-Semantics GC Nuance (`#23`, `#30`)**:
  - In Kubernetes, an object with multiple `ownerReferences` is garbage-collected only when **ALL** owners are deleted. Attaching both the source `Pod` and the `NetworkAccessRequest` as owners would prevent `kubectl delete nar` from garbage-collecting the child policy while the Pod is still running.
  - **Design**: Namespaced child policies (`kubernetes`, `cilium`) carry a **single** controller `OwnerReference` pointing to the `NetworkAccessRequest` (`BlockOwnerDeletion: false`, omitted during pre-create `DryRunAll` when `nar.UID == ""`), while the reconciler/Pod-watcher deletes child policies immediately on Pod deletion, expiry, or revocation. Cluster-scoped `ClusterNetworkPolicy` never carries a namespaced `OwnerReference` and is cleaned up by `karinokagi.jjgadgets.tech/request-uid` label lookup.
- **Cilium Synthetic Identity Label Smuggling, `k8s:` Scoping & Blocked-NS Data-Plane TOCTOU (CRITICAL)**:
  - Merging `target.PodSelector` into Cilium `ToEndpoints` without forbidding `io.cilium.*` and `io.kubernetes.pod.*` keys allows a selector to collide with or overwrite Cilium's synthetic identity labels (`io.kubernetes.pod.namespace`, `io.cilium.k8s.policy.serviceaccount`, etc.). Unprefixed keys in Cilium `EndpointSelector` also parse as `any:<key>` (matching container runtime labels) rather than `k8s:<key>`.
  - Furthermore, validating `EffectiveBlockedTargetNamespaces()` only at Stage 4 leaves a data-plane TOCTOU gap if namespace labels change during a grant's lifetime.
  - **Implemented Fix (`#42`, [UNREVIEWED])**: Added shared `policy.ValidateLabelSelector` rejecting any `podSelector` or `namespaceSelector` key starting with `io.cilium.` or `io.kubernetes.pod.` (or containing `:`), enforced in BOTH `Validator` Stage 2 and `policy.validateRenderInput`. Prefixed Cilium `EndpointSelector` `<domain>/pod-id` and companion DNS `k8s-app` with `labels.LabelSourceK8sKeyPrefix` (`k8s:`). Added shared `hardenedNamespaceSelector(cfg, nsSel)` across all 3 backends failing closed on blocked-namespace `MatchLabels` pins and appending `NotIn` `EffectiveBlockedTargetNamespaces()` on `kubernetes.io/metadata.name` (mapped to `k8s:io.kubernetes.pod.namespace` in Cilium) whenever a single unblocked namespace is not already pinned.
- **Bidirectional Wildcard FQDN Blocklist Overlap & Glob Fail-Open (CRITICAL)**:
  - Non-simple blocked patterns like `api-*.example.com` or `**.corp.example.com` were bypassed by wildcard requests like `*.example.com`, and `path.Match` returning `path.ErrBadPattern` (e.g. `[unclosed`) failed open (`false`).
  - **Implemented Fix (`#42`, [UNREVIEWED])**: `NewValidator` validates every `BlockedFQDNPatterns` entry at construction; `fqdnPatternsOverlap` fails closed (`return true`) on any parse/glob error, normalizes leading `**.` identically to `*.`, and performs label-by-label bidirectional glob/suffix intersection across concrete and wildcard requests.
- **`ClusterNetworkPolicy` `+listType=set` Duplicates & Collision Resistance (HIGH)**:
  - Upstream `ClusterNetworkPolicy` declares `+listType=set` on `domainNames` and `networks`; case-folded duplicate hostnames, equivalent CIDRs, or duplicate `(port, protocol)` entries fail real `kube-apiserver` validation.
  - **Implemented Fix (`#42`, [UNREVIEWED])**: Rejects duplicate normalized FQDNs, canonical CIDRs, and `(port, protocol)` pairs in Stage 2 and adds order-preserving defensive deduplication (`dedupPorts`, `dedupNormalizedHostnames`, `dedupCanonicalCIDRs`) in renderers; adds shared `policy.ValidateNamespace` and `policy.ValidatePodID` enforced in both Stage 2 and `validateRenderInput`; rejects `corev1.PodUnknown` and skips terminating unblocked namespaces (after checking blocked namespaces) in Stage 4; widens `PolicyName` hash suffix from 8 to 16 hex chars (64-bit).

---

## 8. LLM Reviewer, Signed Human Card & 6 Notification Channels (`internal/review` — Mid-Fix Snapshot Committed `5c8837c` [UNREVIEWED])

Findings raised by `reviewer-core` in `#37`; `review-engine` was paused by quota before posting a Round 1 fix summary and its working tree was checkpointed at `5c8837c` (`wip(review) [UNREVIEWED]`; `go test -race` PASS at 76.2% `human` / 81.3% `llm` / 72.7% `notifier`, `golangci-lint` 0 issues). Code inspection shows edits touching all 5 finding groups, pending author completion & `reviewer-core` Round 2 audit:
- **Production 15s `http.Client.Timeout` Aborting 30s Long-Polls (CRITICAL)**:
  - Sharing a 15s `http.Client.Timeout` across Matrix `/_matrix/client/v3/sync` (`timeout=30000`) and Telegram `getUpdates` (`timeout=30`) aborts every idle long-poll mid-wait in production.
  - **Observed in `5c8837c` ([UNREVIEWED])**: Added `cloneClientForLongPoll` (`Timeout: 0` + per-request poll deadline) on Matrix and Telegram, disabled automatic redirects (`http.ErrUseLastResponse`) in `llm` and `notifier`, and added long-poll tests exceeding the short RPC timeout.
- **Matrix Shared-Room Capability Token Leak & Cross-Namespace Bare-Name Collision (CRITICAL)**:
  - Embedding `alert.ReviewCardURL` (containing `?token=<256-bit-token>`) in a Matrix room message exposes the bearer capability token to non-allowlisted room members and homeserver URL-preview crawlers, bypassing `MATRIX_ALLOWED_USERS`.
  - **Observed in `5c8837c` ([UNREVIEWED])**: Removed `ReviewCardURL` from Matrix room messages, keyed `refToKey` strictly by qualified `<namespace>/<name>`, and tracked `sentAtMs` to ignore scrollback events with `origin_server_ts < sentAtMs`.
- **LLM Error-Log `user_prompt` Reflection & Unicode `Cf` ASCII-Smuggling (HIGH)**:
  - Prompt-injected LLMs can echo `<verified_user_prompt>` inside an unknown JSON field name (`DisallowUnknownFields` error) or invalid `action` value, causing `failClosed` to log `user_prompt` via `err.Error()`.
  - **Observed in `5c8837c` ([UNREVIEWED])**: Static parse error strings (no raw LLM token echo), `*url.Error` scrubbing across `llm`/`webhook`/`ntfy`/`pushover`/`matrix`/`telegram`, `finish_reason == "content_filter"` fail-close, and `unicode.Cf` / `U+2028` / `U+2029` stripping plus `&amp;`/`&lt;`/`&gt;` escaping in `SanitizeUntrustedText`.
- **Callback Token Timing/State Oracle & HTML Card Single-`<form>` Bug (HIGH)**:
  - Checking `Phase != PhasePendingReview` (409) or `ErrReviewExpired` (410) before constant-time token comparison creates a pre-token state oracle on expired CRs. Sharing one HTML `<form>` between Approve and Deny with Preset `#1` pre-checked causes draft custom reasons to leak into approvals or be silently discarded on Deny.
  - **Observed in `5c8837c` ([UNREVIEWED])**: Constant-time SHA-256 verification runs first (with dummy compare when absent), Approve and Deny are split into two separate `<form>` elements, `ErrAmbiguousDenyReason` rejects simultaneous preset + custom reason (`400`), `MaxBytesError` maps to `413`, and `maxConflictRetries = 5` returns conflict errors on undecided `PendingReview` CRs.
- **Discord Channel/Modal/Gateway Hardening & Telegram `chat.id` Isolation (HIGH)**:
  - **Observed in `5c8837c` ([UNREVIEWED])**: Discord `ChannelID` check, `UpdateOnDecision` after modal denial, `uidToTracked` cleanup, `discordHelloTimeout = 15s`, `validateResumeGatewayURL`, `hasSeq`, `math/rand/v2` jitter, and `presetCount`/`expiresAt` pruning; Telegram `isMatchingChat` on callbacks and `ForceReply` plus empty-text guard; DRY reuse of `human.FormatDestination`/`FormatPorts` in `llm` and removal of unused `NtfyProvider.presets`.
