# KariNoKagi — Engineering & Security Review Log

**Last Updated:** 2026-12-29. Covers completed Waves 1–4 commits (`7ce4a34` through `17cbac9`) and Wave 5 (`AGENTS.md`, deep agent guides, ADRs `0008`–`0012`).  
**Agent Entrypoint:** [`AGENTS.md`](../../AGENTS.md) · **Companion Tracker:** [`PLAN-PROGRESS.md`](./PLAN-PROGRESS.md) · **ADRs:** [`adr/README.md`](./adr/README.md) (`0001`–`0012`) · **Per-Reviewer Records:** [`REVIEWER-FOUNDATION.md`](./REVIEWER-FOUNDATION.md), [`REVIEWER-SEC.md`](./REVIEWER-SEC.md), [`REVIEWER-CORE.md`](./REVIEWER-CORE.md), [`REVIEWER-W3A.md`](./REVIEWER-W3A.md), [`REVIEWER-FINAL.md`](./REVIEWER-FINAL.md), [`REVIEWER-W4.md`](./REVIEWER-W4.md)

This document records non-obvious architectural decisions, dependency/toolchain constraints, and subtle security bugs uncovered during implementation and independent adversarial security reviews (`reviewer-foundation`, `reviewer-sec`, `reviewer-core`, `reviewer-w3a`, `reviewer-final`, `reviewer-w4`).

---

## 1. Toolchain, Dependency Alignment & Reproducible Builds (`mise.toml`, `go.mod`)

- **Single DRY Toolchain via `mise` (`7ce4a34`)**:
  - Dev, lint, vulnerability-scan, SBOM, signing, Helm, and E2E tools are pinned in `mise.toml`: `go 1.27.5`, `golangci-lint 2.16.0`, `govulncheck v1.11.0`, `kind v0.33.0`, `kubectl v1.38.0`, `shellcheck 0.12.0`, `syft 1.58.0`, `cosign v3.1.7`, and (Wave 4) `helm 4.3.3`.
  - `.github/workflows/ci.yaml` and `release.yaml` consume `mise.toml` via SHA-pinned `jdx/mise-action@a5ec3d509d64a7ab52a24d42140b1d69468bb72d` (`v5.7.1`), eliminating tool-version drift between local dev and CI/release pipelines.
- **Ambient `CGO_ENABLED=0` Hazard on `-race` (`#7`, `#8`)**:
  - Because static release builds set `CGO_ENABLED=0` (and container/CI environments frequently export it), `go test -race` hard-fails unless overridden. Both `[tasks.test]` and `[tasks.e2e]` explicitly set `env = { CGO_ENABLED = "1" }`, and `[tasks.e2e]` sets `-timeout=20m`.
  - `[tasks.build]` and `Dockerfile` both pass `-trimpath -buildvcs=false -ldflags="-s -w"` with `CGO_ENABLED=0` for bit-for-bit reproducible static binaries.
- **Go 1.27.5 Upstream Dependency Alignment & Direct-Import Promotion (`475f85e`, `726914b`, `#76`)**:
  - Pinning all 8 `PLAN.md` §9 dependency families aligned `k8s.io/*@v0.37.4` + `k8s.io/kube-openapi@v0.0.0-20260721132016-d427ff9ee9ad` with `sigs.k8s.io/controller-runtime@v0.25.3` (`structured-merge-diff/v6`) and `github.com/cilium/cilium@v1.20.6`.
  - `internal/tools/deps.go` (`//go:build tools`) pre-pinned `k8s.io/apiserver/pkg/cel/environment`, `k8s.io/apimachinery/pkg/util/validation`, and `sigs.k8s.io/controller-runtime/pkg/envtest` so parallel Wave 2/3 workers never conflicted on `go.mod`/`go.sum`.
  - In `#76`, `reviewer-final`'s `go mod tidy -diff` gate caught that 3 already-pinned `// indirect` packages (`github.com/evanphx/json-patch/v5`, `github.com/go-logr/logr`, `k8s.io/utils`) had become directly imported by Wave 2/3 code. Commit `726914b` promoted them to direct in `go.mod` with zero `go.sum` drift so CI's `go mod tidy -diff` passes cleanly.

---

## 2. Structured Logging & Reflection-Safe Secret Redaction (`internal/logging`, `475f85e`)

- **Go `fmt` Reflection Leak on Unexported `type Secret string` (`#14` → `475f85e`)**:
  - Go's `fmt` package never invokes `String()` or `GoString()` on unexported struct fields; formatting a struct holding an unexported `type Secret string` with `%v`/`%+v`/`%#v` dumps raw secret bytes via `reflect.String`.
  - **Fix**: `logging.Secret` (`type Redacted = Secret`) wraps an unexported closure (`type Secret struct { getter func() string }`) with `NewSecret`, `Value()`, `IsSet()`, and `ConstantTimeEqual` (`crypto/subtle.ConstantTimeCompare`). Reflection formatting sees only a function pointer with zero secret bytes in any reflect-readable field.
- **`slog.Any` Map & `http.Header` Redaction Bypass (`#14` → `475f85e`)**:
  - `redactSensitiveAttr` calls `a.Value.Resolve()` first, matches `jwt`/`cookie`/`setcookie` alongside standard secret keys, and recursively scrubs `http.Header`, `map[string][]string`, `map[string]string`, and `map[string]any` without mutating caller maps.

---

## 3. CIDR Blocklists, CGNAT Preservation & IPv4-in-IPv6 / NAT64 Bypass (`internal/config`, `475f85e`)

- **Why Literal `0.0.0.0/0` & `::/0` Break `DefaultBlockedCIDRs()` (`#14` → `475f85e`)**:
  - Putting `0.0.0.0/0` and `::/0` directly in `DefaultBlockedCIDRs()` makes `netip.Prefix.Overlaps()` reject 100% of IPv4/IPv6 addresses, breaking both public egress (`1.1.1.1/32`) and CGNAT (`100.64.0.0/10`, required for Tailscale/WireGuard VPNs).
  - **Fix**: Removed `0.0.0.0/0` and `::/0` from defaults; default routes and split-default tricks (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`) are caught by both `MinIPv4PrefixLen=8` / `MinIPv6PrefixLen=16` AND overlap with RFC1918, loopback, link-local, multicast, and ULA, while explicit operator `BLOCKED_CIDRS="0.0.0.0/0"` still enforces total IPv4 lockdown.
- **IPv4-Mapped IPv6 & RFC 6052 NAT64 Metadata Bypass (`#14` → `475f85e`)**:
  - In `net/netip`, `::ffff:169.254.169.254/128` and `64:ff9b::a9fe:a9fe/128` return `Overlaps() == false` against 4-byte IPv4 `169.254.0.0/16` or `10.0.0.0/8`. Added `::ffff:0:0/96` and `64:ff9b::/96` to `DefaultBlockedCIDRs()` plus an `addr.Is4In6()` unmapped IPv4 re-check in centralized `(*Config).IsCIDRBlocked`.

---

## 4. HA PKI, Admission Subresources & Multi-Harness Hooks (`deploy/`, `65f1029` → Wave 4 Helm Migration)

- **2-Tier ECDSA P-256 `cert-manager` PKI & RFC 5480 KeyUsage (`#13` → `65f1029`)**:
  - Issuing the leaf `Certificate` directly from a `selfSigned: {}` `Issuer` with `rotationPolicy: Always` means `ca.crt == tls.crt` with no stable CA across kubelet's 60–90s Secret rotation skew across `replicas: 2` (breaking `:8444` peer TLS and `failurePolicy: Fail` webhook admission). Pairing ECDSA with `key encipherment` also violates RFC 5480 §4.2.
  - **Fix**: 2-tier ECDSA P-256 PKI: bootstrap `selfSigned` `Issuer` → `isCA: true` root `Certificate` (`digital signature, cert sign, crl sign`) → CA `Issuer` → DNS-SAN-only leaf `Certificate` (`server auth, digital signature`). Preserved verbatim in Wave 4's Helm chart (`deploy/helm/templates/cert-manager.yaml`).
- **`ValidatingAdmissionPolicy` Subresource Label-Tampering Vector (`#13` → `65f1029`)**:
  - In `kube-apiserver`, `UPDATE` on `pods/status` and `pods/ephemeralcontainers` resets `Spec` but does **not** reset `metadata.labels`. Adding a second `resourceRules` entry matching `UPDATE` on `pods/status` and `pods/ephemeralcontainers` closes label-tampering bypasses. All 5 CEL rules use nil-safe `has(*.metadata.labels)` guards without relying on `spec.variables`.
- **`_attestation_id` Pre-Set Smuggling & OpenCode Lifecycle Fail-Close (`#13` → `65f1029`)**:
  - `deploy/hooks/karinokagi-hook.sh` fails closed (exit `2`) before any HTTP call if `tool_input` pre-sets `_attestation_id` (blocking DeepSeek hash-path smuggling), guards against directory paths at `$prompt_file` with `mv -f -T`, and passes Bearer JWTs over fd-3 `curl --config`.
  - `deploy/hooks/opencode-plugin.ts` filters unrelated events before checking `sessionID`, resolves `properties.info.id` (OpenCode `session.deleted` payload shape), and invokes `runHook` fail-closed on missing session IDs; verified live via Node `--experimental-strip-types` in `deploy/hooks/test_hooks.sh` (12 suites, `shellcheck` 0 warnings).

---

## 5. Pod Mutating Webhook Hardening (`internal/admission` — Approved `3ae36ce`, `#47`)

- **Go `encoding/json` Duplicate-Key & Case-Folded Field Smuggling Bypass (`#32` → `#41` → `#47`)**:
  - Standard `encoding/json.Decoder.Decode` accepts duplicate exact keys and matches struct fields case-insensitively (`"volumeMounts"` overwritten by `"VolumeMounts"`), allowing a colliding mount to pass Go struct validation while surviving in `req.Object.Raw`.
  - **Fix**: `decodeStrictJSONMap` (`internal/admission/strict_json.go`) enforces `utf8.Valid`, single root object, depth `<= 64`, zero duplicate exact keys at any depth, and no trailing tokens (`UseNumber()`). `validateAdmissionReviewSchemaKeys` / `validatePodSchemaKeys` reject case-folded Kubernetes schema aliases while allowing mixed-case user keys in `metadata.labels`/`annotations`. Mutations operate directly on the raw `map[string]any` for `PatchResponseFromRaw`, preserving unknown fields and exact numeric literals.
- **Relative `mountPath` Bypass, `VolumeDevices` & Strict `AdmissionReview` Typing (`#32` → `#41` → `#47`)**:
  - `pathsCollide` rejects empty, relative (non-`/`-prefixed), whitespace-padded, and ASCII control-character paths *before* `path.Clean`. Collision checks cover both `VolumeMounts` and `VolumeDevices` across `Containers`, `InitContainers`, and `EphemeralContainers`. `NewHTTPHandler` requires exact `admission.k8s.io/v1` / `AdmissionReview` (`400` otherwise) and sets `Cache-Control: no-store`.

---

## 6. Active-Active Attestation, RFC 8785 JCS & `:8444` Peer RAM (`internal/attest`, `internal/peer`, `internal/identity` — Approved `029d633`, `#38`)

- **2-Phase Non-Destructive Cross-Replica Hash Lookup (`#31` → `#35` → `#38`)**:
  - Popping locally by `(toolName, canonicalInputHash)` before querying peers enabled cross-pod hijacks across replicas; ignoring peer errors failed open; broadcasting destructive pops destroyed sibling `_attestation_id` records or double-consumed same-pod records.
  - **Fix**: Added `attest.HashInspector` (`InspectByInputHash`, returning `{ID, PodUID, ExpiresAt, Seq}` with zero `UserPrompt` and zero mutation) + `POST /internal/v1/peer/inspect-hash`. Hash-only `ResolveMCPCall` inspects local + **all** peers first (failing closed on any peer error or `>= 2` distinct `PodUID`s without deleting anything), then pops **one** chosen candidate by exact ID.
- **RFC 8785 JCS Unpaired UTF-16 Surrogates, Peer TLS & SSRF Hardening (`#31` → `#35` → `#38`)**:
  - Added `rejectUnpairedSurrogates` before `encoding/json` decoding so lone `\uD800`..`\uDFFF` escapes cannot collide via `U+FFFD` replacement; `HandleAttest` returns `400` on pre-set `_attestation_id`.
  - `peer.Client` requires non-empty `ServerName` and literal `netip.ParseAddrPort` targets; `EndpointSliceDiscoverer` filters loopback, link-local/IMDS (`169.254.169.254`), multicast, unspecified, and zoned IPs; tests verify DNS-SAN-only leaf certs and live `ca.crt` + leaf hot rotation.
  - Added value-receiver `GoString()`/`LogValue()`/`String()` prompt redaction across structs, bounded `parseJWTExpiry` float range, `MaxBearerTokenBytes = 16384`, `415` JSON Content-Type checks, and `ListenAndServe` goroutine join.

---

## 7. Multi-Backend Policy Rendering & 5-Stage Validator (`internal/policy`, `internal/validation` — Approved `5ac1136`, `#48`)

- **Kubernetes Multi-`ownerReferences` AND-Semantics GC Nuance (`#23`, `#30`)**:
  - Because Kubernetes only GCs objects when **all** `ownerReferences` are deleted, namespaced policies (`kubernetes`, `cilium`) carry a single controller `OwnerReference` pointing to the `NetworkAccessRequest` (`BlockOwnerDeletion: false`, omitted when `nar.UID == ""` for `DryRunAll`), while the reconciler/Pod-watcher deletes child policies immediately on Pod deletion, expiry, or revocation. Cluster-scoped `ClusterNetworkPolicy` uses label-based cleanup (`request-uid`).
- **Cilium Synthetic Identity Anti-Smuggling, `k8s:` Scoping & Data-Plane Blocked-NS Defense (`#36` → `#42` → `#48`)**:
  - Shared `policy.ValidateLabelSelector` rejects `io.cilium.*`, `io.kubernetes.pod.*`, and `:` keys in both Stage 2 and `validateRenderInput`. Cilium `EndpointSelector` (`k8s:<domain>/pod-id`) and companion DNS (`k8s:k8s-app in (kube-dns, coredns)`) explicitly bind the `k8s:` label source and pass upstream `Spec.DeepCopy().Sanitize()` + `cnp.DeepCopy().Parse()`.
  - Shared `hardenedNamespaceSelector` across all 3 backends fails closed on pinned blocked namespaces and embeds `NotIn` `EffectiveBlockedTargetNamespaces()` on `kubernetes.io/metadata.name` (mapped to `k8s:io.kubernetes.pod.namespace` in Cilium) to close post-validation label-mutation TOCTOU gaps.
- **Bidirectional FQDN Glob Overlap, `+listType=set` Duplicates & 64-bit `PolicyName` (`#36` → `#42` → `#48`)**:
  - `NewValidator` validates `BlockedFQDNPatterns` at construction; `fqdnPatternsOverlap` fails closed on glob errors, normalizes `**.` to `*.`, and performs label-by-label bidirectional intersection (`req="*.example.com"` blocked against `api-*.example.com`, `*secret*.sub.example.com`, `**.corp.example.com`, `secret.*.com`).
  - Rejects duplicate normalized FQDNs, canonical CIDRs, and `(port, protocol)` pairs in Stage 2 (and deduplicates defensively in renderers for CNP `+listType=set`), rejects `PodUnknown` and terminating namespaces in Stage 4, and widens `PolicyName` hash suffix to 16 hex chars (64-bit).

---

## 8. LLM Reviewer, Signed Human Card & 6 Notification Channels (`internal/review` — Approved `5c8837c`, `#48`)

- **Long-Poll Timeout Separation & Redirect Blocking (`#37` → `#46` → `#48`)**:
  - `cloneClientForLongPoll` (`Timeout: 0`, `CheckRedirect: noRedirectPolicy`) with per-request `pollDuration + 10s` deadlines prevents the 15s RPC timeout from aborting 30s Matrix `/sync` and Telegram `getUpdates` long-polls; automatic redirects are disabled (`http.ErrUseLastResponse`) across default `llm` and `notifier` clients.
- **Matrix Capability Isolation, LLM Log-Reflection Prevention & Unicode `Cf` Stripping (`#37` → `#46` → `#48`)**:
  - Removed capability-bearing `ReviewCardURL` from shared Matrix room alerts, enforced qualified `<namespace>/<name>` references, and filtered scrollback via `sentAtMs` vs `origin_server_ts`.
  - `parseStrictDecision` returns static error strings (blocking prompt-injected LLMs from reflecting `<verified_user_prompt>` into `slog` via unknown JSON keys or invalid `action` values), bounds/sanitizes `Justification` (`<= 2000` runes), fails closed on `finish_reason == "content_filter"`, scrubs `*url.Error` across providers, and strips `unicode.Cf` (Tag block `U+E0000..U+E007F`, Bidi overrides, zero-width) and `U+2028`/`U+2029` while escaping `&`/`<`/`>`/`＜`/`＞`.
- **Constant-Time Token-First Verification, 2-Form HTML Card & Bot Isolation (`#37` → `#46` → `#48`)**:
  - `VerifyCallbackToken` performs constant-time SHA-256 comparison *before* expiry/phase checks (closing pre-token `410` state oracles); HTML card splits Approve and Deny into separate `<form>` elements and rejects simultaneous preset + custom reason (`400`); `*http.MaxBytesError` maps to `413`; `maxConflictRetries = 5` returns conflicts while still `PendingReview`.
  - Discord enforces `channel_id == p.channelID`, clears components via `UpdateOnDecision` on Modal deny, bounds Opcode 10 `Hello` read (`15s`), rejects `wss://` → `ws://` resume downgrades, tracks `hasSeq`, and adds `math/rand/v2` jitter; Telegram enforces `TELEGRAM_CHAT_ID` on callbacks and `ForceReply` and preserves pending `ForceReply` on empty/sticker replies.

---

## 9. Wave 3A: Reconciler, Lifecycle Sweeper & Stateless MCP Server (`internal/controller` `beff99d`, `internal/mcpserver` `61acf5a`, `#62`)

- **Confirmed Child-Policy `NotFound` Gating (`#55` → `#57` → `beff99d`)**:
  - Firing an async `Delete` without confirming `NotFound` could clear `PolicyApplied=false` or delete a terminal CR past `AUDIT_RETENTION` while a finalizer-held child NetworkPolicy/CNP remained enforced. Unified terminal transitions through `transitionToTerminalAndCleanup` + `deleteChildPolicyOnce`: terminal `Phase` commits first (preventing re-application), `PolicyApplied` stays `true` and `AUDIT_RETENTION` CR deletion is blocked until `Get` confirms `NotFound` (requeuing on `deleteConfirmPollInterval`), and `PolicyKind` mismatches also delete stray child policies.
- **Reconciler Pod Binding, Post-`NotifyAll` Conflict Safety & Token Scrubbing (`#55` → `#57` → `beff99d`)**:
  - `isPodTerminatedOrMismatched` enforces `PodRunning`, `enrolled == "true"`, and exact `pod-id` match (catching `PodUnknown` and tampered CRs).
  - Post-`NotifyAll` `NotifiedAt` updates run in a bounded `Conflict`-retry loop so a benign RV conflict never rotates `CallbackTokenHash` or sends duplicate alerts; `sanitizeNotifyError` scrubs `rawToken` and signed `reviewCardURL` from any returned reconcile error; `Sweeper.needsReconcile` immediately queues unrecognized non-terminal phases; `LifecycleManager` rejects surrounding whitespace fail-closed.
- **MCP & Lifecycle Strict JSON Anti-Smuggling, Stage 1 Precedence & CR Leak Cleanup (`#54` → `#56` → `61acf5a`)**:
  - Added `internal/mcpserver/strict_json.go` (`decodeStrictJSONObject`) enforcing UTF-8, depth `<= 64`, zero duplicate exact keys, and exact case-sensitive structural key allowlisting across all 5 MCP tools and `/api/v1/lifecycle/*` (preventing Go `encoding/json` case-folding differentials like `_ATTESTATION_ID` vs JCS hooks).
  - Fixed Stage 1 FQDN capability check on `NETWORK_POLICY_KIND=kubernetes` to take precedence over Stage 2 `ParseDuration`; wrapped `cleanupPrompt` in `sync.Once` to avoid double peer fan-out; added bounded `deleteLeakedNAR` if post-`Create` `Status().Update` fails; read full bounded lifecycle request body via `io.ReadAll(MaxBytesReader)` so oversized trailing bytes return `413`; guarded zero-value `ClientNARWatcher` against `time.NewTicker(0)` panic.

---

## 10. Wave 3B: HA Binary Wiring & End-to-End Verification (`cmd/karinokagi` `c64e1c2`, `test/e2e` `864f2e3`, `#76`)

- **Active SSE `/mcp` Shutdown, Independent Observer Timeouts & `:8080` `/readyz` (`#68` → `#70` → `c64e1c2`)**:
  - Because `:8080` omits a global `WriteTimeout` to support long-lived SSE `/mcp` streams, `serveHTTPWithListener` wires a cancellable `srv.BaseContext` that cancels on SIGTERM before `srv.Shutdown`, forces `_ = srv.Close()` on error, and joins `<-errCh`.
  - Extracted `newDecisionObserver` running `DeletePromptAll` and `UpdateAll` concurrently with independent `context.WithoutCancel(obsCtx)` timeouts so one slow sibling peer cannot starve chat button cleanup.
  - Added `httpReady` `atomic.Bool` + `httpReadyChecker` on `/readyz` (`false -> true -> false`), startup `validatePeerTokenFile` (symlink-safe regular-file non-empty read without echoing token bytes), and structured JSON `logger.Error` for post-init fatal errors.
- **Event-Driven E2E Wakeup Proof & Nested-Cgroup `kind` Observation (`#67`, `#69` → `#72` → `864f2e3`)**:
  - Setting `mcpserver.WithPollInterval(time.Hour)` in `test/e2e/harness_test.go` guarantees every cross-replica human-review and policy-applied `/mcp` wakeup in E2E comes strictly from `ClientNARWatcher.Notify`.
  - E2E covers real 2-tier DNS-SAN-only TLS 1.3 peer mesh, real `deploy/hooks/karinokagi-hook.sh` execution, DeepSeek-style hash-only cross-replica attestation + consumed `_attestation_id` replay fail-close, single-use callback token replay + `CallbackTokenHash == ""`, exact Cilium `strict` `rules.dns` (`MatchName: "api.github.com"`, no wildcard `*`), non-empty `AssertNoSecretOrPromptLeakage`, and clean teardown ordering (`appServer`/`webhookServer` before `peerHTTP`).
  - **Remote VM `kind` finding**: Inside this remote Ubuntu sandbox (`Docker 29.10.0`, `cgroup2fs` `0::/init.scope`), `kind create cluster` (`kind v0.33.0`, `kindest/node:v1.37.0`) boots the container and writes kubeadm manifests, but `kubelet` crash-loops under nested systemd cgroup restrictions before starting static pods (`6443: connection refused`). `TestKindClusterE2E` enforces a strict contract: fails hard when `KIND_E2E=1` is explicitly set, and skips cleanly with guaranteed `kind delete cluster` cleanup (`docker ps -a` empty) when nested VM cgroups prevent cluster boot.

---

## 11. Wave 4: OCI Helm Chart Migration, `README.md` & ADRs (`726914b`, `45b9c74`, `1aac0e0`, `96bebce`)

- **Helm v4.3.3 `GHSA-93vf-7wpc-3qjq` External `$ref` Denial (`#89` → `96bebce`)**:
  - Security-patched Helm `v4.3.3` and `v3.22.2` permanently block external `http(s)://`/`file://` `$ref` resolution in `values.schema.json`. To extend `bjw-s-labs/common` `5.5.2` via `$ref` without copy-pasting hundreds of lines of upstream schema into git, `deploy/helm/values.karinokagi.schema.json` (tracked in git) declares `allOf: [{"$ref": "https://raw.githubusercontent.com/bjw-s-labs/helm-charts/common-5.5.2/charts/library/common/values.schema.json"}]`, and `deploy/helm/scripts/build-schema.sh` reads `common/values.schema.json` from the `Chart.lock`-verified `charts/common-5.5.2.tgz`, asserts its `$id` matches the exact `$ref` URL, and composes an offline self-contained `deploy/helm/values.schema.json` (`#/$defs/common`). Both `charts/*.tgz` and generated `values.schema.json` are gitignored, while `.helmignore` excludes `scripts/` and `values.karinokagi.schema.json` so the packaged OCI chart ships the composed `values.schema.json`.
- **YAML `float64` Scientific Notation on `TELEGRAM_ALLOWED_USER_IDS` (`#90` → `#91` → `96bebce`)**:
  - YAML numbers unmarshal as `float64` in Go/Helm templates; `printf "%v"` switches to `%g` scientific notation (`1.23456789e+08`) at `>= 1e6`, crashing KariNoKagi's `[]int64` parser at startup. Fixed in `deploy/helm/templates/common.yaml` to preserve string IDs verbatim and format numeric IDs with `printf "%d" (int64 $uid)`, paired with `oneOf: [integer, string]` in `values.karinokagi.schema.json` (protecting >53-bit Telegram IDs) and a YAML `-f` regression test in `internal/admission/vap_cel_test.go`.
- **RBAC `serviceAccount.karinokagi.forceRename` Sync, `mktemp` Mode & Clean-Checkout `helm-prepare` (`#90` → `#91` → `96bebce`)**:
  - `deploy/helm/templates/_helpers.tpl` (`karinokagi.serviceAccountName`) now resolves `controllers.karinokagi.serviceAccount.name`, then `serviceAccount.<id>.forceRename`, then `serviceAccount.<id>.nameOverride` (via `tpl ... | lower`), preventing `ClusterRoleBinding`/`RoleBinding` from desyncing from the Deployment SA.
  - `deploy/helm/scripts/build-schema.sh` runs `chmod 0644` on the `mktemp` output before `mv` so `values.schema.json` is never packaged as `0600` in OCI tarballs.
  - Added fast, idempotent `[tasks.helm-prepare]` in `mise.toml` wired as `depends = ["helm-prepare"]` on `[tasks.test]` and `[tasks.e2e]` so fresh checkouts pass `mise run test` / `mise run e2e` immediately with zero repeat network hits.
- **Documentation & Governance Separation (`45b9c74`, `1aac0e0`, `17cbac9`)**:
  - User-facing onboarding, Japanese **仮の鍵** etymology, and verified Helm OCI + keyless `cosign` installation live in root `README.md` (`1aac0e0`), while all internal plan/progress/review records (`REVIEWER-{FOUNDATION,SEC,CORE,W3A,FINAL,W4}.md`) and ADRs (`0001`–`0007`) live under `.agents/docs/`.

---

## 12. Wave 5: Agent Onboarding (`AGENTS.md`), Deep Reference Guides & ADRs `0008`–`0012`

- **Small-Model-Friendly `AGENTS.md` Entrypoint (`AGENTS.md`)**:
  - Synthesized all hard security invariants, concrete anti-patterns discovered across Waves 1–4, HA/race-free ordering best practices, the mandatory `.agents/docs/` + `.agents/docs/adr/` maintenance rule, and a complete index table covering every document under `.agents/docs/` so even smaller local models can navigate the repository accurately without context bloat.
- **Deep Agent-Facing Guides (`.agents/docs/`)**:
  - Added [`ARCHITECTURE-AND-FLOWS.md`](./ARCHITECTURE-AND-FLOWS.md) (15-package dependency graph, Active-Active vs. Leader-Elected matrix, 4 end-to-end Mermaid sequence flows), [`SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md`](./SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md) (8 threat actors, complete control→file→symbol→test defense-in-depth matrix, `user_prompt`/secret lifecycle invariants), and [`DEVELOPMENT-AND-TESTING-GUIDE.md`](./DEVELOPMENT-AND-TESTING-GUIDE.md) (`mise` cheat sheet, 7 subsystem extension recipes, 4 test tiers, and sandbox/local-model troubleshooting).
- **Expanded ADR Audit Trail (`0008`–`0012`)**:
  - Completed the ADR suite in `.agents/docs/adr/` with `0008` (stateless Streamable-HTTP MCP & verbatim JCS argument hashing), `0009` (strict JSON anti-smuggling across trust boundaries), `0010` (2-tier ECDSA P-256 PKI & DNS-SAN-only peer TLS 1.3), `0011` (Helm OCI distribution, `bjw-s-labs/common`, & offline schema composition for `GHSA-93vf-7wpc-3qjq`), and `0012` (4-tier layered testing & production-faithful `kind` E2E), indexed in `.agents/docs/adr/README.md`.

---

## 13. PQC PKI Migration Wave: Split ML-DSA-87 PKI, CNSA 2.0 `:8444`, K8s 1.38 Baseline (`0c2f9d4`, `d7df8d4`, `7679eaf`, `8247dcd`)

- **cert-manager `MLDSAPrivateKeys` feature-gate rendering is chart-value driven, NOT `controller.extraArgs` (`d7df8d4`, `8247dcd`)**:
  - The original plan sketch (and the earlier `karinokagi-pqc-pki-migration-plan.md` draft's yaml snippet) guessed `controller.extraArgs: [--feature-gates=MLDSAPrivateKeys=true]`. The cert-manager **v1.22 Helm chart** actually renders the gate from the **top-level `featureGates`** value (controller) and **`webhook.featureGates`** (webhook), each expanding to `--feature-gates=MLDSAPrivateKeys=true` on the respective Deployment. `e2e-kind.yaml` and local KIND runs must therefore set BOTH `--set featureGates=MLDSAPrivateKeys=true --set webhook.featureGates=MLDSAPrivateKeys=true`. Without the gate on either component the MLDSA `privateKey` specs are rejected and the split-PKI `Certificate`s never become Ready — the fail-closed KariNoKagi controller never starts.
- **`kindest/node` v1.38.x is NOT published to Docker Hub (as of 2026-12-30) — kind-config pins the upstream staging image (`8247dcd`)**:
  - Docker Hub `kindest/node` latest published tag is **`v1.37.0`** (pushed 2026-08-26; re-verified via the Docker Hub tags API on 2026-12-30: zero `v1.38*` tags). `test/e2e/kind-config.yaml` therefore pins `gcr.io/k8s-staging-kind/node:v1.38.0@sha256:d9355c0e...` — the exact Kubernetes 1.38.0 node image kind `main` itself uses as its default (upstream commit `e0225587c286`, "bump default image to staging v1.38.0 node image"), publicly pullable anonymously. A `TODO(step-4/follow-up)` in `kind-config.yaml` says to switch back to the published `kindest/node:v1.38.x` tag (keeping the digest) and drop the staging-registry dependency once it ships.
- **`deploy/hooks/karinokagi-hook.sh` requires bash ≥ 4.4 (`shopt -s inherit_errexit`) — macOS hosts fail, CI passes (`65f1029` hook, re-confirmed during Step 4)**:
  - The hook's fail-closed error propagation in subshells relies on `shopt -s inherit_errexit` (bash 4.4+). macOS `/bin/bash` is **3.2.57**, so `mise run test-hooks` and `TestE2E_HarnessHookScriptCrossReplicaIntegration` (`test/e2e/active_active_e2e_test.go`, invokes `exec.CommandContext(ctx, "bash", hookScript, ...)`) fail on this host with `line 14: shopt: inherit_errexit: invalid shell option name` (reproduced 2026-12-30). CI (`ubuntu-latest`, bash 5.x) is unaffected.
  - **No clean repo-side fix exists:** `mise.toml` cannot install bash — verified against mise 2026.12.10: `bash` is not in the mise tool registry, there is no aqua registry for it, the ubi backend was removed, and `asdf:bash` is an uninstalled unvetted community plugin (supply-chain risk, rejected per AGENTS security rules). No bash ≥ 4.4 exists anywhere on the host (no Homebrew bash). Weakening the hook's `inherit_errexit` would degrade a fail-closed security control and was rejected. **Outcome: documented-only** — macOS hosts must provide bash ≥ 4.4 outside mise (e.g. `brew install bash`, latest 5.3) before running hook tests; recorded in `DEVELOPMENT-AND-TESTING-GUIDE.md` (§2.7 + troubleshooting). Do not "fix" this by editing test logic or the hook.
- **Go 1.27.4 ML-DSA middlebox interop bug; 1.27.5 is the enforced floor (`7679eaf`)**:
  - Go **1.27.4** has an ML-DSA TLS middlebox interoperability bug; **1.27.5** fixes it and carries updated TLS 1.3 key-share ordering. `go.mod` declares `go 1.27.5` and `mise.toml` pins `go = "1.27.5"`. The `Dockerfile` builder `golang:1.27-bookworm@sha256:d5451473...` already resolves to Go 1.27.5 (verified via the Docker Hub registry API during the migration wave). Any future digest refresh must re-confirm the resolved Go patch is ≥ 1.27.5.
- **`GODEBUG` / `GOFIPS140`: zero occurrences repo-wide; if `GOFIPS140` is ever enabled, pin `v1.26.0`**:
  - Repo-wide grep (excluding `.git`/`.mise-tmp`) confirms **zero** `GODEBUG`/`GOFIPS140` occurrences in any source, template, workflow, or config (the literal `GODEBUG` only appears inside the compiled Go runtime string table of the gitignored `bin/karinokagi` artifact and in docs that note its absence) — CNSA 2.0 is enforced strictly in code on `internal/peer/tls.go` (`CurvePreferences: [tls.MLKEM1024, tls.SecP384r1MLKEM1024]` + `VerifyConnection` ML-DSA-87 policy), never via global `GODEBUG=tlsauth=...` (which would also break the cluster-managed `client-go` → `kube-apiserver` path). If `GOFIPS140` is ever enabled in a build, it MUST pin `GOFIPS140=v1.26.0` — `v1.0.0` and `certified` disable `crypto/mldsa` entirely, which would fail-closed every ML-DSA handshake.

---

## 14. ADR 0014 Unified Build Abstraction Wave: GHA Surface Restructure & Review Round 2 (2026-12-30)

- **Reusable-workflow caller-permission downgrade cap — a caller job's narrow permissions silently nullify the called workflow's declared scopes (B1, review round 2)**:
  - Subtle bug class: GitHub's reusable-workflow semantics only allow the caller to **downgrade** the `GITHUB_TOKEN` permissions passed to a called workflow, never elevate them. `release.yaml`'s `build` caller job originally declared `permissions: contents: read`, so the called `build.yaml` image/chart jobs — despite declaring `packages: write` — received a read-only token in release mode, and every gated ghcr login / `docker/build-push-action` push / `helm push` would have failed 401/403. The failure mode is insidious in both directions: a callee's declared scopes can be silently capped (release-path-fatal), while both files still look correctly permissioned, and the direct push/PR mode (which never exercises those steps) stays green.
  - Fail-closed by accident, release-path-fatal by design: nothing errors until the first registry write in release mode.
  - **Fix + lesson:** the caller job must explicitly grant **every scope the called workflow needs** — `release.yaml`'s `build` job now declares `contents: read` + `packages: write` with an in-file comment citing the downgrade cap and the ADR 0014 trust model (explicit caller-side grant). When introducing any `workflow_call` consumer, audit the callee's job-level permission declarations and mirror them in the caller's `permissions:` block.
  - Related round-2 finding (non-blocking): `README.md` still documented the retired `v*.*.*` tag-push signing model and its cosign `IDENTITY_REGEXP` carried a trailing `v` that broke verification for bare-semver releases like the repo's actual `0.0.1` — both corrected (identity regexp now ends `...release.yaml@refs/tags/`, matching bare and `v`-prefixed tags; signing identities remain `release.yaml`-based because signing happens in its publish job).

---

## 15. LLM Reviewer Hardening Wave: Prompt Provenance, Strict Parsing, Escalation Reliability & Privacy Regression (ADR 0016; commits `2ca9d08`..`ba03d04`)

- **OpenCode assistant-output fallback removed after v1.18.x field verification (`ba03d04`, PLAN 5.7 / ADR 0016 adapter fix)**:
  - The OpenCode adapter (`deploy/hooks/opencode-plugin.ts`) previously fell back to assistant-authored fields when deriving the captured prompt. Verification against `@opencode-ai/plugin` v1.18.x (`Hooks["chat.message"]`) established that the documented hook input carries `sessionID/agent/model/messageID/variant` and NO prompt/text field, and the output's `message` is a `UserMessage` with no text field — message text lives in `parts` that MIX human text with system-injected synthetic parts. No documented field is provably and exclusively human-authored.
  - **Fix**: the adapter extracts ONLY explicitly supplied human input fields (`input.prompt` / `input.text`) and THROWS fail-closed when none is present; it never stages assistant/output content and never stages `""`. The shared hook (`karinokagi-hook.sh`) was hardened the same way: only the exact audited `"prompt"` field is accepted (assistant-ish `.message` and unproven `.input.prompt` fallbacks removed). Pinned by `test_hooks_part2.sh` suite 2 (both adapters must fail closed on assistant-only payloads).
- **Outer attest envelope duplicate/case-folded gap fixed via `internal/jsonstrict` (`d19365d`)**:
  - `POST /api/v1/attest` previously decoded its envelope with a standard-library decoder path that accepted duplicate exact keys (last-wins) and case-folded field names (`"User_Prompt"` → `UserPrompt`, `"_ATTESTATION_ID"` → `_attestation_id`) — an attacker could smuggle a second `user_prompt`/`_attestation_id` past Go struct validation while the duplicate/case variant survived in the raw bytes.
  - **Fix**: the new shared parser `internal/jsonstrict` (`ParseObject` + `Limits` + static sentinel errors) now front-ends the attest envelope (`internal/identity/attestor.go`), the JCS canonicalizer (`internal/attest/canonical.go`), MCP tool args (`internal/mcpserver/strict_json.go`), and LLM decision parsing (`internal/review/llm/llm.go`): zero duplicate exact keys at any depth, exact-byte case-exact key identity (so `{"a":1,"\u0061":2}` collides), depth/size/item bounds, invalid-UTF-8 and unpaired-surrogate rejection, no trailing data. Errors are static sentinels — attacker-controlled keys/values are never reflected. Pinned by `attest_envelope_test.go` + `jsonstrict_test.go` (incl. marker-non-reflection).
- **PromptStore silently evicted live review evidence (`883c02c`)**:
  - `attest.PromptStore.Put` evicted the soonest-expiring entry at capacity, which could destroy the prompt evidence of a LIVE `PendingReview` NAR — the human card would then render no evidence for a request still awaiting decision (PLAN §2.7).
  - **Fix**: `Put` purges expired entries and THEN returns the typed `ErrPromptStoreCapacity` without evicting live entries; `runHumanReview` treats a `Put` failure as fail-closed: cleanly remove the untransitioned empty-phase NAR and return a static deny — never an evidence-less `PendingReview`. Pinned by `prompt_store_capacity_test.go`, `prompt_store_contract_hardening_test.go`, and `mcpserver/prompt_store_capacity_test.go`.
- **Ask-human was a potential notification black hole (`8e132cf`, ADR 0016 §4 / watch-out 16)**:
  - `REVIEW_MODE=alert` was rejected at startup without a human notifier, but `REVIEW_MODE=llm` was not — a successful `ActionAskHuman` (or `LLM_ERROR_FALLBACK=ask-human`) could create a `PendingReview` NAR even when no notifier could be constructed, stranding the request forever with nobody alerted. `EffectiveLLMErrorFallback()` already degraded ask-human→deny for the FALLBACK path, but the ordinary successful-ask-human path had no guarantee.
  - **Fix**: startup validation requires a successfully CONSTRUCTED notifier (`dispatcher.HasProviders()`, not merely a config string) for BOTH review modes (`cmd/karinokagi/app.go`), and `runHumanReview` denies with a static reason BEFORE any NAR creation when `Dependencies.HumanEscalationAvailable` is false at runtime. Pinned by `trust_routing_hardening_test.go` + `mcpserver_test.go` (`TestLLMAskHumanWithoutNotifierFailsClosed`).
- **BSD/macOS coreutils portability traps in the hook staging path (`65f1029`, re-confirmed during hardening)**:
  - The staging path passes an explicit `--` end-of-options separator to every `chmod`/`rm`/`mv` invocation (`chmod 0600 -- "$tmpfile"`, `rm -f -- "$tmp"`, `mv -f -T -- ...`): without it, a path that begins with `-` (mktemp template output or a session-derived name) is parsed as an OPTION by BSD/macOS utilities, which can silently apply the mode to the wrong operand or fail unpredictably — a permissioning trap on macOS that GNU coreutils on Linux tolerates differently.
  - `mv -T` (`--no-target-directory`) does not exist on BSD mv, so the hook probes `mv --help` for `--no-target-directory` and falls back to plain `mv -f --`; and the hook test suites require GNU coreutils first on PATH on macOS (`test_hooks_part2.sh` prepends `/opt/homebrew/opt/coreutils/libexec/gnubin`) because BSD `stat`/`mv` lack the needed semantics. Together with the bash ≥ 4.4 floor (§13 — `shopt -s inherit_errexit`; macOS system bash 3.2 unsupported), this means hook development/testing on macOS MUST use Homebrew bash + GNU coreutils; CI (`ubuntu-latest`) is unaffected.
- **Destructive-receive test-observation bug in the trust-routing suite (`46491f6` hardening tests; fixed at Stage E5b)**:
  - The original `TestTrustRoutingUnverified` escalation branch drained the PendingReview spy channel AFTER `CallTool` returned and asserted `>= 1` transitions. The observer goroutine's channel receive is DESTRUCTIVE, so the post-observation drain could never re-observe the single transition — the assertion was unsatisfiable by ANY server that creates exactly one PendingReview (it would have "failed" a correct implementation, or masked a broken one).
  - **Fix pattern**: observe through a signal channel — the observer consumes the transition, records it, and cancels the wait (same pattern as `TestAskHumanWithEscalationCreatesPendingReviewAndStoresPrompt`). If the server regresses to a non-escalating outcome, the observed UID stays empty and the assertion still fails. Lesson: a channel receive is a one-shot observation; never assert twice on the same event through it. (The same one-shot subtlety shaped the WP8 privacy suite's RAM-evidence read: the evidence must be read from the store INSIDE the observer, before server-side cleanup can wipe it.)
- **JCS canonicalisation compatibility pinning across the strict-parser swap (`d19365d`, watch-out 10)**:
  - Tool-input attestation hashes are correlated across hook, server replicas, and peer lookups — any strict-JSON front-end refactor (the swap onto `internal/jsonstrict`) MUST keep every success-path canonical byte string and SHA-256 digest byte-identical, or cross-replica hash lookups silently break (fail-closed, but broken).
  - **Approach**: `internal/attest/jcs_compatibility_test.go` pins canonical vectors + digests captured from the PRE-refactor (`encoding/json.Decoder`-token-based) parser: number formatting (incl. `-0`, big/int-float, underflow-to-zero), string escaping/emoji/UTF-16 key ordering, depth-65 acceptance, top-level scalars. Failure paths are pinned as REJECTION only (not message text), because the shared parser returns static sentinels instead of key-reflecting errors. Any future parser change must keep these green.
- **HTTP/1 request-body drain governs server-side cancellation observation (WP8 timeout test lesson)**:
  - When pinning that the LLM per-request timeout is enforced end-to-end (the endpoint observes cancellation), a test handler that never reads the request body stalls the Go HTTP/1 server-side connection state machine: the client-side deadline fires, but the server never observes the disconnect while the body sits unread. Real endpoints drain the body; the test handler must too (`io.Copy(io.Discard, r.Body)`) before blocking on `r.Context().Done()`. Recorded so future timeout/cancellation tests do not chase a phantom production defect.

---

## 16. Phase 4 Hook Hardening: Size/Content Re-Validation, Zero `MAX_ARG_STRLEN`, Portable Locking & Stock OpenCode Support (H4a–H4c)

- **Linux `MAX_ARG_STRLEN` (128 KiB) silently masked the oversized-prompt regression test (`deploy/hooks/karinokagi-hook.sh`, `test_hooks_part2.sh`)**:
  - Passing a 131,072-byte string via `jq -n --arg p "$big"` in `test_hooks_part2.sh` hit Linux `execve` `E2BIG` (`/usr/bin/jq: Argument list too long`), piping empty stdin to `prompt-submit`; the test only checked `(( rc != 0 ))`, masking the failure as a false pass. Production `cmd_pre_tool_use` carried the same hazard via `--argjson tool_input "$tool_input"`.
  - **Fix (H4a)**: Extracted shared `validate_prompt_file_content` (enforcing `KARINOKAGI_MAX_PROMPT_BYTES`, non-empty, and non-whitespace) called in BOTH `cmd_prompt_submit` (before staging) and `cmd_pre_tool_use` (under lock before reading/transmitting, blocking tampered staged files with zero HTTP calls); replaced all `--argjson tool_input "$tool_input"` argv calls with stdin piping (`<<< "$tool_input"`). Tests now pipe payloads directly from Python stdin, assert `rc == 2` and exact size stderr diagnostics, cover the `65536`/`65537` boundary, tamper re-validation, and `>128 KiB` `tool_input`.
- **Portable lock serialization & mathematically disjoint `@`-keyed per-turn isolation (`deploy/hooks/karinokagi-hook.sh`, `hermes_plugin.py`)**:
  - Unserialized concurrent `prompt-submit`/`turn-end` invocations could lose `<session_id>.turn` counter increments, and flat `<session_id>.prompt` files could not isolate concurrent turns within a session when harnesses supply a turn/message ID.
  - **Fix (H4b)**: Added `acquire_prompt_lock` / `release_prompt_lock` on `<prompt_dir>/.karinokagi.lock` (never unlinked, avoiding `flock` inode races; `flock -x -w 10` with atomic `mkdir` spin-lock fallback, always released before `curl`), unified `EXIT` trap cleanup for temp files + locks, and `@`-delimited `<session_id>@<turn_id>.prompt` staging (`@` is forbidden in both `SESSION_ID_REGEX` and `TURN_ID_REGEX`, preventing dot-in-`session_id` collisions such as `foo@bar.prompt` vs `foo.bar.prompt`). Unkeyed `pre-tool-use` resolves a single active prompt unambiguously and fails closed (exit 2) when `>= 2` active turns exist. `hermes_plugin.py` accepts optional `turn_id: str | None = None`.
- **Stock OpenCode `UserMessage` part filtering with fail-closed queued-message isolation (`deploy/hooks/opencode-plugin.ts`)**:
  - Stock OpenCode `chat.message` supplies `output: { message: UserMessage; parts: Part[] }` (no `input.prompt`/`input.text` and no `output.message.text`), mixing human text with `synthetic: true`, `ignored: true`, and non-text parts.
  - **Fix (H4c)**: `extractHumanPrompt` checks explicit `input.prompt`/`input.text` first (non-string throws without falling through to `output`), then accepts stock OpenCode `output` ONLY when `output.message.role === "user"`, `output.message.sessionID` matches `input.sessionID` (if present), NEVER consults `output.message.text`, and joins strictly `type === "text"` parts where `synthetic` and `ignored` are absent/`false` (throwing fail-closed if empty/whitespace). Forwarding `input.turn_id ?? input.messageID` enables `@`-keyed isolation so a single stock OpenCode turn works end-to-end while concurrently queued messages fail closed on unkeyed `tool.execute.before`.
