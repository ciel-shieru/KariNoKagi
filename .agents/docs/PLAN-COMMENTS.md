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
