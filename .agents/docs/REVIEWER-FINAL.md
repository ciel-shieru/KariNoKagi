# Reviewer Record — `reviewer-final`

| | |
| :--- | :--- |
| **Role** | Independent, adversarial security, HA wiring, and E2E verification reviewer (`gemini-4-neon-high`), read-only on the repository |
| **Wave** | Wave 3B: controller binary wiring (`cmd/karinokagi/**`, `.gitignore`), multi-replica + `kind` E2E test suite (`test/e2e/**`), and repository-wide release gate |
| **Workers audited** | `app-cmd` (`cmd/karinokagi/**`, `.gitignore`), `e2e-suite` (`test/e2e/**`) |
| **Overall status** | **Wave 3B complete.** Both `app-cmd` (`c64e1c2`, `#71`/`#73`) and `e2e-suite` (`864f2e3`, `#74`/`#75`) 100% **approved** (`#76`); `go mod tidy` direct-import promotion caught in `#76` resolved in `726914b` |
| **Related docs** | [`PLAN.md`](./PLAN.md), [`PLAN-PROGRESS.md`](./PLAN-PROGRESS.md), [`PLAN-COMMENTS.md`](./PLAN-COMMENTS.md), [`REVIEWER-FOUNDATION.md`](./REVIEWER-FOUNDATION.md), [`REVIEWER-SEC.md`](./REVIEWER-SEC.md), [`REVIEWER-CORE.md`](./REVIEWER-CORE.md), [`REVIEWER-W3A.md`](./REVIEWER-W3A.md), [`adr/README.md`](./adr/README.md) |

---

## Section 1: Review Charter, Criteria, and What to Look For

This reviewer guards the **assembly and end-to-end verification** of the entire system: ensuring the entrypoint wires active-active and leader-elected planes cleanly without runtime deadlocks, readiness races, or secret leaks, and ensuring E2E tests prove real security invariants rather than passing on mocks, fast polling shortcuts, or vacuous assertions.

### 1.1 Active-Active HA wiring, readiness, and graceful shutdown (`cmd/`)

- **Strict active-active vs. leader-elected split.** HTTP/MCP (`/mcp`, `/api/v1/attest`, `/api/v1/lifecycle/*`, `/review/*`, `/api/v1/reviews/*`), `/mutate-pod`, `:8444` peer TLS server, and local RAM janitors must run with `NeedLeaderElection() == false` on every replica. Only `NARReconciler`, `Sweeper`, and outbound chat consumers (`Dispatcher.RunConsumers`) run under `NeedLeaderElection() == true`.
- **Long-lived SSE `/mcp` streams during SIGTERM.** The `:8080` HTTP server must harden `ReadHeaderTimeout`, `IdleTimeout`, and `MaxHeaderBytes` while omitting a short global `WriteTimeout` (so SSE `/mcp` streams survive `REVIEW_TIMEOUT`). Crucially, it must wire a cancellable **`BaseContext`** so SIGTERM cancels open streaming request contexts immediately rather than stalling `srv.Shutdown` for the full grace period; force `srv.Close()` on `Shutdown` error and join the listener goroutine (`<-errCh`).
- **Complete `/readyz` coverage.** Checking only the webhook `:8443` listener leaves a window during rolling updates where Kubernetes routes ClusterIP `/mcp`, `/api/v1/attest`, and `/review/*` traffic before `:8080` binds or while it drains. Register an explicit `:8080` readiness check (`false -> true -> false` via `atomic.Bool`).
- **Independent observer budgets.** When a human decision observer triggers both cross-replica RAM prompt wipes (`DeletePromptAll`) and chat UI updates (`UpdateAll`), sharing one sequential timeout allows a single unreachable peer to starve `UpdateAll` and leave stale interactive buttons in Discord/Telegram/Matrix. Derive independent bounded timeouts from `context.WithoutCancel(obsCtx)` and run them concurrently.
- **Fail-closed startup checks & typed-nil traps.** Validate `PEER_TOKEN_PATH` (symlink-safe regular file, readable, non-empty, bounded size, never echoing token bytes), webhook/peer TLS certs, and `REVIEW_MODE=alert` notifier presence at startup. Avoid passing typed-nil pointers into Go interfaces (`controller.Notifier`, `mcpserver.LLMReviewer`). Emit post-init startup/runtime errors as structured JSON `slog` records without leaking secrets.
- **Event-driven multi-replica wakeup.** Bridge the `controller-runtime` informer cache for `NetworkAccessRequest` Add/Update/Delete (including `DeletedFinalStateUnknown`) directly into `ClientNARWatcher.Notify` so human decisions on Replica A wake `/mcp` on Replica B without polling lag.

### 1.2 End-to-End test rigor (`test/e2e/`)

- **Real interconnected components, zero shortcut masks.** E2E suites must assemble real `PodMutator`, real `ValidatingAdmissionPolicy` CEL evaluation against the repo's actual manifest, real 2-tier DNS-SAN-only TLS 1.3 peer certs, real `OutOfBandHookAttestor`, real `mcp.NewClient` + `StreamableClientTransport`, real `Validator` (Stages 1–5), real `NARReconciler`/`Sweeper`/`LifecycleManager`, real `human.Coordinator`, real `coder/websocket` Discord Gateway, and real `deploy/hooks/karinokagi-hook.sh` execution.
- **No polling crutches.** Setting a short watcher poll interval (e.g. `50ms`) masks broken event-driven informer wakeups. Force a long poll interval (`time.Hour`) in E2E so wakeups prove `ClientNARWatcher.Notify` actually works.
- **Test every security negative path end-to-end.** Prove: (a) hash-only cross-replica attestation without `_attestation_id`, (b) consumed `_attestation_id` replay fails closed, (c) single-use callback token replay fails closed with `CallbackTokenHash == ""` persisted, (d) strict DNS rules match exact hostnames (not wildcard `*`), (e) cross-pod `list`/`revoke` isolation fails closed, and (f) captured structured JSON `slog` output is **non-empty** (non-vacuous) and contains zero secrets or `user_prompt` substrings.
- **Clean goroutine & transport teardown.** Join WebSocket reader goroutines on mock server close, call `CloseIdleConnections()` on per-call TLS transports, shut down app/webhook servers before peer servers to avoid closed-connection handshake races, bound external subprocesses (`kubectl`) with timeouts, and guarantee zero leaked Docker/`kind` containers.
- **Honest environment handling.** Live `kind` cluster tests must fail hard when explicitly requested (`KIND_E2E=1`) and skip cleanly with exact diagnostics and cleanup only when nested VM cgroups prevent `kubelet` from booting.

### 1.3 Repository-wide release gate

- Independently run the full verification matrix via `mise`: `mise run verify`, `go mod tidy -diff`, `mise run test` (`-race -shuffle=on`), `mise run lint` + `--build-tags=e2e ./test/e2e/...`, `mise run vulncheck`, `mise run test-hooks`, `mise run build` (+ `--help` & `.gitignore` check), and `mise run e2e`.

---

## Section 2: Audits and Findings So Far

### 2.1 Worker `app-cmd` — `cmd/karinokagi/**`, `.gitignore`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#66` submission → `#68` changes requested | 5 findings |
| Round 2 | `#70` fixes → `#71` **approved** | Committed `c64e1c2` (`#73`, 4 files: `.gitignore`, `cmd/karinokagi/{app.go,app_test.go,main.go}`) |

| # | Severity | Scope | Root cause and exploit/failure mode | Required fix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| W-1 | **High (HA)** | `cmd/karinokagi/app.go` (`NewHTTPServer`, `serveHTTPWithListener`) | Missing `BaseContext` meant open SSE `/mcp` streams inherited `context.Background()` and ignored SIGTERM, stalling `srv.Shutdown` for 10s and failing to close connections. | Propagate cancellable `BaseContext`, force `_ = srv.Close()` on `Shutdown` error, join `<-errCh`, and test with an active SSE stream. | **Verified fixed and approved** (`c64e1c2`, `#71`/`#76`). Added `TestHTTPServerGracefulShutdownCancelsActiveSSEStream`. |
| W-2 | **Medium (HA)** | `cmd/karinokagi/app.go` (decision observer) | `DeletePromptAll` and `UpdateAll` shared a single sequential 5s `cleanCtx`, letting one slow peer starve chat button cleanup. | Run `DeletePromptAll` and `UpdateAll` concurrently with independent bounded timeouts derived from `context.WithoutCancel(obsCtx)`. | **Verified fixed and approved** (`c64e1c2`, `#71`/`#76`). Extracted `newDecisionObserver` + `TestNewDecisionObserverIndependentTimeouts`. |
| W-3 | **Medium (HA)** | `cmd/karinokagi/app.go` (`/readyz`) | `/readyz` checked only webhook `:8443`, allowing traffic to `:8080` before bind or during drain. | Track `:8080` readiness via `atomic.Bool` (`false -> true -> false`) and register `mgr.AddReadyzCheck("http", ...)`. | **Verified fixed and approved** (`c64e1c2`, `#71`/`#76`). Verified `httpReady` / `httpReadyChecker` lifecycle tests. |
| W-4 | **Medium (Security)** | `cmd/karinokagi/app.go` (`WireManager`) | Missing or empty `PEER_TOKEN_PATH` failed only at runtime instead of failing closed at startup; consumer runnable check did not verify `dispatcher.HasProviders()`. | Stat/read `cfg.PeerTokenPath` (symlink-safe regular file, non-empty, bounded, no token echo) at startup; tighten guard to `dispatcher != nil && dispatcher.HasProviders()`. | **Verified fixed and approved** (`c64e1c2`, `#71`/`#76`). Added `validatePeerTokenFile` + tests. |
| W-5 | Minor | `cmd/karinokagi/app.go` (`run`) | Post-init fatal errors printed plain text to `stderr` instead of structured JSON `slog` records. | Emit `logger.Error(...)` before returning post-init failures (with zero secret leakage). | **Verified fixed and approved** (`c64e1c2`, `#71`/`#76`). Added `TestRunStructuredJSONFatalErrorLog`. |

### 2.2 Worker `e2e-suite` — `test/e2e/**`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#67` submission → `#69` changes requested | 5 findings |
| Round 2 | `#72` fixes → `#74` **approved** | Committed `864f2e3` (`#75`, 3 files strictly under `test/e2e/`) |

| # | Severity | Scope | Root cause and exploit/failure mode | Required fix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| E-1 | **High (Test Rigor)** | `test/e2e/harness_test.go` | `mcpserver.WithPollInterval(50*time.Millisecond)` masked whether event-driven `ClientNARWatcher.Notify` actually woke `/mcp`. | Change to `mcpserver.WithPollInterval(time.Hour)` so wakeups prove real event dispatch. | **Verified fixed and approved** (`864f2e3`, `#74`/`#76`). |
| E-2 | **High (Security Coverage)** | `test/e2e/active_active_e2e_test.go` | Every MCP call passed `_attestation_id` (leaving hash-only cross-replica attestation untested), consumed `_attestation_id` replay was untested, and single-use callback token replay + `CallbackTokenHash == ""` were not asserted. | Add DeepSeek-style hash-only cross-replica test (`PathInspectHash` + `PopAttestationFromPeer`), consumed `_attestation_id` replay fail-close, and single-use callback token replay (`409`/`403`) + empty hash check. | **Verified fixed and approved** (`864f2e3`, `#74`/`#76`). |
| E-3 | **Medium (Security Coverage)** | `test/e2e/active_active_e2e_test.go` | Scenario 1 configured `CiliumDNSRuleStrict` but only checked `len(Rules.DNS) > 0`, which would also pass on wildcard `"*"`. | Assert `len(Rules.DNS) == 1`, `MatchName == "api.github.com"`, and `MatchPattern == ""`. | **Verified fixed and approved** (`864f2e3`, `#74`/`#76`). |
| E-4 | **Medium (Hygiene)** | `test/e2e/harness_test.go` | Mock Discord reader goroutine wasn't joined on close; per-call TLS client didn't close idle connections; closing `peerHTTP` before `appServer`/`webhookServer` caused teardown handshake noise; observers shared one timeout. | Join `<-readDone`, `defer tlsClient.CloseIdleConnections()`, shut down `appServer`/`webhookServer` before `peerHTTP`, and detach independent observer timeouts via `context.WithoutCancel`. | **Verified fixed and approved** (`864f2e3`, `#74`/`#76`). |
| E-5 | Minor | `active_active_e2e_test.go`, `harness_test.go`, `kind_cluster_e2e_test.go` | Unchecked type assertion on Discord callback payload; dead `slices.Contains` check; `AssertNoSecretOrPromptLeakage` could pass vacuously on empty logs; `maxProperties: 1` test left `DestinationType == ""`; `runKubectl` had no timeout. | Use safe two-value assertions; remove redundant check; assert `strings.TrimSpace(logs) != ""`; set `DestinationTypeCIDR`; bound `runKubectl` to 90s. | **Verified fixed and approved** (`864f2e3`, `#74`/`#76`). |

### 2.3 Repository-Wide Verification Gate (`#76`)

| Gate Command | Result (`#76`) | Notes |
| :--- | :--- | :--- |
| `mise run verify` | **PASS** | `all modules verified` |
| `mise exec -- go mod tidy -diff` | **Flagged → Resolved (`726914b`)** | Caught 3 already-pinned `// indirect` deps (`json-patch/v5`, `go-logr/logr`, `k8s.io/utils`) needing promotion to direct in `go.mod`; resolved in `726914b` (zero `go.sum` drift) |
| `mise run test` (`go test -race -shuffle=on ./...`) | **PASS** | All 15 Go packages green (`cmd/karinokagi` 74.4%) |
| `mise run lint` + `golangci-lint --build-tags=e2e ./test/e2e/...` | **PASS** | `0 issues` across main + E2E build tags |
| `mise run vulncheck` | **PASS** | `No vulnerabilities found.` |
| `mise run test-hooks` | **PASS** | `shellcheck` 0 warnings + 12/12 hook tests PASS |
| `mise run build` | **PASS** | Static `bin/karinokagi` builds cleanly; `--help` exit `0`; `/bin/` ignored |
| `mise run e2e` | **PASS** (`49.660s`) | All 5 `TestE2E_*` suites PASS under `-race -shuffle=on`; `TestKindClusterE2E` skips cleanly due to nested VM cgroup2/systemd kubelet limit (`docker ps -a` empty) |
