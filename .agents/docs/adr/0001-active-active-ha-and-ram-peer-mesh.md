# ADR 0001: Active-Active HA Split & `:8444` TLS 1.3 Peer RAM Mesh

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §§2.1–2.2, [`REVIEWER-SEC.md`](../REVIEWER-SEC.md), [`REVIEWER-FINAL.md`](../REVIEWER-FINAL.md), [`ADR 0003`](./0003-out-of-band-hook-attestation-and-tokenreview-identity.md)

## Context

KariNoKagi sits on the critical path of Pod creation (`/mutate-pod` with `failurePolicy: Fail`), MCP tool invocation (`/mcp`), pre-tool hook attestation (`/api/v1/attest`), and human approval callbacks (`/review/*`). Running a single replica creates a single point of failure during node drains or rolling updates, whereas running multiple replicas naively causes two problems:

1. **Duplicate background actions:** multiple reconcilers or outbound chat bots (Discord Gateway WebSocket, Telegram `getUpdates`, Matrix `/sync`) would duplicate alerts and fight over policy updates.
2. **Cross-replica ephemeral state vs. privacy / `etcd` wear:** single-use 15-second attestations and `<verified_user_prompt>` strings must be reachable when `POST /api/v1/attest` hits Replica A and `POST /mcp` (or `GET /review/...`) hits Replica B, yet writing user prompts or high-churn 15s records into Kubernetes `Secret`s or CRs leaks private prompts into `etcd` snapshots/backups and causes unnecessary NVMe write wear.

## Decision

1. **Split active-active HTTP serving from leader-elected background work (`cmd/karinokagi/app.go`):**
   - **Active-Active (`NeedLeaderElection() == false`) on every replica (`replicas >= 2`, `PodDisruptionBudget minAvailable: 1`, `podAntiAffinity`, `maxUnavailable: 0`):**
     - Stateless Streamable-HTTP MCP server (`mcp.StreamableHTTPOptions{Stateless: true, PropagateRequestCancellation: true}`) on `:8080` with cancellable `BaseContext` for SIGTERM-safe SSE shutdown, `:8080` `/readyz` readiness tracking (`httpReady`), `/api/v1/attest`, `/api/v1/lifecycle/*`, and `/review/*` + `/api/v1/reviews/*/decide`.
     - `/mutate-pod` TLS webhook on `:8443`.
     - Internal peer RAM server on `:8444` plus local `attest.MemoryStore` and `attest.PromptStore` janitors.
     - Informer event bridge (`mgr.GetCache().GetInformer` → `mcpserver.ClientNARWatcher.Notify`) so human decisions written on Replica A immediately wake open `/mcp` streams on Replica B without polling lag.
   - **Leader-Elected (`NeedLeaderElection() == true`, `controller-runtime` Lease):**
     - `controller.NARReconciler`, `controller.Sweeper`, and `notifier.Dispatcher.RunConsumers` (Discord WS, Telegram long-poll, Matrix `/sync`).

2. **RAM-Only Peer Mesh on `:8444` (`internal/attest`, `internal/peer`):**
   - Attestations (`attest.MemoryStore`, 15s TTL) and pending review prompts (`attest.PromptStore`, wiped immediately on terminal decision/timeout/cancellation) stay strictly in RAM and are never written to CRs, `Secret`s, disk, or logs.
   - Sibling replicas are discovered via Kubernetes `discoveryv1.EndpointSlice` on the headless `karinokagi-peer` Service (`publishNotReadyAddresses: false`), excluding self and filtering loopback, link-local/IMDS (`169.254.169.254`), multicast, unspecified, and zoned IPs; `peer.Client` validates every dial target with `netip.ParseAddrPort`.
   - Peer RPCs run over **TLS 1.3** using a 2-tier ECDSA P-256 `cert-manager` PKI (`CertReloader` hot-reloading `tls.crt`, `tls.key`, and `ca.crt`) with **DNS-SAN-only** leaf certs verified via non-empty `ServerName`, and authenticate callers via `TokenReview` verifying exact `system:serviceaccount:<own-ns>:<own-sa>` with a bounded (`<= 30s`, `<= JWT exp`) SHA-256 verification cache.
   - **2-Phase Non-Destructive Hash Lookup:** For hash-only MCP calls (without `_attestation_id`), `OutOfBandHookAttestor.ResolveMCPCall` non-destructively inspects local RAM (`attest.HashInspector.InspectByInputHash`) and **all** peers (`POST /internal/v1/peer/inspect-hash`), fails closed if any peer errors or if `>= 2` distinct `PodUID`s match (without deleting any record), and consumes **only one** chosen record by exact ID (`POST /internal/v1/peer/pop-attestation`).
   - **Documented Future Scaling Escape Hatch (Option 1):** Because attestation storage sits behind the `attest.Store` interface (`Put`, `PopByID`, `PopByInputHash`), deployments scaling to dozens of replicas can swap in an `EtcdSecretStore` implementation without modifying callers.

## Alternatives Considered

- **Sticky `ClusterIP` sessions (`sessionAffinity: ClientIP`):** Fails behind MCP aggregators (ToolHive `vmcp`) where all agent pods share one aggregator source IP, and breaks across human review callbacks arriving from an operator's browser.
- **Active-Passive Deployment (1 active replica):** Violates zero-downtime failover and stalls Pod creation (`failurePolicy: Fail`) during rolling updates or node loss.
- **Persisting attestations / prompts in `etcd` `Secret`s or Redis:** `etcd` persistence leaks user prompts to disk/backups and adds write wear; Redis adds an external stateful dependency outside Kubernetes.
- **Single-phase broadcast `PopByInputHash` across peers:** Found vulnerable during Carbon High review (`#31`): local-first pop caused cross-pod identity hijacks across replicas, peer errors failed open, and broadcast pops destroyed sibling pods' `_attestation_id` records. Replaced by 2-phase non-destructive inspect + exact-ID pop.

## Security & Operational Consequences

- **Positive:** Zero `user_prompt` persistence on disk/etcd; zero-downtime rolling updates and `>= 1` replica failover; immune to cross-replica hash hijacking and kubelet cert-rotation skew.
- **Trade-offs:** Peer fan-out scales linearly with controller replica count (ideal for 2–5 HA replicas; mitigated at high replica counts via the `attest.Store` interface); if the replica holding a `PendingReview` prompt crashes before review completes, the HTML card omits the prompt safely (fail-safe display) while authorization still requires human/LLM approval.

## Implementation References

- `internal/attest/store.go` (`Store`, `HashInspector`, `MemoryStore`), `internal/attest/prompt_store.go` (`PromptStore`)
- `internal/peer/tls.go` (`CertReloader`), `internal/peer/discovery.go` (`EndpointSliceDiscoverer`), `internal/peer/auth.go` (`TokenAuthenticator`), `internal/peer/server.go`, `internal/peer/client.go`
- `cmd/karinokagi/app.go` (`WireManager`, `serveHTTPWithListener`, `newDecisionObserver`, `httpReadyChecker`)
- `test/e2e/active_active_e2e_test.go`, `test/e2e/harness_test.go`
