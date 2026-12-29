# ADR 0008: Stateless Streamable-HTTP MCP & Verbatim Argument Hashing

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §§2.1, 4.2, 5, [`REVIEWER-W3A.md`](../REVIEWER-W3A.md), [`REVIEWER-FINAL.md`](../REVIEWER-FINAL.md), [`ADR 0001`](./0001-active-active-ha-and-ram-peer-mesh.md), [`ADR 0003`](./0003-out-of-band-hook-attestation-and-tokenreview-identity.md)

## Context

KariNoKagi exposes 5 egress-control tools (`request_network_access`, `list_active_network_access`, `list_denied_network_access`, `list_expired_network_access`, `revoke_network_access`) over Model Context Protocol (MCP) to AI agents running in isolated Pods behind Kubernetes `ClusterIP` Services and optional MCP aggregators (such as ToolHive `vmcp`). Three constraints collide if MCP is wired naively:

1. **Multi-replica load balancing without sticky sessions:** Stateful MCP sessions pinned to one replica's RAM break behind `ClusterIP` round-robin routing or single-IP MCP aggregators, and fail during zero-downtime rolling updates.
2. **Pre-tool hook hash parity:** `PreToolUse` hooks attest the exact raw `tool_input` JSON via RFC 8785 JCS (`POST /api/v1/attest`) before the MCP call executes. If the MCP SDK unmarshals tool arguments into a typed Go struct and re-marshals them before attestation verification, omitted default fields, zero values, or key ordering differences break the JCS SHA-256 hash (causing false-negative denials or, worse, weak partial-field hashing).
3. **Long-lived SSE wait + graceful shutdown:** `request_network_access` in `REVIEW_MODE=alert` (or LLM `ask-human`) holds an open Streamable-HTTP SSE response for up to `REVIEW_TIMEOUT` while emitting periodic MCP progress notifications. Setting a global `http.Server.WriteTimeout` kills legitimate human-review waits, while omitting `WriteTimeout` without canceling handler contexts hangs `srv.Shutdown` on `SIGTERM`.

## Decision

1. **Stateless Streamable-HTTP MCP Transport (`internal/mcpserver/server.go`):**
   - Configure `github.com/modelcontextprotocol/go-sdk/mcp.NewStreamableHTTPHandler` with `Stateless: true`, `MaxRequestBodyBytes: 256 KiB` (`DefaultMaxMCPRequestBodyBytes`), and `PropagateRequestCancellation: true`.
   - Wrap the handler in `MCPHandler()` to inject `*http.Request` into `context.Context` (`withHTTPRequest`) so tool handlers can pass it to `identity.Resolver.ResolveMCPCall`.
   - Dynamically render `request_network_access` tool description and `duration` guidance from live `cfg.ValidityMode`, `cfg.DefaultGrantTTL`, and `cfg.MaxGrantTTL` (`internal/mcpserver/schemas.go`), keeping all 5 tool names unprefixed.

2. **Verbatim `req.Params.Arguments` Attestation Hashing (`internal/mcpserver/server.go`):**
   - Register low-level `mcp.ToolHandler` callbacks (receiving `*mcp.CallToolRequest`) rather than typed auto-unmarshaled wrappers.
   - Pass **verbatim** `req.Params.Arguments` (`json.RawMessage`) directly to `s.resolveCaller(ctx, toolName, req.Params.Arguments)` *before* any Go struct decoding, guaranteeing byte-for-byte RFC 8785 JCS parity with `POST /api/v1/attest` (both `_attestation_id` and DeepSeek hash-only paths).
   - Only after attestation succeeds, decode `req.Params.Arguments` through `decodeStrictJSONObject[T]` (`internal/mcpserver/strict_json.go`).

3. **Event-Driven Cross-Replica Wakeup & Cancellable `:8080` SSE Shutdown (`internal/mcpserver/interfaces.go`, `cmd/karinokagi/app.go`):**
   - `ClientNARWatcher` combines in-process informer wakeups (`attachNARWatcherInformer` → `ClientNARWatcher.Notify`), an optional `client.WithWatch` stream, and a bounded polling fallback (`250ms` default, guarded against zero-value `time.NewTicker(0)` panic).
   - While waiting on `PhasePendingReview`, `runHumanReview` emits periodic `req.Session.NotifyProgress` ticks (`15s` default) when the client supplied a progress token, and guarantees single-fire local + peer RAM prompt deletion via `sync.Once` (`cleanupPrompt`) on decision, timeout, or context cancellation.
   - `NewHTTPServer` (`cmd/karinokagi/app.go`) intentionally omits `WriteTimeout` (while keeping `ReadHeaderTimeout: 10s`, `IdleTimeout: 120s`, `MaxHeaderBytes: 1 MiB`), and `serveHTTPWithListener` wires a cancellable `srv.BaseContext` that cancels immediately on `SIGTERM` before `srv.Shutdown(10s)` (falling back to `srv.Close()` and joining `<-errCh`).

## Alternatives Considered

- **Stateful MCP sessions with `sessionAffinity: ClientIP`:** Breaks behind MCP aggregators sharing one source IP and drops sessions on replica restart.
- **Typed `mcp.AddTool[In, Out]` generic wrappers:** Auto-unmarshaling into Go structs before calling `ResolveMCPCall` destroys raw JSON fidelity (preventing exact JCS hash verification and hiding duplicate/case-folded JSON keys).
- **Fixed `http.Server.WriteTimeout` on `:8080`:** Terminates active `request_network_access` human-review SSE streams whenever `REVIEW_TIMEOUT` exceeds `WriteTimeout`.

## Security & Operational Consequences

- **Positive:** Any replica can serve any `/mcp` call with zero session affinity; JCS attestation verification is cryptographically exact against the wire payload; cross-replica human decisions wake `/mcp` streams immediately via informer events; pods drain cleanly on `SIGTERM` without hanging active SSE connections.
- **Trade-offs:** Every `/mcp` tool call must carry a fresh single-use hook attestation (there is no cached MCP session authentication), adding one lightweight local/peer RAM pop per call.

## Implementation References

- `internal/mcpserver/server.go` (`NewServer`, `MCPHandler`, `handleRequestNetworkAccess`, `runHumanReview`)
- `internal/mcpserver/schemas.go` (`buildRequestNetworkAccessTool`)
- `internal/mcpserver/interfaces.go` (`ClientNARWatcher`, `WithPollInterval`)
- `cmd/karinokagi/app.go` (`NewHTTPServer`, `serveHTTPWithListener`, `attachNARWatcherInformer`)
- `internal/mcpserver/mcpserver_test.go`, `cmd/karinokagi/app_test.go` (`TestHTTPServerGracefulShutdownCancelsActiveSSEStream`)
