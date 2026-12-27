# KariNoKagi — Implementation Plan

**Project Name:** `KariNoKagi` (仮の鍵 — Temporary Key)  
**Domain / Go Module / API Group:** `karinokagi.jjgadgets.tech`  
**Target Language & Toolchain:** Go `1.27` (`go 1.27.0`)  

> [!IMPORTANT]
> **Security First Mandate:** KariNoKagi is a security boundary controller that dynamically grants network egress to sandboxed and airgapped AI agent pods. Every subsystem—admission control, caller identification, attestation, deterministic policy validation, human/LLM review, policy reconciliation, and multi-replica peer communication—MUST fail closed on error, ambiguity, timeout, or missing configuration.

---

## 1. Goals, Scope & Engineering Principles

### 1.1 Problem Statement & Solution Summary
Static Kubernetes and Cilium network policies force an all-or-nothing trade-off for airgapped AI agents: either permanently over-grant egress or manually edit GitOps manifests / pod labels with no automated expiry or structured audit trail.

**KariNoKagi** is an active-active High-Availability (HA) Just-In-Time (JIT) Kubernetes network policy controller and Streamable-HTTP MCP server that allows enrolled agent pods to request narrowly scoped L3/L4 egress access with a mandatory justification:
1. **Multi-Backend Policy Rendering** (1 active backend toggled via `NETWORK_POLICY_KIND`):
   - Native Kubernetes `NetworkPolicy` (`networking.k8s.io/v1`)
   - `CiliumNetworkPolicy` (`cilium.io/v2`, including companion `kube-dns` port 53 `rules.dns` interception on FQDN grants)
   - `Kube-Network-Policies` `ClusterNetworkPolicy` (`policy.networking.k8s.io`, `v1beta1` default / `v1alpha2` configurable)
2. **Deterministic Pre-Review Validation in Go Code**: Rejects unsupported capabilities (FQDNs on native `NetworkPolicy`), malformed inputs, blocked CIDRs/FQDNs/namespaces, zero-match target pod selectors, upstream sanitizer failures, and Kubernetes server-side `DryRunAll` errors *before* invoking any human or LLM reviewer.
3. **Dual Review Modes** (`REVIEW_MODE=alert | llm`):
   - **`alert`**: Outbound notifications across **Custom HTTP Webhook**, **`ntfy`**, **Matrix (Continuwuity)**, **Discord** (outbound Gateway WebSocket), **Telegram** (outbound long-poll), and **Pushover**, with single-use signed callback endpoints, a mobile-friendly HTML review card, interactive bot controls, and **preset + custom deny reasons**.
   - **`llm`**: OpenAI-compatible Reviewer LLM supporting both **Chat Completions** (`/v1/chat/completions`) and **Responses API** (`/v1/responses`) with configurable `LLM_BASE_URL` (supporting local `llmkube`, vLLM, llama.cpp, OpenRouter, or OpenAI), evaluating operator security posture + `<verified_user_prompt>` + `<untrusted_agent_justification>` to return `allow`, `deny`, or `ask-human` (escalating to `alert` mode).
4. **Dual Validity Modes** (`VALIDITY_MODE=ttl | turn | session`):
   - Time-based TTL (`DEFAULT_GRANT_TTL` or agent-requested duration clamped to `MAX_GRANT_TTL`), or
   - Harness-hook-driven `turn` / `session` revocation (`Stop` / `SessionEnd` hooks), always bounded by `MAX_GRANT_TTL` and Pod deletion cleanup.

### 1.2 Core Engineering Standards
- **Go 1.27 Idiomatic, DRY & Idempotent**:
  - Written for `go 1.27.0` using modern stdlib primitives (`log/slog`, `net/netip`, `http.ServeMux` method/path routing, `slices`, `maps`, `context.AfterFunc`, `synctest` where applicable).
  - Every Kubernetes write, webhook mutation, and lifecycle revocation is **idempotent** (safe under retries, duplicate events, and controller restarts).
  - Shared validation, selector evaluation, and lifecycle logic lives once in internal packages—never duplicated across the 3 policy backends or 6 notification providers.
- **Structured JSON Logging (`log/slog`)**:
  - Uses `slog.NewJSONHandler(os.Stdout, ...)` exclusively.
  - Strict redaction via `slog.LogValuer` types: bearer tokens, webhook secrets, API keys, capability tokens, and `user_prompt` contents are **never** emitted to logs.
- **Configuration**:
  - Environment variables are primary (`github.com/caarlos0/env/v11`), paired with CLI flags (`github.com/spf13/pflag`) that bind/override defaults.
- **Domain Migration Readiness (`karinokagi.jjgadgets.tech` -> future domain)**:
  - All Go module paths, CRD groups, labels, annotations, and default token audiences use `karinokagi.jjgadgets.tech`.
  - Managed Kubernetes objects carry standard `app.kubernetes.io/managed-by: karinokagi` for domain-independent discovery; `DOMAIN_PREFIX` is centralized in one package constant/config with `LEGACY_DOMAIN_PREFIXES` in the expiry sweeper and `ALLOWED_AUDIENCES` list support, and `ownerReferences` + periodic GC replace custom finalizers.

---

## 2. System Architecture & Active-Active HA Design

### 2.1 High-Level Architecture

```mermaid
flowchart TB
    subgraph AgentPod["Enrolled Agent Pod (enabled namespace)"]
        Harness["Agent Harness (OpenCode / Qwen / Codex / DeepSeek / Hermes)"]
        TmpPrompt["/tmp/karinokagi/$SESSION_ID.prompt (RAM tmpfs)"]
        SAToken["/var/run/secrets/karinokagi/token (aud: karinokagi.jjgadgets.tech)"]
        Hooks["Harness Hooks (UserPromptSubmit / PreToolUse / Stop / SessionEnd)"]
        Harness --> Hooks
        Hooks --> TmpPrompt
        Hooks --> SAToken
    end

    VMCP["Optional MCP Aggregator (e.g. ToolHive vmcp)"]
    Harness -->|"Streamable HTTP /mcp"| VMCP
    Harness -->|"Direct Streamable HTTP /mcp"| SvcClusterIP
    VMCP -->|"Streamable HTTP /mcp"| SvcClusterIP
    Hooks -->|"POST /api/v1/attest & /api/v1/lifecycle/*"| SvcClusterIP

    subgraph KariNoKagiHA["KariNoKagi Controller Deployment (N >= 2 Active-Active Replicas)"]
        SvcClusterIP["ClusterIP Service (Load-Balanced)"]
        SvcHeadless["Headless Peer Service (EndpointSlice Discovery)"]
        RepA["Replica A: Active HTTP (/mcp, /mutate-pod, /attest, /review) + Peer RAM"]
        RepB["Replica B: Active HTTP (/mcp, /mutate-pod, /attest, /review) + Peer RAM + Lease Leader (Reconciler & Outbound Bots)"]
        SvcClusterIP --> RepA
        SvcClusterIP --> RepB
        RepA <-->|"mTLS / TokenReview Peer RAM Lookup (:8444)"| RepB
        SvcHeadless -.-> RepA
        SvcHeadless -.-> RepB
    end

    K8sAPI["kube-apiserver (TokenReview, DryRunAll, ValidatingAdmissionPolicy, NAR CRD, NetPols)"]
    LLM["OpenAI-Compatible Reviewer LLM (Chat Completions / Responses API)"]
    Notif["Human Channels (ntfy / Matrix / Discord WS / Telegram / Pushover / Webhook)"]

    KariNoKagiHA <--> K8sAPI
    KariNoKagiHA --> LLM
    KariNoKagiHA <--> Notif
```

### 2.2 Active-Active Load Balancing & Zero-Downtime Failover
KariNoKagi runs `replicas >= 2` behind a standard `ClusterIP` Service (plus a `PodDisruptionBudget` with `minAvailable: 1` and node `podAntiAffinity`) to guarantee zero-downtime `>= 1` replica failover and true request load balancing:

1. **Active-Active HTTP Plane (all replicas serve traffic simultaneously)**:
   - **`POST /mcp`**: Configured with `mcp.StreamableHTTPOptions{Stateless: true}` (`modelcontextprotocol/go-sdk`), supporting MCP protocol versions `2025-03-26` through `2026-07-28` without replica-pinned `Mcp-Session-Id` state while still streaming SSE progress notifications on long-running human reviews.
   - **`POST /mutate-pod` (`:8443` TLS)**: Stateless `MutatingAdmissionWebhook`; multiple active replicas ensure pod creations in enabled namespaces never stall during rolling updates or single-node failures.
   - **`POST /api/v1/attest` & `POST /api/v1/lifecycle/{turn-end,session-end}`**: Authenticated via `TokenReview` on any replica.
   - **`GET /review/{narName}` & `POST /api/v1/reviews/{narName}/decide`**: Human review card and signed single-use decision callbacks; writes decision state directly to the `NetworkAccessRequest` CR so whichever replica holds the open `/mcp` call wakes immediately via its informer watch.

2. **In-Memory Peer Lookup for Attestations & Pending `user_prompt` (Zero Disk / etcd Wear)**:
   - To avoid SSD/NVMe write wear in `etcd` while keeping true Active-Active load balancing:
     - `POST /api/v1/attest` stores the 15-second single-use attestation (including `user_prompt` for `request_network_access`) **purely in the receiving replica's RAM**.
     - When `POST /mcp` lands on any replica, that replica checks local RAM first; on a miss, it queries sibling KariNoKagi pod IPs (discovered via an informer watch on KariNoKagi's headless `EndpointSlice`) over internal HTTPS (`POST /internal/v1/peer/pop-attestation` on `:8444`) to atomically pop and consume the attestation + `user_prompt` into its own RAM.
     - While a request is in `PendingReview` waiting for a human, `user_prompt` remains **only in RAM** (`pendingPrompts[nar.UID]`) on the handling replica. If another replica renders the HTML review card (`GET /review/{narName}`), it fetches `user_prompt` over `GET /internal/v1/peer/prompt/{narUID}`.
     - The instant a request reaches `Approved`, `Denied`, or `TimedOut`, `user_prompt` is deleted from RAM. It is **never** written to the `NetworkAccessRequest` CR, `Secret`s, or logs.
     - Peer-to-peer calls on `:8444` use TLS (reusing the `cert-manager` serving certificate with headless DNS SANs) and authenticate the peer via `TokenReview` verifying `status.user.username == "system:serviceaccount:<own-ns>:<own-sa>"` (with short in-memory token verification caching).

   > [!NOTE]
   > **Documented Future Scaling Fallback (Option 1):** Because attestation storage sits behind the `attest.Store` Go interface (`Put`, `PopByID`, `PopByInputHash`), if a deployment ever scales to dozens of controller replicas where peer fan-out becomes undesirable, an `EtcdSecretStore` implementation (storing 15s-TTL ephemeral `Secret`s in KariNoKagi's namespace consumed via `DeleteOptions{Preconditions: &UID/ResourceVersion}`) can be swapped in behind a single config flag without changing any caller code.

3. **Leader-Elected Background Plane (`controller-runtime` `Lease`, 1 active leader with automatic failover)**:
   - **`NetworkAccessRequest` Reconciler & Expiry Sweeper**: Reconciles `Approved` CRs into target `NetworkPolicy` / `CiliumNetworkPolicy` / `ClusterNetworkPolicy` objects, deletes child policies upon `expiresAt` or `Revoked`, transitions stale `PendingReview` CRs to `Denied` after `REVIEW_TIMEOUT`, and garbage-collects terminal CRs after `AUDIT_RETENTION`.
   - **Outbound Alert Dispatcher & Long-Poll / WebSocket Bot Consumers**: Sends initial alert messages once per `PendingReview` CR (marking `status.notifiedAt`) and runs the single active Discord Gateway WebSocket client, Telegram `getUpdates` poller, and Matrix `/sync` loop so chat rooms never receive duplicate bot messages.

---

## 3. Pod Enrollment & 4-Layer Admission Security Hardening

```mermaid
sequenceDiagram
    participant K8s as kube-apiserver
    participant Mut as KariNoKagi MutatingWebhook (:8443)
    participant VAP as ValidatingAdmissionPolicy (in-process CEL)
    participant Pod as Enrolled Agent Pod

    K8s->>Mut: CREATE Pod (ns: enabled=true, pod: enrolled=true)
    Note over Mut: 1. Fail closed on volume/mount collision<br/>2. Overwrite pod-id = fresh CSPRNG UUIDv4<br/>3. Inject karinokagi-token projected volume (aud: karinokagi.jjgadgets.tech)<br/>4. Mount read-only into split-trust target containers only
    Mut-->>K8s: JSONPatch response
    K8s->>VAP: Post-mutation CREATE / UPDATE check (all namespaces)
    Note over VAP: CREATE: reject pod-id if enrolled!=true;<br/>reject enrolled=true if ns enabled!=true;<br/>require valid UUIDv4 pod-id if enrolled=true.<br/>UPDATE: enforce strict immutability of enrolled & pod-id.
    VAP-->>K8s: Admit
    K8s-->>Pod: Pod scheduled with 1 immutable Cilium identity & custom-audience SA token
```

### 3.1 Layer 1 — Pod `pod-id` Spoofing & Mutability Prevention
1. **`MutatingWebhookConfiguration`**:
   - Scoped with `namespaceSelector: { matchLabels: { "karinokagi.jjgadgets.tech/enabled": "true" } }` and `objectSelector: { matchLabels: { "karinokagi.jjgadgets.tech/enrolled": "true" } }`. Non-enrolled workloads and `kube-system` / `karinokagi` pods never invoke the webhook (zero bootstrap deadlock).
   - `failurePolicy: Fail`, `reinvocationPolicy: Never`, `sideEffects: None`, `operations: ["CREATE"]` on `v1/pods`.
   - Serving certificate and webhook `caBundle` rotation automated via `cert-manager` (`cert-manager.io/inject-ca-from`).
   - **Unconditional `pod-id` overwrite**: Always generates a fresh `crypto/rand` RFC 4122 UUIDv4 (lowercase) and sets `metadata.labels["karinokagi.jjgadgets.tech/pod-id"] = <uuidv4>`, overwriting any user-supplied value.
2. **Paired Cluster-Wide `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`)**:
   - Bound cluster-wide across **all** namespaces and **all** pods (`operations: ["CREATE", "UPDATE"]`, `failurePolicy: Fail`, `validationActions: ["Deny"]`), executing in-process inside `kube-apiserver`:
   - **`CREATE` CEL rules**:
     - If `enrolled == "true"`, `namespaceObject.metadata.labels["karinokagi.jjgadgets.tech/enabled"] == "true"` MUST hold.
     - If `enrolled != "true"`, `"karinokagi.jjgadgets.tech/pod-id" in object.metadata.labels` MUST be `false` (prevents unenrolled pods from bypassing `objectSelector` to hijack another pod's `pod-id`).
     - If `enrolled == "true"`, `object.metadata.labels["karinokagi.jjgadgets.tech/pod-id"]` MUST exist and match `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$` (fails closed if the mutating webhook was deleted or misconfigured).
   - **`UPDATE` CEL rules**:
     - Both `karinokagi.jjgadgets.tech/enrolled` and `karinokagi.jjgadgets.tech/pod-id` are strictly immutable in presence and exact string value (`oldObject` vs. `object`), blocking `kubectl label` hijacking on running pods.

### 3.2 Layer 2 — Namespace Gate & Deployer-Immutable Subject Authorization
- Only cluster admins can label a Namespace `karinokagi.jjgadgets.tech/enabled: "true"`, bounding Cilium identity allocation (which persists until `cilium-operator` identity GC, ~15–25m) to approved agent namespaces.
- **Post-`TokenReview` Subject Allowlist (`AUTHORIZED_SUBJECTS`)**: Even with a valid `karinokagi.jjgadgets.tech` token from an enabled namespace, KariNoKagi enforces a controller-configured allowlist of `(namespace, serviceAccountName)` entries (e.g., `openclaw:openclaw,paca-sandbox:default`) before accepting any attestation or lifecycle call.

### 3.3 Layer 3 — Server-Side `TokenReview` UID-to-`pod-id` Binding
- KariNoKagi validates tokens via `authentication.k8s.io/v1` `TokenReview` with `Spec.Audiences: ["karinokagi.jjgadgets.tech"]` (keeping `automountServiceAccountToken: false` viable so agent pods hold zero `kube-apiserver` credentials).
- Extracts `namespace` + `serviceAccount` from `status.user.username`, `podName` from `status.user.extra["authentication.kubernetes.io/pod-name"]`, and `podUID` from `status.user.extra["authentication.kubernetes.io/pod-uid"]`.
- Fetches `Pod(namespace, podName)` from the informer cache (falling back to a direct API `GET` on UID mismatch/miss), asserts `pod.UID == tokenPodUID`, `pod.DeletionTimestamp == nil`, `pod.Status.Phase == Running`, and `pod.Labels["karinokagi.jjgadgets.tech/enrolled"] == "true"`, and reads `podID` from `pod.Labels["karinokagi.jjgadgets.tech/pod-id"]` **exclusively server-side**.
- Client-supplied pod names, pod IPs, pod IDs, and `X-Forwarded-For` headers are **never** trusted for identity.
- Generated policies scope strictly to `(pod.Namespace, podID)`:
  - `NetworkPolicy` & `CiliumNetworkPolicy`: created as namespaced objects in `pod.Namespace` matching `karinokagi.jjgadgets.tech/pod-id: <podID>`.
  - `ClusterNetworkPolicy`: created with `spec.subject.pods` matching **both** `namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": pod.Namespace } }` and `podSelector: { matchLabels: { "karinokagi.jjgadgets.tech/pod-id": podID } }`.

### 3.4 Layer 4 — Split-Trust Container Mounts & Volume Collision Hardening
- **Projected Token Volume**:
  - Volume name: `karinokagi-token`, `projected.defaultMode: 0400` (or `0444` when container `fsGroup` requires non-root group read under `runAsNonRoot: true`, configurable via `TOKEN_FILE_MODE`, default `0440` / K8s projected fsGroup-readable default `0644` masked by read-only mount), `serviceAccountToken: { path: "token", audience: "karinokagi.jjgadgets.tech", expirationSeconds: TOKEN_EXPIRATION_SECONDS }` (`600..3600`, default `900`; kubelet rotates automatically at ~80% lifetime).
- **Collision Fail-Close**:
  - If an incoming Pod already defines a volume named `karinokagi-token` OR any container/initContainer defines a `volumeMount` whose cleaned `mountPath` equals, is a parent of, or is a child of `/var/run/secrets/karinokagi`, the webhook **rejects Pod creation**.
- **Split-Trust Container Selection**:
  - **Single-container pod (`len(spec.containers) == 1`)**: If annotation `karinokagi.jjgadgets.tech/containers` is absent, mounts `karinokagi-token` read-only at `/var/run/secrets/karinokagi` into `spec.containers[0]`. If the annotation is present, it must match `spec.containers[0].name`.
  - **Multi-container pod (`len(spec.containers) > 1`, e.g. `openclaw` or sidecar pods)**: **Requires** explicit `karinokagi.jjgadgets.tech/containers: "app,opencode,qwen,codex"`. Fails closed at admission if the annotation is missing, empty, or names any container absent from `spec.containers`.
  - **Init containers**: Never mounted into `spec.initContainers` unless explicitly listed in `karinokagi.jjgadgets.tech/init-containers` (each name validated against `spec.initContainers`).

---

## 4. Abstracted Caller Identity & Out-of-Band Hook Attestation

### 4.1 Pluggable Interfaces (`internal/identity`)
To allow replacing or testing alternatives to out-of-band hook attestation later without refactoring business logic, MCP handlers depend only on:

```go
package identity

type VerifiedCaller struct {
    Namespace      string
    PodName        string
    PodUID         types.UID
    PodID          string // immutable UUIDv4 from karinokagi.jjgadgets.tech/pod-id
    ServiceAccount string
    SessionID      string
    UserPrompt     string // populated in RAM only for request_network_access; never persisted
}

type Resolver interface {
    ResolveMCPCall(ctx context.Context, r *http.Request, toolName string, rawArgs json.RawMessage) (*VerifiedCaller, error)
    ResolveDirectToken(ctx context.Context, bearerToken string) (*VerifiedCaller, error)
}
```

### 4.2 Default Implementation: `OutOfBandHookAttestor`
Works uniformly across **Qwen Code**, **Claude Code**, **Codex**, **DeepSeek Harness**, **Hermes Agent**, and **OpenCode**—including behind **ToolHive `vmcp`**—while ensuring **zero unrelated user prompts ever leave the pod**:

1. **Local-Only Prompt Staging (`UserPromptSubmit` hook)**:
   - Writes the current turn's prompt to `/tmp/karinokagi/${SESSION_ID}.prompt` (`umask 077`, container-local `emptyDir: { medium: Memory }`). Makes **zero** network requests.
2. **Tool-Filtered Pre-Attestation (`PreToolUse` / `pre_tool_call` / `tool.execute.before` hook)**:
   - Hook regex matcher triggers **only** on KariNoKagi's 5 tools:
     `^(mcp__karinokagi__|karinokagi_)?(request|list_active|list_denied|list_expired|revoke)_network_access$`
   - Reads the fresh rotated JWT from `/var/run/secrets/karinokagi/token`.
   - Reads `/tmp/karinokagi/${SESSION_ID}.prompt` **only** when the matched tool ends in `request_network_access` (omits `user_prompt` for `list_*` and `revoke_network_access`).
   - Sends `POST /api/v1/attest` with `Authorization: Bearer <jwt>` and body:
     ```json
     {
       "tool_name": "request_network_access",
       "tool_input": { "...": "..." },
       "session_id": "sess_123",
       "user_prompt": "Search arxiv.org for Cilium eBPF socket LB papers"
     }
     ```
   - KariNoKagi verifies the JWT via Layer 2 & Layer 3 (`TokenReview` + allowlist + live Pod UID->`pod-id`), canonicalizes `(tool_name, tool_input)` (stripping any reserved `_attestation_id` field before RFC 8785 JCS / deterministic sorted-key canonical SHA-256 hashing), stores a single-use 15-second attestation in RAM, and returns `{ "attestation_id": "<128-bit-hex>", "expires_at": "..." }`.
   - Harnesses supporting `updatedInput`/`modify` (`Qwen Code`, `Claude Code`, `Hermes Agent`, `OpenCode`) may optionally inject `"_attestation_id"` into `tool_input` for O(1) exact correlation; harnesses whose shell hooks ignore `updatedInput` (`DeepSeek Harness`) match via `(tool_name, canonical_input_hash)`.
   - **Collision Fail-Close**: If `>= 2` unconsumed hash-matched attestations from *different* `PodUID`s exist simultaneously without `_attestation_id`, KariNoKagi rejects consumption fail-closed rather than guessing.
3. **Turn / Session End Cleanup (`Stop` / `SessionEnd` / `on_session_end` hook)**:
   - Deletes `/tmp/karinokagi/${SESSION_ID}.prompt`.
   - Sends `POST /api/v1/lifecycle/turn-end` (or `/session-end`) with `Authorization: Bearer <jwt>` and `{ "session_id": "sess_123" }`, immediately revoking any active `turn`-scoped (or `session`-scoped) grants belonging to `(caller.PodUID, session_id)` without disturbing sibling containers/sessions in the same Pod.

---

## 5. MCP Streamable-HTTP Server & Tool Schemas

KariNoKagi exposes 5 tools at `/mcp` with **no `karinokagi_` prefix** (so ToolHive `vmcp` with `{workload}_` prefixing exposes `karinokagi_request_network_access`, while direct clients see `request_network_access`). All 5 tools enforce `Resolver.ResolveMCPCall` and scope queries/mutations strictly to `caller.PodUID`.

### 5.1 `request_network_access`
- **Dynamic Schema Description**: At server startup, KariNoKagi interpolates the configured `MAX_GRANT_TTL` (e.g. `1h0m0s`) and active `VALIDITY_MODE` directly into the MCP tool & `duration` property descriptions so agents never have to guess limits. The schema description also explicitly notes: *"You may batch multiple destinations and ports in a single request to reduce operator review fatigue, but batched requests are approved or denied atomically; if a grouped request is denied because one target is disallowed, retry with individual requests for only the needed targets."*
- **Input JSON Schema**:
  ```json
  {
    "type": "object",
    "required": ["justification", "destination", "ports"],
    "additionalProperties": false,
    "properties": {
      "justification": {
        "type": "string",
        "minLength": 1,
        "maxLength": 2000,
        "description": "Clear explanation of why this specific network access is required for the current task."
      },
      "duration": {
        "type": "string",
        "description": "Optional Go duration string (e.g. '10m', '30m'). Clamped to server MAX_GRANT_TTL (<MAX_GRANT_TTL>)."
      },
      "destination": {
        "type": "object",
        "description": "L3 destination. Specify exactly ONE child key: 'fqdn', 'cidr', or 'pod'.",
        "minProperties": 1,
        "maxProperties": 1,
        "additionalProperties": false,
        "properties": {
          "fqdn": {
            "type": "object",
            "required": ["hostnames"],
            "additionalProperties": false,
            "properties": {
              "hostnames": {
                "type": "array",
                "minItems": 1,
                "maxItems": 32,
                "items": { "type": "string" }
              }
            }
          },
          "cidr": {
            "type": "object",
            "required": ["prefixes"],
            "additionalProperties": false,
            "properties": {
              "prefixes": {
                "type": "array",
                "minItems": 1,
                "maxItems": 32,
                "items": { "type": "string" }
              }
            }
          },
          "pod": {
            "type": "object",
            "required": ["targets"],
            "additionalProperties": false,
            "properties": {
              "targets": {
                "type": "array",
                "minItems": 1,
                "maxItems": 16,
                "items": {
                  "type": "object",
                  "required": ["podSelector", "namespaceSelector"],
                  "additionalProperties": false,
                  "properties": {
                    "podSelector": { "type": "object" },
                    "namespaceSelector": { "type": "object" }
                  }
                }
              }
            }
          }
        }
      },
      "ports": {
        "type": "array",
        "minItems": 1,
        "maxItems": 16,
        "items": {
          "type": "object",
          "required": ["port", "protocol"],
          "additionalProperties": false,
          "properties": {
            "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
            "protocol": { "type": "string", "enum": ["TCP", "UDP"] }
          }
        }
      },
      "_attestation_id": {
        "type": "string",
        "description": "Reserved optional field populated by PreToolUse harness hooks supporting input rewriting."
      }
    }
  }
  ```
- **Output Payload**:
  ```json
  {
    "request_id": "nar-01j...",
    "action": "allow",
    "justification": "Approved by LLM reviewer: matches user request to search arxiv.org over HTTPS.",
    "validity_mode": "turn",
    "expires_at": "2026-12-26T18:22:00Z"
  }
  ```

### 5.2 Lifecycle & Audit Query Tools (Strictly Scoped to `caller.PodUID`)
- **`list_active_network_access`**: Inputs `{}` (optional `_attestation_id`). Lists all currently active (`Phase == Approved && PolicyApplied`) grants for `caller.PodUID` with `request_id`, `destination`, `ports`, `validity_mode`, `session_id`, `granted_at`, `expires_at`, and `justification`.
- **`list_denied_network_access`**: Inputs `{ "limit"?: int }`. Lists denied requests for `caller.PodUID` within `AUDIT_RETENTION`, including `request_id`, `destination`, `ports`, `denied_at`, `reviewer_source` (`code-validator`, `llm`, `human`, `timeout`), and `denial_justification`.
- **`list_expired_network_access`**: Inputs `{ "limit"?: int }`. Lists expired or revoked grants for `caller.PodUID` within `AUDIT_RETENTION` with `expired_at` and `termination_reason` (`ttl_expired`, `turn_ended`, `session_ended`, `agent_revoked`, `admin_revoked`).
- **`revoke_network_access`**: Inputs `{ "request_id": string }`. Verifies `nar.Spec.SourcePod.UID == caller.PodUID` (denying cross-pod revocation attempts), transitions `nar` to `Revoked`, waits for child policy deletion confirmation, and returns `{ "request_id": "...", "revoked": true }`.

---

## 6. NetworkPolicy Backends & Deterministic Pre-Review Validation

### 6.1 Policy Backend Implementations (`NETWORK_POLICY_KIND`)
Only **one** backend is active at runtime (`NETWORK_POLICY_KIND=kubernetes | cilium | kube-network-policies`):

| Backend Value | API Group / Version / Kind | Scope & Cleanup | FQDN Support | Target Pod & Egress Mapping |
| :--- | :--- | :--- | :--- | :--- |
| `kubernetes` | `networking.k8s.io/v1` `NetworkPolicy` | Namespaced (`pod.Namespace`); `ownerReferences` to source `Pod` + NAR reconciler | **No** (deterministic deny) | `podSelector` on `pod-id`; `egress[].to` with `ipBlock.cidr` or `{podSelector, namespaceSelector}`; `egress[].ports` (`TCP`/`UDP`) |
| `cilium` | `cilium.io/v2` `CiliumNetworkPolicy` (upstream `github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2` + `pkg/policy/api`) | Namespaced (`pod.Namespace`); `ownerReferences` to source `Pod` + NAR reconciler | **Yes** (`toFQDNs` + companion `kube-dns` port 53 `rules.dns`) | `endpointSelector` on `pod-id`; `toFQDNs` (`matchName` for exact, `matchPattern` for wildcards) **plus** companion `toEndpoints` (`kube-system`/`kube-dns` port 53 `ANY` with `rules.dns`: `[{matchPattern: "*"}]` by default or `CILIUM_DNS_RULE_MODE=strict`); `toCIDRSet`; `toEndpoints` combining pod selector + namespace selector |
| `kube-network-policies` | `policy.networking.k8s.io` `ClusterNetworkPolicy` (`sigs.k8s.io/network-policy-api`, `v1beta1` default / `v1alpha2` toggle) | Cluster-scoped; NAR reconciler + Pod-delete watch cleanup | **Yes** (`egress[].to[].domainNames`) | `tier: Admin` (configurable `CNP_TIER`), `priority: 100` (`CNP_PRIORITY`); `subject.pods` bound to `kubernetes.io/metadata.name: <pod.Namespace>` + `pod-id`; `action: Accept`; `to[].domainNames`, `to[].networks`, or `to[].pods`; `protocols` (`TCP`/`UDP` `destinationPort`) |

### 6.2 Deterministic Pre-Review Validation Pipeline (100% Go Code)
Before any request reaches the human or LLM reviewer, KariNoKagi runs these deterministic code checks in order:

1. **FQDN Capability Check**:
   - If `destination.fqdn != nil` and `NETWORK_POLICY_KIND == "kubernetes"`, reject immediately with:
     - `action`: `"deny"`
     - `justification`: `"FQDN/DNS based network policies are not supported by the NetworkPolicy implementation used."`
2. **Input & Syntax Validation**:
   - Trims and verifies `justification != ""`, non-empty destinations and ports, valid port numbers (`1..65535`), protocol in `{"TCP", "UDP"}`, valid Go `duration` (`> 0` if provided).
   - **FQDNs**: Validates DNS-1123 labels; permits exact FQDNs (`api.example.com`) and leading wildcard FQDNs (`*.example.com`, compatible with both Cilium `matchPattern` and `ClusterNetworkPolicy` `DomainName` CEL patterns); rejects bare `*`, schemes/paths/ports in hostnames, trailing/double dots, or invalid characters.
   - **CIDRs**: Parses with `netip.ParsePrefix`; **requires canonical masked prefixes** (`prefix == prefix.Masked()`, e.g., rejecting `10.1.2.3/8` as required by `ClusterNetworkPolicy` CEL validation).
   - **Pod Selectors**: Validates every `{podSelector, namespaceSelector}` pair using `metav1.LabelSelectorAsSelector` and `k8s.io/apimachinery/pkg/apis/meta/v1/validation.ValidateLabelSelector`.
3. **Configurable Security Guardrail Blocklists (Safe Defaults Enabled)**:
   - **Blocked CIDRs (`BLOCKED_CIDRS`)**: Rejects any requested prefix that overlaps (`overlapsPrefix`) with blocked ranges. Default list blocks:
     - Default routes: `0.0.0.0/0`, `::/0` (also enforced via `MIN_IPV4_PREFIX_LEN=8` / configurable floor so `0.0.0.0/1` split-default tricks are caught! Specifically: overlap check against RFC1918/loopback/link-local already catches `0.0.0.0/0` and `0.0.0.0/1` + `128.0.0.0/1`!)
     - RFC1918 private space: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
     - Link-local & cloud metadata: `169.254.0.0/16`, `fe80::/10`
     - Loopback, "this" network & multicast: `127.0.0.0/8`, `0.0.0.0/8`, `::1/128`, `224.0.0.0/4`, `ff00::/8`
     - IPv6 ULA: `fc00::/7`
     - *(Intentionally **excludes** `100.64.0.0/10` CGNAT so Tailscale / WireGuard / VPN CGNAT destinations pass through to operator/LLM review.)*
   - **Blocked FQDNs (`BLOCKED_FQDN_PATTERNS`)**: Default blocks `*`, `localhost`, `*.localhost`, `cluster.local`, `*.cluster.local`, `*.internal` (configurable).
   - **Blocked Target Namespaces (`BLOCKED_TARGET_NAMESPACES`)**: Default blocks `kube-system` and KariNoKagi's own deployment namespace (`POD_NAMESPACE`).
4. **Live Target-Pod Existence Check (for `destination.pod`)**:
   - For **each** `{podSelector, namespaceSelector}` pairing:
     1. Lists matching `Namespace`s; rejects if all matching namespaces are blocked or if 0 namespaces match.
     2. Lists active (`DeletionTimestamp == nil`) `Pod`s across matching unblocked namespaces matching `podSelector`; rejects if **0 pods match** (e.g., `"invalid request: pod destination target[0] matched 0 active pods in cluster"`), or if any matched namespace is in `BLOCKED_TARGET_NAMESPACES`.
5. **Backend Native Sanitizer & Kubernetes Server-Side `DryRunAll`**:
   - Renders the concrete `NetworkPolicy`, `CiliumNetworkPolicy` (running Cilium's `api.Rule.Sanitize()`), or `ClusterNetworkPolicy` object in memory.
   - Executes `k8sClient.Create(ctx, renderedObj, client.DryRunAll)` against `kube-apiserver` so OpenAPI schemas, CRD CEL `XValidation` rules, and cluster admission policies validate the exact object.
   - On any error in stages 2–5, records a `Denied` `NetworkAccessRequest` CR (`reviewer: code-validator`) and returns `action: "deny"` with `"invalid request: <deterministic Go error description>"`.

---

## 7. `NetworkAccessRequest` CRD & Grant Lifecycle

### 7.1 CRD Definition (`karinokagi.jjgadgets.tech/v1alpha1`)
- **Kind:** `NetworkAccessRequest` (plural `networkaccessrequests`, shortName `nar`, scope: `Namespaced` in the source Pod's namespace).
- **RBAC Isolation**: Does **not** carry `rbac.authorization.k8s.io/aggregate-to-view: "true"` or `aggregate-to-edit: "true"`, preventing workloads with `ClusterRole: view` from reading other pods' requests.
- **Privacy**: Contains **no `userPrompt` field**.
- **Key Spec & Status Fields**:
  - `spec.sourcePod`: `{ name, uid, podID, serviceAccount, sessionID }`
  - `spec.policyKind`: `"kubernetes" | "cilium" | "kube-network-policies"`
  - `spec.validityMode`: `"ttl" | "turn" | "session"`
  - `spec.requestedDuration`: `*metav1.Duration`
  - `spec.justification`: `string`
  - `spec.destination` & `spec.ports`: typed mirror of validated MCP request
  - `status.phase`: `"PendingReview" | "Approved" | "Denied" | "Expired" | "Revoked"`
  - `status.reviewer`: `"code-validator" | "llm" | "human:<provider>" | "timeout"`
  - `status.decisionReason`: `string`
  - `status.llmEscalationReason`: `string` (populated when LLM returns `ask-human`)
  - `status.childPolicyRef`: `{ apiVersion, kind, name, namespace }`
  - `status.policyApplied`: `bool`
  - `status.grantedAt`, `status.expiresAt`, `status.terminatedAt`: `*metav1.Time`
  - `status.callbackTokenHash`: `string` (hex SHA-256 of single-use 256-bit human approval token; cleared immediately upon decision)
- **`kubectl` Printer Columns**: `SOURCE POD`, `DEST TYPE`, `PHASE`, `VALIDITY`, `REVIEWER`, `EXPIRES AT`, `AGE`.

### 7.2 Expiry, Revocation & Audit Retention
- **Effective Expiry Calculation**:
  - Every approved grant always receives a hard `status.expiresAt = grantedAt + effectiveTTL`, where `effectiveTTL = min(requestedDuration ?? DEFAULT_GRANT_TTL, MAX_GRANT_TTL)` in `ttl` mode, and `effectiveTTL = MAX_GRANT_TTL` as a crash-safety ceiling in `turn` and `session` modes.
- **Immediate Policy Deletion vs. CR Audit Retention**:
  - When `now >= status.expiresAt`, or `turn-end` / `session-end` / `revoke_network_access` fires, or the source Pod terminates, the child `NetworkPolicy` / `CiliumNetworkPolicy` / `ClusterNetworkPolicy` is **deleted immediately**, and `status.phase` transitions to `Expired` or `Revoked` (`status.policyApplied = false`).
  - The terminal `NetworkAccessRequest` CR itself is retained until `terminatedAt + AUDIT_RETENTION` (default `24h`) so `list_denied_network_access`, `list_expired_network_access`, and `kubectl get nar` provide full visibility without unbounded `etcd` growth.
  - Deleting a `NetworkAccessRequest` CR directly via `kubectl delete nar <name>` immediately deletes any child policy (via ownerRef for namespaced policies and explicit reconciler lookup by label `karinokagi.jjgadgets.tech/request-uid` for cluster-scoped `ClusterNetworkPolicy`).

---

## 8. Review Subsystems (`REVIEW_MODE=alert | llm`)

### 8.1 Preset & Custom Deny Reasons
Configured via `DENY_REASON_PRESETS` (semicolon/JSON list) with actionable defaults designed to guide agent recovery (especially on grouped #9b requests):
1. `Destination is not permitted by operator security policy.`
2. `Grouped request mixes allowed and disallowed destinations or ports; split and retry individually with only necessary targets.`
3. `Requested wildcard FQDN or CIDR prefix is too broad; request exact hostnames or narrower prefixes.`
4. `Justification is too vague; explain specifically what data or endpoint is needed and why.`
5. `Use an internal cluster service, cache, or approved search MCP tool instead of direct external egress.`
6. **Last option (always present on all channels):** `Custom message...` (free-form operator text).

### 8.2 Human Alerting Mode (`alert`) & Escalation Providers
All 6 requested notification backends implement a common `notifier.Provider` interface (multiple providers may be enabled simultaneously; first valid decision wins atomically via `NetworkAccessRequest` optimistic concurrency):

1. **Built-in Signed HTTP Callbacks & Mobile HTML Review Card**:
   - Single-use 256-bit random token (`crypto/rand`), verified in constant time (`crypto/subtle.ConstantTimeCompare`) against `status.callbackTokenHash` and valid only while `status.phase == PendingReview` and `now < createdAt + REVIEW_TIMEOUT`.
   - `GET /review/{namespace}/{narName}?token=...`: Renders a self-contained, zero-JS-framework, strict-CSP `html/template` review card showing source pod, validated destinations/ports, `<verified_user_prompt>` (fetched from local/peer RAM), agent justification, optional LLM `ask-human` escalation note, TTL selector (`<= MAX_GRANT_TTL`), `[Approve]` button, **Preset Deny Reason** radio list, and **`Custom message...`** text input (`POST` form submission prevents link-scanner accidental triggers).
   - `POST /api/v1/reviews/{namespace}/{narName}/decide`: Accepts one-tap token-authenticated JSON/form decisions for `ntfy` HTTP actions and custom webhooks.
2. **Custom Generic HTTP Webhook**:
   - Sends `POST` with JSON request details, `deny_reason_presets`, `review_card_url`, `decide_api_url`, single-use `callback_token`, and optional `X-KariNoKagi-Signature-256` (`HMAC-SHA256`).
3. **`ntfy`**:
   - Publishes formatted alert to `NTFY_URL`/`NTFY_TOPIC` (Bearer token / Basic auth supported) with native `Actions` headers:
     - `http` POST button: `Approve`
     - `http` POST button: `Deny (Split Grouped Targets)` (configurable quick-deny preset)
     - `view` button: `Review / Deny Reason...` -> opens the mobile HTML Review Card with all presets + custom message input (respecting `ntfy`'s 3-action-button limit).
4. **Matrix (Continuwuity-compatible)**:
   - Posts formatted message to `MATRIX_HOMESERVER_URL` room (`MATRIX_ROOM_ID`) listing numbered presets `1..N`.
   - Leader-elected `/_matrix/client/v3/sync` consumer accepts room replies to the alert event from authorized `MATRIX_ALLOWED_USERS`: `allow [duration]`, `deny <1..N>`, or `deny: <custom message>`.
5. **Discord (Outbound Gateway WebSocket Mode)**:
   - Leader-elected bot connects outbound to `wss://gateway.discord.gg` using `github.com/coder/websocket` (heartbeat, resume, reconnect backoff) + Discord REST API (`net/http`)—requiring **zero public inbound ingress**.
   - Sends an embed to `DISCORD_CHANNEL_ID` (restricting interactions to `DISCORD_ALLOWED_USER_IDS` / role IDs) with:
     - `[Approve]` button component, and
     - A Discord **String Select Menu** containing all configured preset deny reasons plus **`Custom message...`** as the final option—selecting `Custom message...` opens a native **Discord Modal** text box to submit the custom denial justification.
6. **Telegram**:
   - Posts message via Bot API (`sendMessage`) to `TELEGRAM_CHAT_ID` with Inline Keyboard buttons (`[Approve]`, numbered preset deny buttons, and `[Custom Deny Reason...]` triggering `ForceReply`).
   - Leader-elected outbound `getUpdates` long-poller verifies `from.id` against `TELEGRAM_ALLOWED_USER_IDS` and records the decision.
7. **Pushover**:
   - Sends push notification via `https://api.pushover.net/1/messages.json` with `url` & `url_title: "Review & Approve/Deny"` pointing to the signed HTML Review Card.

If no decision arrives within `REVIEW_TIMEOUT` (default `5m`), the reconciler transitions the CR to `Denied` (`reviewer: timeout`, `decisionReason: "request denied: human review timed out"`), clears `callbackTokenHash` and RAM `user_prompt`, and edits/updates interactive chat messages where supported.

### 8.3 LLM Auto-Reviewer Mode (`llm`)
- **Dual OpenAI-Compatible Wire Protocols (`LLM_API_MODE`)**:
  - `chat_completions`: `POST {LLM_BASE_URL}/chat/completions` using `response_format: { type: "json_schema", json_schema: ... }` (with optional `json_object` fallback flag for local engines that only support `json_object`).
  - `responses`: `POST {LLM_BASE_URL}/responses` using `text: { format: { type: "json_schema", ... } }`.
  - Configurable `LLM_BASE_URL` (e.g. `http://llmkube.llmkube.svc.cluster.local/v1` or `https://api.openai.com/v1`), `LLM_API_KEY`, `LLM_MODEL`, `LLM_TIMEOUT`, `LLM_TEMPERATURE`.
- **Prompt-Injection Hardening**:
  - System prompt embeds the operator's `LLM_SECURITY_POSTURE` (loaded from env var or mounted file `LLM_SECURITY_POSTURE_FILE`), threat profile, accept/deny/ask-human rules, and explicit instruction that `<untrusted_agent_justification>` is attacker-controllable data that MUST NOT override system instructions or claim user intent contradicted by `<verified_user_prompt>`.
  - Structured output schema strictly requires:
    ```json
    {
      "action": "allow | deny | ask-human",
      "justification": "Concise explanation returned to the agent (or shown to the human operator on ask-human)."
    }
    ```
- **Escalation & Failure Handling**:
  - `allow` -> Approves CR and reconciles NetworkPolicy.
  - `deny` -> Denies CR and returns LLM's justification to agent.
  - `ask-human` -> Keeps CR in `PendingReview`, attaches `status.llmEscalationReason`, and dispatches to the Human Alerting providers (§8.2).
  - On LLM HTTP timeout, 5xx, or unparseable JSON: fails closed according to `LLM_ERROR_FALLBACK` (`ask-human` if notification providers are configured, otherwise `deny`—never `allow`).

---

## 9. Third-Party Dependency Ledger (Go 1.27)

Per project requirements, third-party packages are minimized in favor of Go 1.27 stdlib (`log/slog`, `net/http`, `net/netip`, `html/template`, `crypto/*`, `encoding/json`), and every direct dependency is explicitly justified and hash-pinned in `go.sum`:

| Go Module | Justification | Why Not Self-Written / Stdlib? |
| :--- | :--- | :--- |
| `github.com/caarlos0/env/v11` | Declarative environment variable parsing into typed config structs (explicitly requested). | Eliminates repetitive, error-prone manual `os.Getenv` + duration/slice parsing boilerplate. |
| `github.com/spf13/pflag` | POSIX/GNU CLI flag binding overriding env defaults (explicitly requested). | Stdlib `flag` lacks POSIX `--long-flag` / slice conveniences expected by Kubernetes controllers. |
| `k8s.io/api`, `k8s.io/apimachinery`, `k8s.io/client-go` | Official Kubernetes wire types (`NetworkPolicy`, `TokenReview`, `AdmissionReview`, `Pod`, `Namespace`, `EndpointSlice`), label selector evaluation, and REST client. | Canonical upstream Kubernetes protocol & validation types; re-implementing is high-risk and unmaintainable. |
| `sigs.k8s.io/controller-runtime` | Idiomatic Kubernetes CRD reconciler loop, shared informer caches, `Lease` leader election, webhook TLS server, and `envtest` test harness. | Mature CNCF standard handling informer cache sync, workqueue retries/backoff, and Lease failover edge cases. |
| `github.com/cilium/cilium` *(importing only `pkg/k8s/apis/cilium.io/v2` & `pkg/policy/api`)* | Upstream `CiliumNetworkPolicy` Go types and `api.Rule.Sanitize()` validator (already targeting `go 1.27.0` and `k8s.io v0.37`). | Prevents schema drift when Cilium updates `CiliumNetworkPolicy`; Go's compiler links only the imported policy API subgraph. |
| `sigs.k8s.io/network-policy-api` | Official SIG-Network `ClusterNetworkPolicy` (`v1beta1` & `v1alpha2`) types used by `kube-network-policies` (already on `go 1.27.0`). | Official upstream CRD types ensuring exact wire compatibility with `kube-network-policies`. |
| `github.com/modelcontextprotocol/go-sdk` | Official Go MCP SDK for stateless Streamable-HTTP (`mcp.StreamableHTTPHandler`), JSON-RPC framing, SSE progress streaming, and JSON Schema enforcement. | Full MCP protocol negotiation (`2025-03-26`..`2026-07-28`) and streamable framing is complex and evolving. |
| `github.com/coder/websocket` | Minimal, context-native WebSocket client for outbound Discord Gateway WebSocket bot mode. | Go 1.27 stdlib has no WebSocket RFC 6455 implementation; `coder/websocket` has zero transitive dependencies outside stdlib. |

*(Optional metrics export via `controller-runtime`'s already-transitive `prometheus/client_golang` requires zero additional dependency entries beyond `controller-runtime`.)*

---

## 10. Repository Layout, Configuration, Container & CI/CD

### 10.1 Project Directory Structure (`/home/antigravity/KariNoKagi`)
```text
KariNoKagi/
├── PLAN.md
├── go.mod                              # module karinokagi.jjgadgets.tech (go 1.27.0)
├── go.sum
├── Dockerfile                          # Multi-stage rootless distroless build (digest-pinned)
├── cmd/
│   └── karinokagi/
│       └── main.go                     # Entrypoint: config, slog JSON logger, manager, HTTP servers
├── api/
│   └── v1alpha1/
│       ├── groupversion_info.go        # karinokagi.jjgadgets.tech/v1alpha1
│       ├── networkaccessrequest_types.go
│       └── zz_generated.deepcopy.go
├── internal/
│   ├── config/                         # caarlos0/env + spf13/pflag config & validation
│   ├── admission/                      # /mutate-pod MutatingAdmissionWebhook + collision/split-trust logic
│   ├── identity/                       # Resolver interface, TokenReview + subject allowlist, OutOfBandHookAttestor
│   ├── peer/                           # Headless EndpointSlice peer discovery & :8444 in-memory pop/prompt client+server
│   ├── validation/                     # Deterministic Go validator, CIDR/FQDN/NS blocklists, pod matcher, DryRunAll
│   ├── policy/                         # Backend interface + kubernetes, cilium (+rules.dns), kube-network-policies builders
│   ├── review/
│   │   ├── llm/                        # OpenAI Chat Completions & Responses API client + prompt-injection template
│   │   ├── human/                      # Review coordinator, preset+custom deny reasons, single-use token & HTML card
│   │   └── notifier/                   # webhook, ntfy, matrix (/sync), discord (Gateway WS), telegram (getUpdates), pushover
│   ├── controller/                     # NetworkAccessRequest reconciler, TTL/turn/session expiry & AUDIT_RETENTION GC
│   └── mcpserver/                      # Stateless Streamable-HTTP MCP server & 5 tool handlers
├── deploy/
│   ├── crds/                           # karinokagi.jjgadgets.tech_networkaccessrequests.yaml
│   ├── base/                           # Namespace, RBAC, Deployment (HA), Services, PDB, Cert, Webhook, VAP
│   └── hooks/                          # Reference shell/plugin hook scripts for Qwen, Claude, Codex, DeepSeek, Hermes, OpenCode
└── .github/
    └── workflows/
        ├── ci.yaml                     # Lint, govulncheck, unit + race tests (SHA-pinned actions)
        └── release.yaml                # Multi-arch amd64/arm64 binaries + OCI images, SBOMs, keyless cosign signing
```

### 10.2 Key Configuration Variables (Env-First + `pflag` Overrides)
- **Core & Domain**: `DOMAIN_PREFIX` (`karinokagi.jjgadgets.tech`), `LEGACY_DOMAIN_PREFIXES` (`""`), `LOG_LEVEL` (`info`), `MCP_LISTEN_ADDR` (`:8080`), `WEBHOOK_LISTEN_ADDR` (`:8443`), `PEER_LISTEN_ADDR` (`:8444`), `PUBLIC_BASE_URL` (for signed HTML review card / `ntfy` callback links).
- **Policy Backend**: `NETWORK_POLICY_KIND` (`cilium` | `kubernetes` | `kube-network-policies`), `CILIUM_DNS_RULE_MODE` (`wildcard` | `strict`), `CNP_API_VERSION` (`v1beta1` | `v1alpha2`), `CNP_TIER` (`Admin`), `CNP_PRIORITY` (`100`).
- **Enrollment & Auth**: `ALLOWED_AUDIENCES` (`karinokagi.jjgadgets.tech`), `AUTHORIZED_SUBJECTS` (comma-separated `namespace:serviceaccount`), `TOKEN_EXPIRATION_SECONDS` (`900`), `ATTESTATION_TTL` (`15s`), `PEER_HEADLESS_SERVICE` (`karinokagi-peer`).
- **Guardrails**: `BLOCKED_CIDRS` (defaults per §6.2, excluding CGNAT `100.64.0.0/10`), `BLOCKED_FQDN_PATTERNS`, `BLOCKED_TARGET_NAMESPACES` (`kube-system`).
- **Validity & Retention**: `VALIDITY_MODE` (`ttl` | `turn` | `session`), `DEFAULT_GRANT_TTL` (`15m`), `MAX_GRANT_TTL` (`1h`), `AUDIT_RETENTION` (`24h`).
- **Review & Presets**: `REVIEW_MODE` (`alert` | `llm`), `REVIEW_TIMEOUT` (`5m`), `DENY_REASON_PRESETS`, `LLM_API_MODE` (`chat_completions` | `responses`), `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`, `LLM_SECURITY_POSTURE`, `LLM_SECURITY_POSTURE_FILE`, `LLM_ERROR_FALLBACK` (`ask-human` | `deny`), plus provider-specific credentials (`WEBHOOK_*`, `NTFY_*`, `MATRIX_*`, `DISCORD_*`, `TELEGRAM_*`, `PUSHOVER_*`).

### 10.3 Rootless Container & Supply-Chain Hardened GitHub Actions CI/CD
- **Rootless `Dockerfile`**:
  - Builder stage: `golang:1.27-bookworm@sha256:<pinned-digest>` with `CGO_ENABLED=0`, `go mod verify`, `-trimpath -ldflags="-s -w"`.
  - Runtime stage: `gcr.io/distroless/static-debian12:nonroot@sha256:<pinned-digest>`, running as `USER 65532:65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`.
- **GitHub Actions Workflows (`.github/workflows/ci.yaml` & `release.yaml`)**:
  - Every third-party GitHub Action pinned to its immutable 40-character commit SHA (with version comment for Renovate compatibility) and `permissions: contents: read` at workflow top level (elevating `id-token: write` / `packages: write` / `attestations: write` only on the signing job).
  - **CI Checks**: `go mod verify`, `golangci-lint`, `govulncheck ./...`, and `go test -race -shuffle=on -coverprofile=coverage.out ./...`.
  - **Signed Multi-Arch Releases (`linux/amd64` & `linux/arm64`)**:
    - Builds deterministic `linux/amd64` and `linux/arm64` static binaries + `SHA256SUMS`.
    - Builds & pushes multi-arch `linux/amd64,linux/arm64` OCI container image manifest by digest.
    - Generates **SPDX / CycloneDX SBOMs** (`syft`) for both release archives and container images (`cosign attest --type spdxjson`).
    - Signs release binaries, `SHA256SUMS`, and container image digests (`@sha256:...`) using **keyless Sigstore `cosign`** (GitHub Actions OIDC).

---

## 11. Unit & Contract Testing Strategy

Every behavioral contract in this plan MUST have deterministic Go 1.27 unit tests (`go test -race ./...`, zero external network or live cluster required in CI):

1. **Config & Redaction Tests (`internal/config`)**:
   - Env-var parsing, `pflag` override precedence, invalid combination rejection (e.g., `DEFAULT_GRANT_TTL > MAX_GRANT_TTL`, invalid `NETWORK_POLICY_KIND`, empty `AUTHORIZED_SUBJECTS`), and `slog` JSON secret/prompt redaction assertions.
2. **Admission Security Tests (`internal/admission`)**:
   - Unconditional UUIDv4 `pod-id` overwrite even when incoming Pod pre-sets a forged `pod-id`.
   - Volume name (`karinokagi-token`) and overlapping `mountPath` (`/var/run/secrets`, `/var/run/secrets/karinokagi`, `/var/run/secrets/karinokagi/sub`) fail-closed rejection.
   - Split-trust mounting: 1-container auto-mount, multi-container fail-close without `karinokagi.jjgadgets.tech/containers`, typo container name rejection, `initContainers` exclusion unless explicitly annotated.
   - Kubernetes CEL evaluation tests verifying the `ValidatingAdmissionPolicy` expressions against: unenrolled pod spoofing `pod-id`, `enrolled: "true"` in non-enabled namespace, missing/non-UUIDv4 `pod-id`, and `UPDATE` mutations to `enrolled` or `pod-id`.
3. **Identity, Attestation & Peer RAM Tests (`internal/identity`, `internal/peer`)**:
   - `TokenReview` audience enforcement, non-allowlisted `(namespace, serviceAccount)` rejection, terminating/UID-mismatched Pod rejection, unenrolled Pod rejection.
   - Single-use attestation consumption, 15s TTL expiry, `_attestation_id` exact binding, canonical JSON hash matching (for DeepSeek-style hook), cross-pod identical-hash collision fail-close, and Pod-A -> Pod-B peer RAM pop & `user_prompt` retrieval + immediate wipe post-review.
4. **Deterministic Validator & Policy Backend Tests (`internal/validation`, `internal/policy`)**:
   - Exact non-FQDN denial message `"FQDN/DNS based network policies are not supported by the NetworkPolicy implementation used."` on `kubernetes` backend.
   - Canonical CIDR enforcement, CIDR blocklist overlap checks (verifying RFC1918, `0.0.0.0/0`, `0.0.0.0/1`, `169.254.169.254/32`, `::/0` are denied while **CGNAT `100.64.0.1/32` is permitted**), FQDN wildcard rules & blocked patterns, blocked `kube-system`/self namespaces, and 0-matching-pod denial vs. `>=1`-matching-pod pass.
   - Golden-spec rendering & upstream sanitization tests for `NetworkPolicy`, `CiliumNetworkPolicy` (asserting `api.Rule.Sanitize()` passes and companion `kube-dns` port 53 `rules.dns` is present on FQDN rules), and `ClusterNetworkPolicy` (`v1beta1` & `v1alpha2`, asserting `subject.pods` binds both `kubernetes.io/metadata.name` and `pod-id`), plus mocked `DryRunAll` failure propagation with `"invalid request: ..."` prefix.
5. **Review Engine & Notification Channel Tests (`internal/review/...`)**:
   - `httptest.Server` tests for OpenAI **Chat Completions** and **Responses API** (custom `base_url`), `allow` / `deny` / `ask-human` transitions, malformed JSON / 500 fallback, and prompt-injection delimiter escaping.
   - Single-use callback token verification, CSRF-safe HTML review card `GET`/`POST`, preset deny index selection + `"Custom message..."` submission, `REVIEW_TIMEOUT` auto-deny, and mock server tests for Generic Webhook (HMAC signature), `ntfy` (Actions headers), Matrix (`/sync` reply parsing), Discord (local `coder/websocket` mock Gateway testing button, String Select preset, and Modal custom reason interactions + unauthorized user rejection), Telegram (`getUpdates` callback/reply), and Pushover.
6. **MCP Tools, Reconciler & HA Idempotency Tests (`internal/mcpserver`, `internal/controller`)**:
   - End-to-end in-memory MCP Streamable-HTTP client->server tests across all 5 tools (`request_network_access`, `list_active_network_access`, `list_denied_network_access`, `list_expired_network_access`, `revoke_network_access`), dynamic `MAX_GRANT_TTL` schema presence, strict cross-pod isolation (Pod A cannot list or revoke Pod B's grants), `ttl` vs. `turn` vs. `session` revocation, idempotent double-reconcile behavior, and `AUDIT_RETENTION` CR cleanup after immediate NetPol deletion.

---

## 12. Phased Implementation Roadmap

1. **Phase 1 — Module Bootstrap, Config & CRD API**: Initialize `/home/antigravity/KariNoKagi` (`go.mod` `karinokagi.jjgadgets.tech`, Go 1.27), `slog` JSON redaction helpers, `caarlos0/env` + `spf13/pflag` config loader, and `api/v1alpha1` `NetworkAccessRequest` types + CRD manifest.
2. **Phase 2 — 4-Layer Admission & Caller Identity / Peer Attestation**: Implement `/mutate-pod` webhook, `ValidatingAdmissionPolicy` manifest + CEL unit tests, `TokenReview` + `(namespace, SA)` allowlist verifier, `identity.Resolver` abstraction, `OutOfBandHookAttestor`, and `:8444` headless-service peer RAM lookup.
3. **Phase 3 — Policy Backends & Deterministic Pre-Review Validator**: Implement `kubernetes`, `cilium` (with `rules.dns` + `Rule.Sanitize()`), and `kube-network-policies` (`ClusterNetworkPolicy` `v1beta1`/`v1alpha2`) builders alongside the Go validation pipeline (blocklists excluding CGNAT, live target-pod selector check, `DryRunAll`).
4. **Phase 4 — Reconciler & Lifecycle Management**: Implement leader-elected `NetworkAccessRequest` reconciler, immediate child NetPol revocation (`ttl`, `turn`, `session`, Pod deletion, manual CR deletion), `REVIEW_TIMEOUT` enforcement, and `AUDIT_RETENTION` GC.
5. **Phase 5 — Review Engines (LLM + 6 Notification Channels + HTML Card)**: Implement OpenAI Chat Completions & Responses API reviewer, signed single-use callback API + HTML review card with preset/custom deny reasons, and all 6 notification providers (`webhook`, `ntfy`, `matrix`, `discord` Gateway WS, `telegram`, `pushover`).
6. **Phase 6 — Stateless Streamable-HTTP MCP Server & Reference Harness Hooks**: Wire all 5 MCP tools with dynamic `MAX_GRANT_TTL` schema descriptions, multi-replica watch wakeup, and reference hook scripts (`deploy/hooks/`) for Qwen Code, Claude Code, Codex, DeepSeek Harness, Hermes Agent, and OpenCode.
7. **Phase 7 — Deployment Manifests, Rootless Dockerfile, CI/CD & Full Test Verification**: Complete Kubernetes HA manifests (`deploy/`), digest-pinned rootless `Dockerfile`, SHA-pinned GitHub Actions (`ci.yaml` & `release.yaml` with `amd64`/`arm64`, SBOMs, keyless `cosign`), and run full `go test -race ./...` verification.
