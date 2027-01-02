# KariNoKagi — Architecture & End-to-End Flows

This document gives any developer or AI agent a complete, code-grounded mental model of how KariNoKagi (`karinokagi.jjgadgets.tech`) is structured, how its Go packages depend on one another, which components run Active-Active vs. Leader-Elected, and how every core flow executes step by step.

---

## 1. Package Ownership & Dependency Graph

KariNoKagi enforces clean unidirectional dependencies (`cmd/karinokagi` is the composition root; `internal/mcpserver` and `internal/controller` never import each other—they communicate via small interfaces and Kubernetes CR state).

```mermaid
flowchart TD
    CMD["cmd/karinokagi (composition root)"]

    subgraph ActiveActive["Active-Active HTTP / Webhook / Peer Plane"]
        ADM["internal/admission (/mutate-pod)"]
        ID["internal/identity (TokenReview + /api/v1/attest)"]
        ATT["internal/attest (JCS + MemoryStore + PromptStore)"]
        PEER["internal/peer (:8444 CNSA 2.0 TLS 1.3 + EndpointSlice)"]
        MCP["internal/mcpserver (/mcp + /api/v1/lifecycle/*)"]
        HUM["internal/review/human (/review/* + /decide)"]
    end

    subgraph CoreEngines["Validation, Policy & Review Engines"]
        VAL["internal/validation (5-stage pipeline)"]
        POL["internal/policy (kubernetes / cilium / cnp)"]
        LLM["internal/review/llm (chat_completions / responses)"]
    end

    subgraph LeaderPlane["Leader-Elected Control & Bot Plane"]
        CTRL["internal/controller (NARReconciler + LifecycleManager + Sweeper)"]
        NOTIF["internal/review/notifier (Dispatcher + 6 channels)"]
    end

    subgraph Foundation["Shared Foundation"]
        API["api/v1alpha1 (NetworkAccessRequest CRD)"]
        CFG["internal/config (env + pflag + domain + CIDRs)"]
        LOG["internal/logging (JSON slog + closure Secret)"]
        JSON["internal/jsonstrict (shared strict JSON parser)"]
    end

    CMD --> ADM & ID & ATT & PEER & MCP & HUM & VAL & POL & LLM & CTRL & NOTIF & CFG & LOG & API
    MCP --> ID & ATT & VAL & LLM & PEER & CFG & API
    ID --> ATT & PEER & CFG & LOG
    PEER --> ATT & CFG & LOG
    VAL --> POL & CFG & API
    POL --> CFG & API
    LLM --> HUM & CFG & API
    HUM --> CFG & API
    NOTIF --> HUM & CFG & LOG & API
    CTRL --> PEER & POL & HUM & NOTIF & CFG & LOG & API
    ADM --> CFG & JSON
    CFG --> LOG
    ATT --> LOG
    ID --> JSON
    ATT --> JSON
    MCP --> JSON
    LLM --> JSON
```

### Package & Asset Ownership Table

| Path | Responsibility | Key Symbols |
| :--- | :--- | :--- |
| `api/v1alpha1/` | Namespaced `NetworkAccessRequest` CRD types, phases, termination reasons, `DeepCopy` | `NetworkAccessRequest`, `DestinationSpec.Type()`, `RequestPhase.IsTerminal()` |
| `internal/logging/` | Structured JSON `slog`, reflection-proof closure `Secret`/`Redacted`, map/`http.Header` scrubbing | `Secret`, `Redacted`, `NewSecret`, `NewLogger`, `redactSensitiveAttr` |
| `internal/config/` | Env-first (`caarlos0/env/v11`) + `pflag` loading, fail-closed `Validate()`, domain migration helpers, CIDR guardrails | `Config`, `DefaultConfig`, `Load`, `Validate`, `IsCIDRBlocked`, `EffectiveBlockedTargetNamespaces`, `AllDomainLabelKeys` |
| `internal/admission/` | Layer 1/4 Pod mutator (`/mutate-pod`), strict JSON anti-smuggling (`decodeStrictJSONMap` delegates to `internal/jsonstrict.ParseObject` with `PreserveNumbers: true`, ADR 0019), real K8s CEL VAP & Helm rendering tests | `PodMutator`, `NewHTTPHandler`, `decodeStrictJSONMap`, `validatePodSchemaKeys`, `pathsCollide` |
| `internal/attest/` | RFC 8785 JCS canonicalizer (rejecting lone UTF-16 surrogates), 5-tool normalizer, single-use `MemoryStore` + `HashInspector`, RAM-only `PromptStore` (purge-then-fail capacity, `PromptTrust` records) | `NormalizeToolName`, `CanonicalizeAndHash`, `MemoryStore`, `HashInspector`, `PromptStore`, `ErrPromptStoreCapacity`, `PromptTrust` |
| `internal/jsonstrict/` | Shared strict JSON front end across all 5 untrusted boundaries (ADR 0019): duplicate-free exact-byte keys, case-exact identity, depth/size/item bounds, optional `PreserveNumbers: true` for admission JSONPatching, invalid-UTF-8 and unpaired-surrogate rejection, static sentinel errors (never reflecting input) | `Parse`, `ParseObject`, `Limits` (`PreserveNumbers`), `ErrDuplicateKey`, `ErrTrailingData`, `ErrDepthExceeded`, `ErrTooLarge`, `ErrInvalidUTF8`, `ErrUnpairedSurrogate`, `ErrMalformedJSON`, `ErrNotObject` |
| `internal/peer/` | Headless `EndpointSlice` discovery (SSRF-filtered), CNSA 2.0 TLS 1.3 `CertReloader` (ML-DSA-87 default policy + explicit P-521-only relaxation), bounded peer `TokenReview` cache, `:8444` HTTPS server/client | `EndpointSliceDiscoverer`, `CertReloader`, `NewCertReloaderWithPolicy`, `cnsaPeerCurvePreferences`, `TokenAuthenticator`, `Server`, `Client` |
| `internal/identity/` | Layer 2/3 caller verification (`TokenReview` + live Pod UID→`pod-id`), `POST /api/v1/attest` (strict jsonstrict envelope; stamps server-derived `PromptTrust`; `user_prompt` ≤ 64 KiB), 2-phase cross-replica `ResolveMCPCall` | `VerifiedCaller`, `Resolver`, `OutOfBandHookAttestor`, `PromptTrust` |
| `internal/policy/` | Deterministic L3/L4 policy renderers (`kubernetes`, `cilium`, `kube-network-policies`), `k8s:` scoping, `hardenedNamespaceSelector`, 64-bit `PolicyName` | `Backend`, `NewBackend`, `PolicyName`, `ValidateLabelSelector`, `hardenedNamespaceSelector` |
| `internal/validation/` | 5-stage deterministic pre-review validation pipeline (Capability, Syntax, Blocklists, Live Target Pods, Render + `DryRunAll`) | `Validator`, `Validate`, `ParseDuration`, `ErrFQDNNotSupportedMessage` |
| `internal/review/llm/` | OpenAI-compatible Reviewer LLM (`chat_completions` & `responses`), Unicode `Cf`/delimiter isolation, `<captured_user_prompt>` provenance framing, server-derived item assessments + deterministic trust-aware aggregation, static jsonstrict parse errors, fail-closed fallback | `Reviewer`, `Review`, `Decision`, `Action`, `BuildExpectedItems`, `AggregateDecision`, `MaxAssessedItems`, `EffectivePromptTrust` |
| `internal/review/human/` | 256-bit single-use callback tokens, atomic first-decision-wins `Coordinator`, strict-CSP 2-form HTML card & `/decide` JSON/form API | `Coordinator`, `GenerateCallbackToken`, `VerifyCallbackToken`, `HandleReviewCard`, `HandleDecide` |
| `internal/review/notifier/` | Multi-channel `Dispatcher` + 6 providers (`webhook`, `ntfy`, `matrix`, `discord`, `telegram`, `pushover`), long-poll client cloning | `Dispatcher`, `NewDispatcherFromConfig`, `Alert`, `Provider`, `UpdatableProvider`, `ConsumerProvider` |
| `internal/mcpserver/` | Stateless Streamable-HTTP `/mcp` (5 tools + dynamic `MAX_GRANT_TTL` schema), strict JSON decode, decision-point item re-aggregation + prompt-trust routing, human-escalation availability guard, `/api/v1/lifecycle/*`, informer-backed `ClientNARWatcher` | `Server`, `NewServer`, `RegisterRoutes`, `ClientNARWatcher`, `decodeStrictJSONObject`, `Dependencies.HumanEscalationAvailable`, `routePromptTrustAllow` |
| `internal/controller/` | Leader-elected `NARReconciler`, shared `LifecycleManager` revocation, periodic `Sweeper` (timeouts, expiry, GC, legacy-domain orphan sweep) | `NARReconciler`, `LifecycleManager`, `Sweeper`, `deleteChildPolicyOnce` |
| `cmd/karinokagi/` | Active-Active HA `controller-runtime` `Manager` wiring, SIGTERM-safe SSE `:8080` shutdown, `:8082` `/readyz` (`httpReadyChecker` gating `:8080`), independent observer timeouts | `NewScheme`, `BuildManagerOptions`, `BuildHTTPMux`, `NewHTTPServer`, `WireManager`, `newDecisionObserver` |
| `deploy/helm/` | OCI Helm chart on `bjw-s-labs/common` `5.5.2`, CRD, two isolated 2-tier ML-DSA-87 PKIs (webhook + peer chains, ADR 0013), webhook, VAP, least-privilege RBAC, offline schema composition | `Chart.yaml`, `values.yaml`, `values.karinokagi.schema.json`, `scripts/build-schema.sh`, `templates/*.yaml` |
| `deploy/hooks/` | Shared fail-closed `karinokagi-hook.sh` (portable locking, `@`-keyed per-turn isolation, staging + `pre-tool-use` size/content validation) + 6 harness integrations (Claude Code, Qwen Code, Codex, DeepSeek, Hermes, OpenCode) + 12 core & 15 part-2 suites | `karinokagi-hook.sh`, `opencode-plugin.ts`, `hermes_plugin.py`, `test_hooks.sh`, `test_hooks_part2.sh` |
| `test/e2e/` | `//go:build e2e` 2-replica Active-Active harness + live `kind` Kubernetes cluster suite | `TestE2E_*`, `TestKindClusterE2E` |

---

## 2. Active-Active vs. Leader-Elected Component Matrix

Wired in [`cmd/karinokagi/app.go`](../../cmd/karinokagi/app.go) (`WireManager`):

| Plane | `NeedLeaderElection()` | Port / Trigger | Components | Why This Plane |
| :--- | :--- | :--- | :--- | :--- |
| **Active-Active** (every replica) | `false` (`nonLeaderRunnable` / webhook) | `:8080` HTTP (no global `WriteTimeout`; cancellable `BaseContext`) | `/mcp` (`mcpserver.Server`), `POST /api/v1/attest` (`identity.OutOfBandHookAttestor`), `POST /api/v1/lifecycle/{turn-end,session-end}` (`mcpserver.Server`), `GET /review/{ns}/{narName}` & `POST /api/v1/reviews/{ns}/{narName}/decide` (`human.Coordinator`) | Zero-downtime serving behind `ClusterIP` Service; stateless `/mcp` handles calls on any replica without sticky sessions. |
| **Active-Active** (every replica) | `false` (`mgr.GetWebhookServer()`) | `:8443` HTTPS (TLS 1.3 min, isolated **webhook** 2-tier `cert-manager` chain — `<fullname>-webhook-tls`, ML-DSA-87 default / ECDSA P-521 legacy override) | `POST /mutate-pod` (`admission.PodMutator` via `admission.NewHTTPHandler`) | Pod admission uses `failurePolicy: Fail`; every replica must serve admission requests during rolling updates. The `MutatingWebhookConfiguration` `cert-manager.io/inject-ca-from` points strictly at `<fullname>-webhook-root-ca`. |
| **Active-Active** (every replica) | `false` (`nonLeaderRunnable`) | `:8444` HTTPS (CNSA 2.0: TLS 1.3 min, `CurvePreferences: [MLKEM1024, SecP384r1MLKEM1024]`, DNS-SAN-only, isolated **peer** 2-tier `cert-manager` chain — `<fullname>-peer-tls`, ML-DSA-87 default enforced in code via `VerifyConnection`) | `peer.Server` (`POST /internal/v1/peer/inspect-hash`, `POST /internal/v1/peer/pop-attestation`, `GET`/`DELETE /internal/v1/peer/prompt/{narUID}`) | Allows Replica B to inspect/pop an attestation staged on Replica A or fetch/wipe a `PendingReview` prompt from RAM. Peer cert/key + peer CA bundle mount fail closed if missing. |
| **Active-Active** (every replica) | `false` (`nonLeaderRunnable` / cache informer) | In-process timers & K8s watch | `attest.MemoryStore.StartJanitor`, `attest.PromptStore.StartJanitor`, `attachNARWatcherInformer` → `ClientNARWatcher.Notify`, `:8081` metrics, `:8082` `/healthz` & `/readyz` (`httpReadyChecker` + webhook `StartedChecker`) | Each replica bounds its own RAM and immediately wakes waiting `/mcp` SSE streams when any replica or the leader updates a NAR. |
| **Leader-Elected** (single elected leader) | `true` (`coordination.k8s.io/v1` `Lease`) | K8s watch & periodic ticker | `controller.NARReconciler` (NAR + Pod + child policy watches), `controller.Sweeper` (startup + periodic sweep), `notifier.Dispatcher.RunConsumers` (Discord Gateway WS, Telegram `getUpdates`, Matrix `/sync`) | Prevents duplicate policy apply/delete races, duplicate outbound chat alerts, and duplicate Discord/Telegram/Matrix bot connections. |


**Startup composition invariant (ADR 0016 §4):** `WireManager` (`cmd/karinokagi/app.go`) rejects `REVIEW_MODE=alert` AND `REVIEW_MODE=llm` at startup unless at least one human notification provider is not merely configured but successfully CONSTRUCTED (`dispatcher.HasProviders()`; the wired `HumanEscalationAvailable` flag mirrors it). `REVIEW_MODE=llm` requires this because its three-action contract includes `ask-human`, which must be able to reach a human; `LLM_ERROR_FALLBACK=ask-human` degrades to `deny` via `config.EffectiveLLMErrorFallback()` when no notifier exists, and `runHumanReview`'s runtime guard denies statically as a backstop.

### 2.1 TLS & PKI Topology (ADR 0013 — Post-Quantum Split PKI)

The `:8443` webhook path and the `:8444` peer mesh no longer share one leaf certificate. `deploy/helm/templates/cert-manager.yaml` renders **two completely isolated 2-tier cert-manager chains**, each defaulting to **ML-DSA-87** (`algorithm: MLDSA`, `size: 87`, `privateKey.rotationPolicy: Always`, no `key encipherment` usage, no `signatureAlgorithm`/`encoding` for MLDSA):

| Chain | Path | Objects (`<fullname>` = release fullname, usually `karinokagi`) | Mounted at |
| :--- | :--- | :--- | :--- |
| **Webhook** | `:8443 /mutate-pod` (called by `kube-apiserver`) | `selfsigned-bootstrap` → `<fullname>-webhook-root-ca` (`isCA: true`) → `<fullname>-webhook-ca-issuer` → `<fullname>-webhook-serving-cert` → Secret `<fullname>-webhook-tls` (+ CA Secret `<fullname>-webhook-ca-secret`) | `/var/run/karinokagi/tls/webhook` (`WEBHOOK_CERT_DIR`) |
| **Peer** | `:8444` RAM mesh (replica ↔ replica) | `selfsigned-bootstrap` → `<fullname>-peer-root-ca` (`isCA: true`) → `<fullname>-peer-ca-issuer` → `<fullname>-peer-serving-cert` (headless Service DNS SANs, `server auth` + `client auth`) → Secret `<fullname>-peer-tls` (+ CA Secret `<fullname>-peer-ca-secret`; its `ca.crt` is the peer CA bundle) | `/var/run/karinokagi/tls/peer` (`PEER_CERT_DIR`) |

- The `MutatingWebhookConfiguration` annotation `cert-manager.io/inject-ca-from` references **only** `<ns>/<fullname>-webhook-root-ca` — never the peer CA (asserted by `TestHelmChartRenderingAndSecurityInvariants`).
- **`:8444` enforces CNSA 2.0 in code** (`internal/peer/tls.go`, no global `GODEBUG`): `MinVersion: tls.VersionTLS13`, `CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024}` (ML-KEM-1024, then the ML-KEM-1024/P-384 hybrid), and a `VerifyConnection` policy that requires a pure **ML-DSA-87** verified peer chain while preserving DNS-SAN verification. `--peer-tls-require-mldsa87=false` (`PEER_TLS_REQUIRE_MLDASA87=false`) is the explicit, documented relaxation to **ECDSA P-521 only** for cert-manager < v1.22 / K8s ≤ 1.37 legacy deployments — anything else still fails closed.
- **Algorithm-driven rendering:** `karinokagi.tls.webhook.{algorithm,size}` and `karinokagi.tls.peer.{algorithm,size}` (`values.yaml` + `values.karinokagi.schema.json`, enums `MLDSA|ECDSA` × `{44,65,87,224,256,384,521}`) independently drive each chain. The K8s ≤ 1.37 override flips ONLY the webhook chain (`algorithm: ECDSA, size: 521`); the peer chain stays ML-DSA-87 because peer verification is KariNoKagi code, not `kube-apiserver`.
- **Baseline:** ML-DSA-87 defaults require Kubernetes 1.38+, Go 1.27.5+, and cert-manager v1.22+ with `MLDSAPrivateKeys=true` on BOTH the controller (`featureGates`) and webhook (`webhook.featureGates`). Without the gate the split-PKI `Certificate`s never become Ready and the fail-closed controller never starts. See [`PLAN-PQC-PKI-MIGRATION.md`](./PLAN-PQC-PKI-MIGRATION.md) and the root `README.md` "Post-Quantum TLS Baseline" section for overrides and the P-256 → split-PKI upgrade path.

---

## 3. End-to-End Logic Flows

### Flow 1: Pod Enrollment & 4-Layer Admission (`/mutate-pod` → VAP CEL)

Enforced by `deploy/helm/templates/mutatingwebhook.yaml`, `deploy/helm/templates/validatingadmissionpolicy.yaml`, and `internal/admission/{http,mutator,strict_json}.go`.

```mermaid
sequenceDiagram
    participant User as Workload Controller
    participant API as kube-apiserver
    participant MW as PodMutator (/mutate-pod :8443)
    participant VAP as ValidatingAdmissionPolicy (CEL)

    User->>API: CREATE Pod (label karinokagi.jjgadgets.tech/enrolled=true)
    API->>MW: AdmissionReview v1 (only if NS has enabled=true & Pod has enrolled=true)
    Note over MW: 1. NewHTTPHandler: POST, JSON, <=3MiB (MaxAdmissionBodyBytes), strict AdmissionReview v1<br/>2. decodeStrictJSONMap (delegates to internal/jsonstrict.ParseObject, PreserveNumbers: true) + validatePodSchemaKeys (no dup/case-folded keys or lone surrogates)<br/>3. checkVolumeAndMountCollisions (volumes, volumeMounts, volumeDevices)<br/>4. selectTargetContainers (split-trust containers/init-containers annotations)<br/>5. CSPRNG RFC 4122 UUIDv4 pod-id + projected SA token volume
    MW-->>API: RFC 6902 JSONPatch (PatchResponseFromRaw) or Allowed=false
    API->>VAP: Evaluate 5 CEL rules (CREATE & UPDATE on pods, pods/status, pods/ephemeralcontainers)
    Note over VAP: Rule 1: enrolled=true requires NS enabled=true<br/>Rule 2: unenrolled pods MUST NOT carry pod-id<br/>Rule 3: enrolled=true MUST carry lowercase UUIDv4 pod-id<br/>Rule 4 & 5: enrolled & pod-id immutable on UPDATE (incl. subresources)
    VAP-->>API: Allow or Forbidden (failurePolicy: Fail)
    API-->>User: Pod persisted with immutable UUIDv4 pod-id & read-only projected JWT
```

Key implementation anchors:
- `admission.NewHTTPHandler` (`internal/admission/http.go`): enforces `POST`, JSON `Content-Type`, bounded body (`<=3MiB`, `MaxAdmissionBodyBytes = 3 << 20`), exact `admission.k8s.io/v1` / `AdmissionReview`, `Cache-Control: no-store`.
- `PodMutator.Handle` (`internal/admission/mutator.go`): delegates strict JSON parsing to `decodeStrictJSONMap` → `internal/jsonstrict.ParseObject` (`PreserveNumbers: true`, ADR 0019), unconditionally overwrites `<domain>/pod-id` with `generateUUIDv4()`, rejects any collision against volume name `karinokagi-token` or path `/var/run/secrets/karinokagi` (including ancestors/descendants/relative paths/control chars across `containers`, `initContainers`, and `ephemeralContainers` mounts & devices), enforces split-trust container selection (multi-container Pods MUST declare `<domain>/containers` annotation), and patches raw JSON directly so unknown fields and exact numbers survive.

---

### Flow 2: Out-of-Band Hook Staging & Attestation (`UserPromptSubmit` → `PreToolUse` → `/api/v1/attest`)

Implemented in `deploy/hooks/karinokagi-hook.sh` (shared by all 6 harnesses), `internal/identity/attestor.go`, and `internal/attest/{canonical,store}.go`.

```mermaid
sequenceDiagram
    participant Harness as Agent Harness (in Pod)
    participant Hook as karinokagi-hook.sh
    participant PodFS as /tmp/karinokagi (0700, Pod-local)
    participant RepA as KariNoKagi Replica A (:8080)
    participant K8s as kube-apiserver

    Harness->>Hook: UserPromptSubmit (session_id, [turn_id], user_prompt)
    Note over Hook: validate_session_id & optional validate_turn_id<br/>validate_prompt_file_content (<=64 KiB, non-blank)<br/>umask 077, reject symlinks/dirs, acquire .karinokagi.lock
    Hook->>PodFS: Atomic write (mktemp + mv -f -T) <sid>.prompt or <sid>@<tid>.prompt (0600)
    Note over Hook,PodFS: ZERO network calls on prompt-submit!

    Harness->>Hook: PreToolUse (tool_name, tool_input, session_id, [turn_id])
    Note over Hook: Match 5 KariNoKagi tools only; stdin-piped tool_input (zero MAX_ARG_STRLEN)<br/>Fail-closed (exit 2) if tool_input pre-sets _attestation_id<br/>Under lock: resolve exact keyed or single unambiguous prompt, re-validate size/content,<br/>read ONLY for request_network_access, release lock BEFORE HTTP
    Hook->>RepA: POST /api/v1/attest (Bearer projected JWT via /dev/fd/3)
    RepA->>K8s: TokenReview (audience=karinokagi.jjgadgets.tech)
    RepA->>K8s: Get Pod (cachedReader -> APIReader fallback)
    Note over RepA: Layer 2: AUTHORIZED_SUBJECTS match<br/>Layer 3: PodRunning, !DeletionTimestamp, UID match,<br/>enrolled=true, valid UUIDv4 pod-id
    Note over RepA: jsonstrict envelope parse (no duplicate/case-folded keys, depth<=64)<br/>CanonicalizeAndHash (RFC 8785 JCS, reject lone surrogates)<br/>Reject preset _attestation_id & non-request user_prompt; user_prompt <= 64 KiB<br/>Stamp server-derived PromptTrust (present prompt => unverified; absent => missing;<br/>verified is reserved — popped verified records fail closed)<br/>Store single-use Record in RAM (MemoryStore, ATTESTATION_TTL=15s)
    RepA-->>Hook: 200 {attestation_id, expires_at}
    Hook-->>Harness: Rewrite tool_input with _attestation_id (or pass-through for DeepSeek hash mode)
```

Key implementation anchors:
- `deploy/hooks/karinokagi-hook.sh`: serializes prompt staging/reads/cleanup under `<prompt_dir>/.karinokagi.lock` (`flock` or portable `mkdir` fallback, always released before HTTP), supports `@`-keyed per-turn isolation (`<sid>@<tid>.prompt`), re-validates prompt size/content at `pre-tool-use`, pipes `tool_input` via stdin (zero `MAX_ARG_STRLEN`), passes Bearer JWT via `curl --config /dev/fd/3` (never `/proc/<pid>/cmdline`), and exits `2` on any failure to block tool execution.
- `OutOfBandHookAttestor.ResolveDirectToken` (`internal/identity/attestor.go`): verifies Layer 2 (`IsAuthorizedSubject`) and Layer 3 (Pod UID, `PodRunning`, non-terminating, `enrolled=true`, `IsValidUUIDv4(podID)`), falling back from informer cache to direct `APIReader` on miss or UID mismatch.
- `OutOfBandHookAttestor.HandleAttest`: enforces `415` JSON Content-Type, `413` body cap (`256 KiB`), `jsonstrict.ParseObject` (duplicate-free, case-exact keys, depth ≤ 64), rejects pre-set `_attestation_id` (`400`), rejects `user_prompt` on any tool other than `request_network_access` (`400`) and oversized `user_prompt` > `64 KiB` (`400`, static message — no prompt material reflected), stamps the server-derived `PromptTrust` on the record (`unverified` for a present prompt, `missing` otherwise — nothing in the current topology produces `verified`; see ADR 0016 and `SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md` §1.1), and stores a 128-bit CSPRNG `attest.Record` in local RAM.

---

### Flow 3: Stateless Streamable-HTTP MCP `request_network_access` → Review → Policy Enforcement

Spanning `internal/mcpserver/`, `internal/identity/`, `internal/peer/`, `internal/validation/`, `internal/review/{llm,human,notifier}/`, and `internal/controller/reconciler.go`.

```mermaid
sequenceDiagram
    participant Agent as Agent MCP Client
    participant RepB as KariNoKagi Replica B (:8080)
    participant RepA as KariNoKagi Replica A (:8444 TLS 1.3)
    participant K8s as kube-apiserver (NAR & Policy)
    participant Leader as Leader Replica (NARReconciler + Bots)
    participant Rev as LLM or Human Operator

    Agent->>RepB: POST /mcp (tools/call request_network_access, verbatim JSON args)
    RepB->>RepB: ResolveMCPCall (verbatim req.Params.Arguments -> JCS hash)
    alt With _attestation_id
        RepB->>RepB: Local MemoryStore.PopByID
        RepB->>RepA: On miss: POST /internal/v1/peer/pop-attestation (DNS-SAN-only ML-DSA-87 TLS 1.3 + peer JWT)
    else Hash-only (e.g. DeepSeek)
        RepB->>RepB: Phase 1: Local InspectByInputHash (non-destructive)
        RepB->>RepA: Phase 1: POST /internal/v1/peer/inspect-hash on ALL peers
        Note over RepB: Fail closed on ANY peer error or >=2 distinct PodUIDs (zero deletes)
        RepB->>RepA: Phase 2: Pop ONE chosen candidate by exact ID
    end

    Note over RepB: decodeStrictJSONObject (case-sensitive, no dup keys)<br/>Populate SourcePod EXCLUSIVELY from VerifiedCaller<br/>Stage 1 precedence (FQDN on kubernetes backend) -> ParseDuration -> Validator.Validate (Stages 1–5 incl. DryRunAll)

    Note over RepB: REVIEW_MODE=llm (ADR 0017, ADR 0018): server derives sorted expected items (llm.BuildExpectedItems, short IDs item-1..item-N<br/>with human.FormatLabelSelector descriptions; empty or > MaxAssessedItems=128 => deterministic static deny)<br/>BEFORE calling the LLM. Single justification-free pass (NAR.Spec.Justification NEVER enters the LLM prompt).<br/>Strict OpenAI envelopes + mandatory 4-key jsonstrict contract {action, reason_code, justification, items} +<br/>unconditional evidence-excerpt integrity. mcpserver rejects nil items, re-runs ActionDeny-dominates<br/>llm.AggregateDecisionWithPolicy (symmetric explicit/necessary_inference under Unverified governed by<br/>PROMPT_TRUST_MIN_FOR_AUTO_ALLOW; Missing always vetoed), enforces deterministic REQUIRE_HUMAN_* gates on<br/>ActionAllow (operator_policy_requires_human; denials stay denied), and persists/emits ONLY<br/>StaticReasonForCode(decision.ReasonCode) to CRs, alerts, and tool results.

    alt REVIEW_MODE=llm -> ActionAllow (prompt trust & REQUIRE_HUMAN_* gates permit)
        RepB->>K8s: Create NAR (empty status) -> Status().Update(Approved, GrantedAt, ExpiresAt)
    else REVIEW_MODE=alert OR LLM ActionAskHuman (or prompt_trust_insufficient / operator_policy_requires_human)
        Note over RepB: GUARDS: HumanEscalationAvailable=false OR !attest.HasVisiblePromptContent(userPrompt) => static deny<br/>BEFORE any NAR creation (no notification black hole, no evidence-less review).<br/>RACE-FREE 3-STEP ORDERING:<br/>1. Create NAR (empty Status.Phase -> gets nar.UID)<br/>2. promptStore.PutWithTrust(nar.UID, userPrompt, promptTrust, ReviewTimeout+1m) — capacity failure<br/>(ErrPromptStoreCapacity, purge-then-fail) => remove the untransitioned NAR +<br/>static deny; live evidence is NEVER evicted<br/>3. Status().Update(PendingReview)
        RepB->>K8s: Create NAR -> PromptStore.PutWithTrust -> Status().Update(PendingReview)
        K8s-->>Leader: Watch event (PendingReview, NotifiedAt == nil)
        Leader->>K8s: Generate 256-bit token -> Status().Update(CallbackTokenHash) FIRST
        Leader->>Rev: NotifyAll (webhook, ntfy, matrix, discord, telegram, pushover; ZERO user_prompt)
        Leader->>K8s: Status().Update(NotifiedAt) with Conflict-retry loop
        Rev->>RepB: GET /review/{ns}/{name}?token=... (optional HTML card; honest provenance heading)
        RepB->>RepA: FetchPromptWithTrust(nar.UID) over :8444 (RAM-only, prompt_trust omitempty, if not local)
        Rev->>RepB: POST /decide OR interactive Discord/Telegram/Matrix action
        Note over RepB: Coordinator: VerifyCallbackToken (constant-time first)<br/>Atomic PendingReview -> Approved/Denied, clear CallbackTokenHash<br/>DecisionObserver: concurrent DeletePromptAll + UpdateAll
        RepB->>K8s: Status().Update(Approved/Denied)
    end

    K8s-->>Leader: Watch event (PhaseApproved, PolicyApplied=false)
    Leader->>Leader: Re-verify source Pod Running+enrolled+pod-id; backend.Render(nar)
    Leader->>K8s: Create/Update NetworkPolicy / CiliumNetworkPolicy / ClusterNetworkPolicy
    Leader->>K8s: Status().Update(PolicyApplied=true, ChildPolicyRef)
    K8s-->>RepB: Informer event -> ClientNARWatcher.Notify(key)
    Note over RepB: Immediately wipe RAM prompt (sync.Once DeletePromptAll)<br/>Emit JSON tool result (allow/deny + expires_at)
    RepB-->>Agent: MCP CallToolResult (with periodic progress notifications during wait)
```

Key implementation anchors:
- **Verbatim argument hashing:** `handleRequestNetworkAccess` passes raw `req.Params.Arguments` directly to `resolveCaller` *before* struct unmarshaling so the server's RFC 8785 JCS hash matches the hook's `tool_input` byte-for-byte.
- **Stage 1 precedence:** When `NETWORK_POLICY_KIND=kubernetes` and `Destination.FQDN != nil`, `Validator.Validate` runs before `validation.ParseDuration` so the exact Stage 1 message (`ErrFQDNNotSupportedMessage`) always wins.
- **Race-free prompt staging & cleanup:** `runHumanReview` first applies its two fail-closed guards — `Dependencies.HumanEscalationAvailable` (wired from a successfully CONSTRUCTED human notifier) and non-empty prompt evidence — denying statically BEFORE any NAR creation when either fails (ADR 0016 §§4-5). It then creates the CR with an empty `Status`, stores `userPrompt` in `PromptStore` keyed by `nar.UID`, registers a `sync.Once` `cleanupPrompt` defer (calling local `Delete` + `peerClient.DeletePromptAll` with a fresh 5s context), and only then transitions `Status.Phase` to `PendingReview`. If `PromptStore.Put` fails at capacity (`attest.ErrPromptStoreCapacity` after purging expired entries — live evidence is never evicted), the untransitioned empty-phase NAR is cleanly removed and a static deny is returned; if `Status().Update` fails, `deleteLeakedNAR` cleans up the empty-phase CR.
- **Event-driven cross-replica wakeup:** `attachNARWatcherInformer` (`cmd/karinokagi/app.go`) bridges `mgr.GetCache()` `NetworkAccessRequest` Add/Update/Delete events into `ClientNARWatcher.Notify(key)`, waking waiting `/mcp` requests immediately even when the decision and policy apply happened on other replicas.

---

### Flow 4: Lifecycle, Revocation, Expiry & Cleanup Flows

Implemented across `internal/controller/{reconciler,lifecycle,sweeper}.go` and `internal/mcpserver/{server,lifecycle}.go`.

```mermaid
flowchart LR
    subgraph Triggers["Termination Triggers"]
        T1["TTL Expiry (now >= ExpiresAt)"]
        T2["POST /api/v1/lifecycle/turn-end\n(VALIDITY_MODE=turn)"]
        T3["POST /api/v1/lifecycle/session-end\n(VALIDITY_MODE=session)"]
        T4["MCP revoke_network_access\n(agent_revoked)"]
        T5["Source Pod Deleted / Terminated /\nNon-Running / pod-id Mismatch"]
        T6["Manual kubectl delete nar\n(DeletionTimestamp or NotFound)"]
        T7["REVIEW_TIMEOUT Exceeded\n(PendingReview or empty phase)"]
        T8["AUDIT_RETENTION Elapsed\n(terminal CR GC)"]
    end

    subgraph Core["Confirmed Deletion Gate (internal/controller)"]
        COMMIT["1. Commit Terminal Phase FIRST\n(Expired / Revoked / Denied)\nClear CallbackTokenHash"]
        DEL["2. deleteChildPolicyOnce / deleteChildPolicy\nDelete child NP/CiliumNP/CNP\nVerify Get returns NotFound!"]
        CLEAR["3. Clear PolicyApplied=false\nONLY AFTER confirmed NotFound\n(requeue 500ms if finalizer-held)"]
        WIPE["4. DeletePromptAll + UpdateAll\n(wipe RAM prompt & update chat buttons)"]
        GC["5. Delete Terminal CR\nONLY when PolicyApplied==false\nAND confirmed NotFound AND age>=AUDIT_RETENTION"]
    end

    T1 & T5 & T7 --> COMMIT
    T2 & T3 & T4 -->|"LifecycleManager (strict namespace + PodUID + sessionID + mode)"| COMMIT
    COMMIT --> DEL --> CLEAR --> WIPE
    T6 -->|"reconcileDeleting / cleanupOrphanedPoliciesForRequest"| DEL
    T8 --> GC
    SWEEP["Leader Sweeper (periodic + startup)"] -.->|"catches missed timeouts, expiries, dead pods, orphans across DOMAIN_PREFIX + LEGACY_DOMAIN_PREFIXES"| COMMIT & DEL & GC
```

Key lifecycle invariants:
- **Hard ceiling across ALL validity modes:** `computeExpiresAt` / `effectiveGrantWindow` always clamps `ExpiresAt` to `min(requestedOrDefault, MAX_GRANT_TTL)` — even in `turn` and `session` modes, grants still have a hard `MAX_GRANT_TTL` safety ceiling.
- **Sibling-session isolation:** `LifecycleManager.RevokeSession` filters strictly by `(caller.Namespace, caller.PodUID, sessionID, mode)`. Ending Session A never revokes Session B's grants in the same Pod, never revokes `ttl`-mode grants, and never touches another Pod.
- **Confirmed `NotFound` deletion gate:** Both `NARReconciler.transitionToTerminalAndCleanup` and `LifecycleManager.RevokeRequest` commit the terminal phase *first* (preventing concurrent re-application), delete the child policy, and keep `PolicyApplied=true` (blocking `AUDIT_RETENTION` CR deletion) until a `Get` confirms `NotFound`.
- **Tampered `ChildPolicyRef` protection:** Deletion verifies `app.kubernetes.io/managed-by: karinokagi` and matching `<domain>/request-uid` (across primary + `LEGACY_DOMAIN_PREFIXES`) so a tampered `ChildPolicyRef` can never delete an operator's unmanaged NetworkPolicy.
- **Domain migration orphan sweep:** `Sweeper.sweepOrphanedPolicies` lists policies by domain-independent `app.kubernetes.io/managed-by: karinokagi` and checks owner labels across `DOMAIN_PREFIX` + `LEGACY_DOMAIN_PREFIXES` (`AllDomainLabelKeys`), deleting any policy lacking an active non-deleting `PhaseApproved` NAR.
