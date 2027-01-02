# KariNoKagi — Implementation Progress Tracker

**Last Updated:** 2027-01-02. **Waves 1–4 and all 7 Phases of `PLAN.md` are 100% complete, reviewed, and committed on local `main`; Wave 5 (`AGENTS.md`, deep agent docs, ADRs `0008`–`0012`, and production-faithful `kind` E2E CI) is in progress / pending `reviewer-w5` sign-off. The post-Wave-5 PQC PKI migration wave (ADR `0013`, split ML-DSA-87 PKI, CNSA 2.0 `:8444` enforcement, e2e + kind K8s 1.38 workflow, docs) is committed as `0c2f9d4`, `d7df8d4`, `7679eaf`, `8247dcd`, `cd224d9` (+ review follow-up `001c8ae`) and is independently reviewed — signed off 1.0/6.0 (2026-12-30, zero required changes). The LLM Reviewer Hardening Wave (ADR `0016`) and Post-Review Hardening Wave Phases 1–5 (ADRs `0017`–`0019`) are implemented with all verification gates green (Phase 5 pending review/commit).**  
**Agent Entrypoint:** [`AGENTS.md`](../../AGENTS.md) · **Deep Guides:** [`ARCHITECTURE-AND-FLOWS.md`](./ARCHITECTURE-AND-FLOWS.md) · [`SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md`](./SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md) · [`DEVELOPMENT-AND-TESTING-GUIDE.md`](./DEVELOPMENT-AND-TESTING-GUIDE.md)  
**Source Plan:** [`PLAN.md`](./PLAN.md) (`karinokagi.jjgadgets.tech`, Go `1.27` via `mise.toml`)  
**Engineering & Security Notes:** [`PLAN-COMMENTS.md`](./PLAN-COMMENTS.md)  
**Architecture Decision Records:** [`adr/README.md`](./adr/README.md) (`0001`–`0019`)  
**Per-Reviewer Records:** [`REVIEWER-FOUNDATION.md`](./REVIEWER-FOUNDATION.md) · [`REVIEWER-SEC.md`](./REVIEWER-SEC.md) · [`REVIEWER-CORE.md`](./REVIEWER-CORE.md) · [`REVIEWER-W3A.md`](./REVIEWER-W3A.md) · [`REVIEWER-FINAL.md`](./REVIEWER-FINAL.md) · [`REVIEWER-W4.md`](./REVIEWER-W4.md)

---

## 1. Executive Summary

| Wave | Scope | Status | Reviewer(s) | Commits on Local `main` |
| :--- | :--- | :--- | :--- | :--- |
| **Wave 1** | `mise` toolchain, Go 1.27 module lock, `slog` redaction, config, NAR CRD, initial HA manifests, VAP CEL, 6 harness hooks, rootless `Dockerfile`, CI/CD | **Completed & Approved** | `reviewer-foundation` (Carbon High) | `7ce4a34`, `65f1029`, `475f85e` |
| **Wave 2** | Admission webhook + VAP CEL tests, identity/attestation/peer RAM (`:8444`), 3 policy backends + 5-stage validator, LLM + human review + 6 notifiers | **Completed & Approved** | `reviewer-sec`, `reviewer-core` (Carbon High) | `029d633`, `3ae36ce`, `5ac1136`, `5c8837c` |
| **Wave 3A** | NAR lifecycle reconciler, orphan/expiry sweeper, stateless Streamable-HTTP MCP server (5 tools) & lifecycle HTTP endpoints | **Completed & Approved** | `reviewer-w3a` (Neon High) | `61acf5a`, `beff99d` |
| **Wave 3B** | `cmd/karinokagi` active-active HA entrypoint, `.gitignore`, multi-replica + hook + `kind` E2E suites | **Completed & Approved** | `reviewer-final` (Neon High) | `c64e1c2`, `864f2e3` |
| **Wave 4** | `go mod tidy` promotion, `.agents/docs/` relocation & ADRs `0001`–`0007`, user-facing `README.md`, OCI Helm chart (`deploy/helm/` on `bjw-s-labs/common` `5.5.2`, removing Kustomize `deploy/base` & `deploy/crds`) + OCI `cosign` release | **Completed & Approved** | `reviewer-w4` (Neon High) | `726914b`, `45b9c74`, `1aac0e0`, `96bebce`, `17cbac9` |
| **Wave 5** | Root `AGENTS.md`, deep agent guides (`ARCHITECTURE-AND-FLOWS.md`, `SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md`, `DEVELOPMENT-AND-TESTING-GUIDE.md`), ADRs `0008`–`0012` (+ parallel Wave 5 CI/E2E enhancements) | **Pending Review** | `reviewer-w5` (Neon High) | pending review |
| **PQC PKI Migration Wave** | ADR `0013` post-quantum split PKI; Helm chart split into isolated 2-tier ML-DSA-87 webhook (`:8443`) + peer (`:8444`) chains with K8s ≤ 1.37 webhook-only ECDSA P-521 override and cert-manager < v1.22 peer fallback (`PEER_TLS_REQUIRE_MLDASA87=false`); Go 1.27.5 CNSA 2.0 in-code enforcement on `:8444` (ML-KEM-1024/SecP384r1MLKEM1024 + ML-DSA-87 `VerifyConnection`); `internal/peer/tls_cnsa_test.go` + `test/e2e/pqc_tls_test.go` + hardened Helm invariants; kind K8s 1.38 E2E workflow with cert-manager `MLDSAPrivateKeys` gates; Step 4 documentation & upgrade notes ([`PLAN-PQC-PKI-MIGRATION.md`](./PLAN-PQC-PKI-MIGRATION.md)) | **Independently reviewed — signed off 1.0/6.0 (2026-12-30, zero required changes)** | independent reviewer (`REVIEWER-W4.md` §3) | `0c2f9d4`, `d7df8d4`, `7679eaf`, `8247dcd`, `cd224d9`, `001c8ae` |
| **LLM Reviewer Hardening Wave** | Prompt-provenance trust levels + fail-closed reviewer escalation (ADR 0016); shared strict-JSON parser (`internal/jsonstrict`) at attest/JCS/MCP/decision boundaries; reviewer prompt rewrite (five evidence categories, ten injection-resistance rules, `<captured_user_prompt>` provenance line); server-derived per-permission item assessments + bounded deterministic aggregation (`BuildExpectedItems`/`AggregateDecision`/`MaxAssessedItems=128`); PromptStore purge-then-fail capacity; human-escalation availability guards (startup + runtime); per-harness prompt-capture hardening incl. OpenCode assistant-output fallback removal; privacy regression suite (PLAN §5.8 WP8) | **Completed & Approved (sign-off 1.0/6.0, round 2, `693f747`, 2027-01-02)** | orchestrator plan (Stages A–F) | `2ca9d08`, `355d67d`, `5407b7f`, `22ff4f9`, `71bbc72`, `d19365d`, `883c02c`, `8e132cf`, `5ee6707`, `8be73ff`, `46491f6`, `ba03d04`, `184e335`, `53f60b6`, `8106139`, `d47d24d`, `ce6a4fd`, `2e169d4`, `693f747` |
| **Post-Review Hardening Wave (Phases 1–5)** | **Phase 1:** `origin/main` merge & prompt-provenance ADR renumbering (`0014` → `0016`). **Phase 2 (ADR 0017):** mandatory 4-key LLM decision contract, orthogonal `task_support`/`policy_risk`, closed `reason_code`, `NAR.Spec.Justification` quarantine. **Phase 3 (ADR 0018):** explicit `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`, deterministic `REQUIRE_HUMAN_*` gates, invisible-Unicode veto, honest review-card provenance, HTTPS-by-default LLM/posture-file/version-logging hardening. **Phase 4:** Linux oversize hook test fix, locked `@`-keyed per-turn isolation, stock OpenCode user-part filtering (12 + 15 = 27 hook suites). **Phase 5 (ADR 0019):** unify Pod admission strict JSON onto `internal/jsonstrict` (`PreserveNumbers: true`), idempotent `AggregateDecisionWithPolicy` re-aggregation fix, Active-Active E2E fixes + ADR 0018 E2E coverage, `test/llmeval` Pod-target + `di-09`/`di-10` + offline `TestAdversarialDatasetIntegrity` updates, and final doc sync | **Phases 1–4 committed; Phase 5 implemented & verified (pending review/commit)** | Phase 1–4 review; Phase 5 pending review | `f26503c`, `bf0db15`, `40f92ae`, `65d0530`, Phase 5 (pending commit) |

---

## 2. Local Git Commit Ledger (`main`, not pushed)

| Short SHA | Commit Subject | Owning Worker | Review Status |
| :--- | :--- | :--- | :--- |
| `a7bbc36` | `Initial commit` | repo bootstrap | — |
| `7ce4a34` | `build(mise): pin Go 1.27, CI, SBOM, signing, and E2E toolchain in mise.toml` | `mise-tooling` | **Approved** (`reviewer-foundation`, `#9`) |
| `65f1029` | `feat(deploy,ci): add HA manifests, VAP CEL guard, multi-harness hooks, Dockerfile, and CI/release workflows` | `manifests-ci` | **Approved** (`reviewer-foundation`, `#17`) |
| `475f85e` | `feat(foundation): add PLAN.md, Go 1.27 module lock, slog redaction, config, and NetworkAccessRequest CRD` | `foundation` | **Approved** (`reviewer-foundation`, `#19`) |
| `029d633` | `feat(identity,peer): implement TokenReview pod-id binding, hook attestation, and peer RAM lookup` | `identity-peer` | **Approved** (`reviewer-sec`, `#38`) |
| `4682fd4` | `docs(plan): initialize PLAN-PROGRESS.md and PLAN-COMMENTS.md` | `plan-docs` | Docs |
| `3ae36ce` | `wip(admission) [UNREVIEWED]: Pod mutating webhook, strict JSON anti-smuggling, and VAP CEL tests` | `admission` | **Approved** (`reviewer-sec`, `#47` — zero further edits required) |
| `5ac1136` | `wip(policy,validation) [UNREVIEWED]: multi-backend policy renderers and 5-stage validator` | `policy-validation` | **Approved** (`reviewer-core`, `#48` — zero further edits required) |
| `5c8837c` | `wip(review) [UNREVIEWED]: LLM reviewer, signed HTML review card, and 6 notification channels` | `review-engine` | **Approved** (`reviewer-core`, `#48` — 100% of `#37` fixes verified) |
| `e133fb6` | `docs(plan,reviews): update plan progress/comments and add per-reviewer criteria and findings docs` | `plan-docs` | Docs |
| `61acf5a` | `feat(mcpserver): implement stateless Streamable-HTTP MCP server and lifecycle HTTP endpoints` | `mcp-server` | **Approved** (`reviewer-w3a`, `#58`/`#62`) |
| `beff99d` | `feat(controller): implement NetworkAccessRequest reconciler, lifecycle revoker, and orphan sweeper` | `controller` | **Approved** (`reviewer-w3a`, `#60`/`#62`) |
| `c64e1c2` | `feat(cmd): wire KariNoKagi active-active HA controller entrypoint and HTTP/webhook servers` | `app-cmd` | **Approved** (`reviewer-final`, `#71`/`#76`) |
| `864f2e3` | `test(e2e): add active-active multi-replica, hook, and kind Kubernetes E2E test suites` | `e2e-suite` | **Approved** (`reviewer-final`, `#74`/`#76`) |
| `726914b` | `chore(deps): run go mod tidy to promote direct imports in go.mod` | `plan-docs` | **Approved** (`reviewer-w4`, `#83`/`#94`) |
| `45b9c74` | `docs(agents): relocate plan/review docs to .agents/docs and add ADRs` | `plan-docs` | **Approved** (`reviewer-w4`, `#83`/`#94`) |
| `1aac0e0` | `docs(readme): add user-facing overview, Helm OCI installation guide, and attributions` | `user-readme` | **Approved** (`reviewer-w4`, `#87`/`#94`) |
| `96bebce` | `feat(helm,ci): migrate Kustomize manifests to bjw-s-labs common OCI Helm chart` | `helm-chart` | **Approved** (`reviewer-w4`, `#92`/`#94`) |
| `17cbac9` | `docs(agents): record Wave 4 Helm/README commits and add REVIEWER-W4.md` | `coordinator` | Docs |
| `0c2f9d4` | `docs(adr): add ADR 0013 post-quantum split PKI with ML-DSA-87 K8s 1.38 baseline` | `impl-pqc` | **Approved — signed off 1.0/6.0 (2026-12-30, zero required changes)** |
| `d7df8d4` | `feat(helm): split PQC PKI into isolated ML-DSA-87 webhook and peer chains` | `impl-pqc` | **Approved — signed off 1.0/6.0 (2026-12-30, zero required changes)** |
| `7679eaf` | `feat(peer,cmd): enforce CNSA 2.0 ML-DSA-87 peer TLS with Go 1.27.5 baseline` | `impl-pqc` | **Approved — signed off 1.0/6.0 (2026-12-30, zero required changes)** |
| `8247dcd` | `test(e2e,ci): exercise ML-DSA-87 PQC PKI in e2e and kind K8s 1.38 workflow` | `impl-pqc` | **Approved — signed off 1.0/6.0 (2026-12-30, zero required changes)** |
| `cd224d9` | `docs(pqc): Step 4 documentation & upgrade notes (README PQC baseline, PLAN-PQC-PKI-MIGRATION.md, deep-guide/ADR-index updates)` | `impl-docs` | **Approved — signed off 1.0/6.0 (2026-12-30, zero required changes)** |
| `001c8ae` | `docs(pqc): apply review follow-ups (Go 1.27.5 references, ledger SHA, harness comment)` | `fix-review` | **Approved — signed off 1.0/6.0 (2026-12-30, zero required changes)** |
| `d8ae152` (+ fix `6537dfe`) | `ci(workflows): unify build abstraction & release-published signing per ADR 0014 (build.yaml new, release.yaml rewritten, ci.yaml workflow_call, actionlint gate, docs)` | `implementer` (ADR 0014) | **Approved — review signed off 1.0/6.0 (2026-12-30, round 2, zero required changes) + security audit CLEAN (F-1/I-4 fixed in `6537dfe`)** |
| `d236417` | `ci(workflows): push OCI artifacts under build tags in direct mode, fork-gated (ADR 0015)` | `implementer2` (ADR 0015) | **Approved — review signed off 1.0/6.0 (2027-01-01, zero required changes) + security audit CLEAN (no fixes required)** |
| `2ca9d08` | `docs(adr): add ADR 0014 prompt-provenance trust levels and fail-closed reviewer escalation` | plan-docs (renumbered to ADR 0016) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `355d67d` | `test: add Stage B behavioral tests for attestation envelope, prompt store, and reviewer prompts` | impl-p12 predecessor (Stage B) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `5407b7f` | `test: add hardening-tagged contract tests for prompt trust and item-level assessments` | impl-p12 predecessor (Stage B) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `22ff4f9` | `test(hooks): add Stage B prompt-capture, staging-bound, and per-turn tests` | impl-p12 predecessor (Stage B) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `71bbc72` | `test(llm): add Stage C adversarial cases and opt-in pinned-model evaluation harness` | impl-p12 predecessor (Stage C) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `d19365d` | `feat(security): strict duplicate-free, case-exact JSON parsing at attest and decision boundaries` | impl (WP3) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `883c02c` | `feat(attest): fail PromptStore insertion on capacity instead of evicting live prompts` | impl (WP6) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `8e132cf` | `feat(config): require functioning human notifier for REVIEW_MODE=llm escalation` | impl (WP5) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `5ee6707` | `feat(identity): explicit prompt trust levels with fail-closed unverified provenance` | impl (WP1) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `8be73ff` | `feat(llm): rewrite reviewer evidence framing and add per-permission assessment schema` | impl (WP2/WP4) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `46491f6` | `feat(mcpserver): enforce item-level completeness and trust routing in LLM decisions` | impl (WP4 server side) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `ba03d04` | `feat(hooks): harden per-harness prompt capture and local staging bounds` | impl (WP7) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `184e335` | `test(security): privacy regression assertions for reviewer hardening` | impl (WP8 privacy) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `53f60b6` | `docs: document reviewer hardening trust model and update security architecture docs` | impl (Stage F docs) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `8106139` | `fix(llm): withhold decision justification containing verbatim captured-prompt content` | impl (review follow-up) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `d47d24d` | `docs: record justification echo mitigation and update ADR index range` | impl (Stage F docs) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `ce6a4fd` | `fix(mcpserver): normalize trust check in routePromptTrustAllow via EffectivePromptTrust` | impl (review follow-up) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `2e169d4` | `docs: complete hardening wave ledger, gate records, and hook suite counts` | impl (Stage F docs) | Hardening wave — branch `dsh-6cc7f539-6a10` |
| `693f747` | `docs: record final review sign-off 1.0 in progress ledger` | impl (Stage F sign-off) | **Approved** (sign-off 1.0/6.0, round 2) |
| `f26503c` | `chore: merge origin/main and renumber prompt-provenance ADR 0014 -> ADR 0016` | Phase 1 (post-review hardening) | **Committed** |
| `bf0db15` | `feat(llm,mcpserver): enforce mandatory items, orthogonal risk/support, closed reason_code & justification quarantine (ADR 0017)` | Phase 2 (post-review hardening) | **Committed** |
| `40f92ae` | `feat(security): add prompt-trust policy, REQUIRE_HUMAN gates, invisible-prompt veto, honest card provenance & HTTPS defaults (ADR 0018)` | Phase 3 (post-review hardening) | **Committed** |
| `65d0530` | `fix(hooks): fix Linux oversize test, add locked @-keyed turn isolation & stock OpenCode user-part filtering` | Phase 4 (post-review hardening) | **Committed** |
| *(pending commit)* | `refactor(admission,jsonstrict,e2e,llmeval,docs): unify admission strict JSON on jsonstrict (ADR 0019), fix LLM escalation re-aggregation idempotency, expand E2E & llmeval coverage` | Phase 5 (post-review hardening) | **Pending Review** |

---

## 3. Phased Roadmap Status (`PLAN.md` §12)

| Phase | `PLAN.md` §12 Deliverable | Status | Owner(s) | Reviewer Sign-Off | Commit SHA(s) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 1** | Module bootstrap (Go 1.27), `mise.toml`, `slog` JSON redaction, env + `pflag` config, `api/v1alpha1` NAR CRD | **Completed** | `mise-tooling`, `foundation`, `plan-docs` | `reviewer-foundation` (`#9`, `#19`), `reviewer-w4` (`#83`) | `7ce4a34`, `475f85e`, `726914b` |
| **Phase 2** | 4-layer admission (`/mutate-pod` + VAP CEL tests) & caller identity / out-of-band attestation / `:8444` peer RAM | **Completed** | `admission`, `identity-peer` | `reviewer-sec` (`#38`, `#47`) | `029d633`, `3ae36ce` |
| **Phase 3** | 3 policy backends (`kubernetes`, `cilium`, `kube-network-policies`) & 5-stage deterministic pre-review validator | **Completed** | `policy-validation` | `reviewer-core` (`#48`) | `5ac1136` |
| **Phase 4** | Leader-elected NAR reconciler, TTL/turn/session/pod-delete revocation, `REVIEW_TIMEOUT`, `AUDIT_RETENTION` GC, orphan sweeper | **Completed** | `controller` | `reviewer-w3a` (`#60`/`#62`) | `beff99d` |
| **Phase 5** | LLM auto-reviewer (Chat Completions & Responses API), signed HTML review card + callbacks, 6 notification providers | **Completed** | `review-engine` | `reviewer-core` (`#48`) | `5c8837c` |
| **Phase 6** | Stateless Streamable-HTTP MCP server (5 tools + dynamic `MAX_GRANT_TTL` schema), multi-replica watch wakeup, & 6 harness hooks | **Completed** | `manifests-ci` (hooks), `mcp-server` | `reviewer-foundation` (`#17`), `reviewer-w3a` (`#58`/`#62`) | `65f1029`, `61acf5a` |
| **Phase 7** | HA OCI Helm chart (`deploy/helm/`), rootless digest-pinned `Dockerfile`, SHA-pinned CI/CD + keyless `cosign` OCI signing, `cmd/karinokagi`, `README.md`, ADRs, full Unit + E2E verification | **Completed** | `manifests-ci`, `app-cmd`, `e2e-suite`, `helm-chart`, `user-readme`, `plan-docs` | `reviewer-foundation` (`#17`), `reviewer-final` (`#76`), `reviewer-w4` (`#94`) | `65f1029`, `c64e1c2`, `864f2e3`, `45b9c74`, `1aac0e0`, `96bebce` |

---

## 4. Detailed Subsystem Tracker (`PLAN.md` §§1–11 + Wave 4)

### 4.1 Toolchain, Module Lock, Logging & Configuration (`PLAN.md` §§1.2, 9, 10.2)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `mise` toolchain & tasks (`go 1.27.5`, `golangci-lint 2.16.0`, `govulncheck v1.11.0`, `kind v0.33.0`, `kubectl v1.38.0`, `shellcheck 0.12.0`, `syft 1.58.0`, `cosign v3.1.7`, `helm 4.3.3`; `[tasks.helm-prepare]` + `[tasks.helm-lint]`) | `mise.toml` | **Completed** | `mise-tooling`, `helm-chart` | `reviewer-foundation` (`#9`), `reviewer-w4` (`#92`) | All 9 tools & tasks verified; `7ce4a34`, `96bebce` |
| Go 1.27 module & 8 approved dependency families (`k8s.io v0.37.4`, `controller-runtime v0.25.3`, `cilium v1.20.6`, `network-policy-api v0.3.1`, `go-sdk v1.9.1`, `coder/websocket v1.8.17`, `caarlos0/env/v11`, `pflag`) | `go.mod`, `go.sum`, `internal/tools/deps.go` | **Completed** | `foundation`, `plan-docs` | `reviewer-foundation` (`#19`), `reviewer-w4` (`#83`) | `verify` & `go mod tidy -diff` clean; `475f85e`, `726914b` |
| Structured JSON `slog` + closure-backed `Secret` + map/`http.Header` scrubbing | `internal/logging/**` | **Completed** | `foundation` | `reviewer-foundation` (`#19`) | `-race -shuffle=on` PASS; `475f85e` |
| Env-first + `pflag` config, domain migration helpers, fail-closed `Validate()`, `IsCIDRBlocked()` | `internal/config/**` | **Completed** | `foundation` | `reviewer-foundation` (`#19`) | `-race -shuffle=on` PASS; `475f85e` |

### 4.2 4-Layer Admission Security Hardening (`PLAN.md` §§3.1–3.4, 11.2)

| Layer / Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Layer 1: `MutatingWebhookConfiguration` & cluster-wide VAP CEL (incl. `pods/status` & `pods/ephemeralcontainers`) | `deploy/helm/templates/{mutatingwebhook,validatingadmissionpolicy}.yaml` | **Completed** | `manifests-ci` → `helm-chart` | `reviewer-foundation` (`#17`), `reviewer-w4` (`#92`) | Rendered & CEL-verified via `helm template`; `65f1029`, `96bebce` |
| Layers 1 & 4: `/mutate-pod` (`PodMutator`, `NewHTTPHandler`), strict JSON anti-smuggling (`strict_json.go`), UUIDv4 `pod-id`, mount/device collision fail-close, split-trust mounts, real K8s CEL + Helm rendering tests | `internal/admission/**` | **Completed** | `admission`, `helm-chart` (test migration) | `reviewer-sec` (`#47`), `reviewer-w4` (`#92`) | `-race -shuffle=on` PASS; `3ae36ce`, `96bebce` |
| Layer 2: namespace gate & `AUTHORIZED_SUBJECTS` allowlist | VAP, `internal/config`, `internal/identity` | **Completed** | `manifests-ci`, `foundation`, `identity-peer`, `helm-chart` | Approved (`#17`, `#19`, `#38`, `#92`) | `65f1029`, `475f85e`, `029d633`, `96bebce` |
| Layer 3: server-side `TokenReview` UID→`pod-id` binding (cached + direct `APIReader` fallback) | `internal/identity/identity.go` | **Completed** | `identity-peer` | `reviewer-sec` (`#38`) | `-race -shuffle=on` PASS (82.1%); `029d633` |

### 4.3 Caller Identity, Attestation & Active-Active `:8444` Peer RAM (`PLAN.md` §§2.2, 4, 11.3)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| RFC 8785 JCS canonicalizer (unpaired-surrogate rejection), 5-tool normalizer, single-use `MemoryStore` + non-destructive `HashInspector`, RAM-only `PromptStore` | `internal/attest/**` | **Completed** | `identity-peer` | `reviewer-sec` (`#38`) | `-race -shuffle=on` PASS (82.8%); `029d633` |
| `EndpointSlice` discovery (SSRF-filtered), TLS 1.3 `CertReloader` (DNS-SAN-only + CA hot rotation), peer `TokenReview` cache, `:8444` server/client (`inspect-hash`, `pop-attestation`, `prompt`) | `internal/peer/**` | **Completed** | `identity-peer` | `reviewer-sec` (`#38`) | `-race -shuffle=on` PASS (73.9%); `029d633` |
| `VerifiedCaller`, `Resolver`, `OutOfBandHookAttestor` (`POST /api/v1/attest` + 2-phase `ResolveMCPCall`) | `internal/identity/**` | **Completed** | `identity-peer` | `reviewer-sec` (`#38`) | `-race -shuffle=on` PASS (82.1%); `029d633` |

### 4.4 NetworkPolicy Backends & 5-Stage Deterministic Validator (`PLAN.md` §§6, 11.4)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 3 backends (`NetworkPolicy`, `CiliumNetworkPolicy` + `k8s:`-scoped selectors + `rules.dns` + `Sanitize()`, `ClusterNetworkPolicy` `v1beta1`/`v1alpha2`), `hardenedNamespaceSelector`, `ValidateLabelSelector`, dedup, 64-bit `PolicyName` | `internal/policy/**` | **Completed** | `policy-validation` | `reviewer-core` (`#48`) | `-race -shuffle=on` PASS (88.7%); `5ac1136` |
| 5-stage validator (exact Stage 1 FQDN message, Stage 2 syntax + set-duplicate rejection, Stage 3 CIDR + bidirectional glob FQDN blocklist, Stage 4 live pod check, Stage 5 `Render` + `DryRunAll`) | `internal/validation/**` | **Completed** | `policy-validation` | `reviewer-core` (`#48`) | `-race -shuffle=on` PASS (94.3%); `5ac1136` |

### 4.5 `NetworkAccessRequest` CRD & Lifecycle Reconciler (`PLAN.md` §§7, 11.6)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| NAR Go API, `DeepCopy`, namespaced CRD YAML (7 printer columns, zero `userPrompt`, zero aggregation labels, CEL rule) | `api/v1alpha1/**`, `deploy/helm/crds/karinokagi.jjgadgets.tech_networkaccessrequests.yaml` | **Completed** | `foundation`, `helm-chart` | `reviewer-foundation` (`#19`), `reviewer-w4` (`#92`) | `-race -shuffle=on` PASS; `475f85e`, `96bebce` |
| Leader-elected `NARReconciler`, `LifecycleManager`, `Sweeper` (confirmed `NotFound` deletion gating, `PodRunning`+`enrolled`+`pod-id` binding, post-`NotifyAll` conflict retry, token error scrubbing, `LEGACY_DOMAIN_PREFIXES` orphan sweep) | `internal/controller/**` | **Completed** | `controller` | `reviewer-w3a` (`#60`/`#62`) | `-race -shuffle=on` PASS (74.9%); `beff99d` |

### 4.6 Review Subsystems: LLM, Human Card & 6 Notification Channels (`PLAN.md` §§8, 11.5)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| LLM auto-reviewer (`chat_completions` + `responses`, Unicode `Cf` & delimiter isolation, static parse errors, `content_filter` fail-close, redirect blocking) | `internal/review/llm/**` | **Completed** | `review-engine` | `reviewer-core` (`#48`) | `-race -shuffle=on` PASS (81.3%); `5c8837c` |
| Human review coordinator (256-bit constant-time token-first check, optimistic concurrency, TTL clamp, preset/custom deny) & 2-form strict-CSP HTML card + `/decide` | `internal/review/human/**` | **Completed** | `review-engine` | `reviewer-core` (`#48`) | `-race -shuffle=on` PASS (76.2%); `5c8837c` |
| 6 notifiers (`webhook`, `ntfy`, `matrix` `/sync`, `discord` Gateway WS + Select/Modal, `telegram` `getUpdates` + `ForceReply`, `pushover`) + `Dispatcher` | `internal/review/notifier/**` | **Completed** | `review-engine` | `reviewer-core` (`#48`) | `-race -shuffle=on` PASS (72.8%); `5c8837c` |

### 4.7 MCP Server, Lifecycle HTTP Endpoints, Harness Hooks & Entrypoint (`PLAN.md` §§4.2, 5, 10.1, 11.6)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 6 reference harness hooks + shared `karinokagi-hook.sh` + 12-suite test harness | `deploy/hooks/**` | **Completed** | `manifests-ci` | `reviewer-foundation` (`#17`) | `shellcheck` 0 + 12/12 PASS; `65f1029` |
| Stateless Streamable-HTTP MCP server (5 unprefixed tools, dynamic schema, strict JSON anti-smuggling, race-free RAM prompt staging, `sync.Once` cleanup, strict `caller.PodUID` scoping) & `/api/v1/lifecycle/{turn-end,session-end}` | `internal/mcpserver/**` | **Completed** | `mcp-server` | `reviewer-w3a` (`#58`/`#62`) | `-race -shuffle=on` PASS (83.9%); `61acf5a` |
| Active-Active HA controller entrypoint (`NewScheme`, `WireManager`, cancellable `BaseContext` SSE shutdown, `:8080` `/readyz`, independent observer timeouts, `PEER_TOKEN_PATH` check, structured JSON fatal logs) | `cmd/karinokagi/**`, `.gitignore` | **Completed** | `app-cmd` | `reviewer-final` (`#71`/`#76`) | `-race -shuffle=on` PASS (74.4%), `mise run build` PASS; `c64e1c2` |

### 4.8 Deployment, Packaging, Docs & CI/CD (`PLAN.md` §§10.1, 10.3 + Wave 4)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Rootless digest-pinned `Dockerfile` (`golang:1.27-bookworm` → `distroless/static-debian12:nonroot`, `65532:65532`) | `Dockerfile` | **Completed** | `manifests-ci` | `reviewer-foundation` (`#17`) | Digests verified live; `65f1029` |
| OCI Helm chart on `bjw-s-labs/common` `5.5.2` + `$ref` schema composition (`values.karinokagi.schema.json` + `build-schema.sh`) + Kustomize removal + SHA-pinned CI/OCI `cosign` release | `deploy/helm/**`, `mise.toml`, `.github/workflows/**` | **Completed** | `helm-chart` | `reviewer-w4` (`#92`/`#94`) | `mise run helm-lint` PASS; `96bebce` |
| User-facing `README.md` (Japanese **仮の鍵** explainer, overview, prerequisites, Helm OCI + `cosign` install guide, attributions) | `README.md` | **Completed** | `user-readme` | `reviewer-w4` (`#87`/`#94`) | Examples pass `helm template`; `1aac0e0` |
| Internal plan/reviewer docs & ADRs `0001`–`0007` | `.agents/docs/**`, `.agents/docs/adr/0001–0007` | **Completed** | `plan-docs`, `coordinator` | `reviewer-w4` (`#83`/`#94`) | `45b9c74`, `17cbac9` |
| Root `AGENTS.md`, deep agent guides (`ARCHITECTURE-AND-FLOWS.md`, `SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md`, `DEVELOPMENT-AND-TESTING-GUIDE.md`) & ADRs `0008`–`0012` | `AGENTS.md`, `.agents/docs/**`, `.agents/docs/adr/0008–0012` | **Pending Review** | `agent-docs` | `reviewer-w5` | pending review |

---

## 5. Final Repository-Wide Verification Gate Results (`#94`, `HEAD = 96bebce`)

| Gate Command | Status | Verified Result |
| :--- | :--- | :--- |
| `mise run verify` + `mise exec -- go mod tidy -diff` | **PASS** | `all modules verified`, zero diff |
| `mise run helm-lint` | **PASS** | `shellcheck`, `helm dependency build`, `build-schema.sh`, `helm lint --strict` (0 errors/warnings), `helm template` |
| `mise run test` (`go test -race -shuffle=on ./...`) | **PASS** | All 15 Go packages green (`26.76s`), including `TestHelmChartRenderingAndSecurityInvariants` & VAP CEL tests |
| `mise run lint` + `golangci-lint run --build-tags=e2e ./test/e2e/...` | **PASS** | `0 issues` across main and `e2e` build tags |
| `mise run vulncheck` (`govulncheck ./...`) | **PASS** | `No vulnerabilities found.` |
| `mise run test-hooks` | **PASS** | `shellcheck` 0 warnings + 12/12 multi-harness hook tests PASS |
| `mise run build` | **PASS** | Static `bin/karinokagi` built cleanly (`./bin/karinokagi --help` exit `0`; `/bin/` ignored; `git status -s` clean) |
| `mise run e2e` (`-tags=e2e -race -shuffle=on`) | **PASS** | All 5 active-active/hook/guardrail/Discord/LLM E2E suites PASS (`51.625s`); `TestKindClusterE2E` skips cleanly under nested VM cgroup2 (fails hard if `KIND_E2E=1`); `docker ps -a` empty |

---

## 6. LLM Reviewer Hardening Wave Verification Gate Results (branch `dsh-6cc7f539-6a10`, base `ba03d04`)

Gates run with `GOPATH=$PWD/.gopath GOCACHE=$PWD/.gocache GOLANGCI_LINT_CACHE=$PWD/.golangci-cache CGO_ENABLED=1` (mise-managed Go 1.27.5; `mise WARN` tracking lines ignored per environment note):

| Gate Command | Status | Verified Result |
| :--- | :--- | :--- |
| `go build ./...` + `go vet` (changed packages) | **PASS** | clean (pre-test baseline and post-change) |
| `go test -race -shuffle=on -count=1 ./...` (full suite) | **PASS** | all 16 packages green, INCLUDING the new privacy regression suites (`internal/mcpserver/privacy_regression_test.go`, `internal/review/llm/privacy_regression_test.go`, `internal/review/notifier/privacy_regression_test.go`, `internal/identity/privacy_ingress_bound_test.go`) |
| `golangci-lint run ./...` (changed packages) | **PASS** | 0 issues |
| `gofmt -l` (changed files) | **PASS** | clean (note: committed `internal/review/notifier/discord.go`/`matrix.go` carry pre-existing gofmt alignment deviations under Go 1.27.5 — untouched by this wave per scope) |
| Privacy-suite marker-leak self-checks | **PASS** | each suite's sink assertions were verified to FAIL by temporarily injecting a marker leak into production code (slog attr, webhook payload, LLM error body, attest rejection message), then reverted — detection proven, tree restored |
| Hook suites (`deploy/hooks/test_hooks.sh` + `test_hooks_part2.sh`) | **PASS** | Hooks WERE modified in this wave (`22ff4f9` Stage B test additions, `ba03d04` prompt-capture hardening): 25/25 suites (12 original + 13 part-2) PASS under bash 5.3 with GNU coreutils (`gnubin`) first on PATH on macOS — independently re-verified during review |
| `go mod verify` + `go mod tidy -diff` | **PASS** | `all modules verified`, zero diff |
| `govulncheck ./...` | **PASS** | No vulnerabilities found |
| `mise run helm-lint` | **PASS** | `helm lint --strict` 0 errors/warnings |
| `mise run build` | **PASS** | Static `bin/karinokagi` built cleanly |
| E2E (`go test -tags=e2e`) / kind E2E | environment limitation (not run) | no E2E files changed in this wave; kind gate requires a cluster environment unavailable in this workspace |
| Pinned-model LLM evaluation harness | environment limitation (not run) | opt-in harness (`71bbc72`) requires a pinned external model endpoint/API key unavailable in this workspace |

Stage F deliverables (this wave): privacy regression tests (`184e335`) + documentation/ADR-maintenance updates incl. WP8 re-verification results in `REVIEWER-CORE.md` §3.4 (`53f60b6`, `d47d24d`), plus the review follow-up justification-echo mitigation (`8106139`) and trust-check normalization (`ce6a4fd`). Implementation is complete and independently reviewed — final sign-off 1.0/6.0 in review round 2 (HEAD `2e169d4`, 2027-01-02); this sign-off entry itself lands in the next commit.

---

## 7. Phases 1–5 Hardening Wave Verification Gate Results (2027-01-02, Phase 5 working tree on `65d0530`)

All gates executed via `mise` (`go 1.27.5`, `golangci-lint 2.16.0`, `govulncheck v1.11.0`, `helm 4.3.3`, `shellcheck 0.12.0`):

| Gate Command | Status | Verified Result |
| :--- | :--- | :--- |
| `mise run verify && mise exec -- go mod tidy -diff` | **PASS** | `all modules verified`, zero diff (`go.mod` / `go.sum` untouched) |
| `mise run helm-lint` | **PASS** | `shellcheck build-schema.sh`, `helm dependency build deploy/helm` (`common:5.5.2`), `build-schema.sh`, `helm lint --strict deploy/helm` (`1 chart(s) linted, 0 chart(s) failed`), `helm template` clean |
| `mise run test` (`CGO_ENABLED=1 go test -race -shuffle=on ./...`) | **PASS** | All 16 Go packages green (`43.23s`), including `internal/jsonstrict`, `internal/admission` (unified on `jsonstrict` with `PreserveNumbers: true` + anti-smuggling + non-reflection checks), `internal/review/llm` (including `TestPhase3AggregateDecisionWithPolicyIdempotent`), `internal/mcpserver`, and `TestHelmChartRenderingAndSecurityInvariants` |
| `mise run lint` + `--build-tags=e2e ./test/e2e/...` + `--build-tags=llmeval ./test/llmeval/...` | **PASS** | `go vet ./...` clean; `0 issues.` across default, `e2e`, and `llmeval` build tags |
| `mise run vulncheck` (`govulncheck ./...`) | **PASS** | `No vulnerabilities found.` |
| `mise run test-hooks` | **PASS** | `shellcheck` 0 warnings + all 27 hook suites PASS (12 Part-1 suites + 15 Part-2 suites incl. H4a Linux oversize, H4b locked `@`-keyed turn isolation, H4c stock OpenCode user-part filtering) |
| `mise run build` | **PASS** | Static `CGO_ENABLED=0` binary `bin/karinokagi` built cleanly (`23.50s`) |
| `mise run e2e` (`CGO_ENABLED=1 go test -tags=e2e -race -shuffle=on -count=1 -timeout=20m -v ./test/e2e/...`) | **PASS** | All Active-Active multi-replica + PQC TLS + hook + guardrail + Discord + ADR 0018 (`TestE2E_DeterministicHumanGatesAndPromptTrustPolicy_Cilium`, both subtests) E2E suites PASS (`52.444s`); `TestKindClusterE2E` (`signal: killed` under nested VM cgroup) and `TestKindProductionClusterE2E` (opt-in `KIND_PROD_E2E=1`) skip cleanly |
| `CGO_ENABLED=1 mise exec -- go test -tags=llmeval -race -shuffle=on -count=1 -v ./test/llmeval/...` | **PASS** | Offline zero-network `TestAdversarialDatasetIntegrity` (all 8 negative-guard subtests + 69-case dataset incl. `bn-05` Pod targets & `di-09`/`di-10` in-prompt injections) PASS (`1.180s`); opt-in `TestPinnedModelAdversarialEvaluation` skips cleanly without `KARINOKAGI_LLM_EVAL=1` |

