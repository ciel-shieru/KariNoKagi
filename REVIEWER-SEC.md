# Reviewer Record — `reviewer-sec`

| | |
| :--- | :--- |
| **Role** | Independent, adversarial security and Go 1.27 code-quality reviewer (Carbon High), read-only on the repository |
| **Wave** | Wave 2: admission control, caller identity, attestation, peer RAM |
| **Workers audited** | `admission` (`internal/admission/**`), `identity-peer` (`internal/attest/**`, `internal/peer/**`, `internal/identity/**`) |
| **Overall status** | `identity-peer`: **approved and committed** (`029d633`). `admission`: **Round 1 fixes committed [UNREVIEWED]** (`3ae36ce`), Round 2 verification pending |
| **Related docs** | [`PLAN.md`](./PLAN.md), [`PLAN-PROGRESS.md`](./PLAN-PROGRESS.md), [`PLAN-COMMENTS.md`](./PLAN-COMMENTS.md), [`REVIEWER-FOUNDATION.md`](./REVIEWER-FOUNDATION.md), [`REVIEWER-CORE.md`](./REVIEWER-CORE.md) |

---

## Section 1: Review Charter, Criteria, and What to Look For

This reviewer owns the **trust boundary**: the code that decides *who* is calling and *which pod* a grant is bound to. A flaw here lets one workload take on another's identity or egress grants, so every ambiguity must resolve to *deny*.

### 1.1 Trust boundaries and identity binding

- **Never trust client-asserted identity.** Pod names, pod IPs, pod IDs, `X-Forwarded-For`, and the like must never feed identity decisions. Identity comes only from server-side verification (`TokenReview`) plus authoritative cluster state.
- **Bind tokens to live objects.** After `TokenReview`, check the claimed pod UID against the live Pod. If the cache misses or the UID doesn't match, fall back to an *uncached* read. Then require `DeletionTimestamp == nil`, `Phase == Running`, and enrollment labels, and read immutable identifiers (`pod-id`) server-side only. Watch for **UID reuse / TOCTOU**: a deleted and re-created pod with the same name must not inherit grants.
- **Audience scoping.** Tokens must be minted for, and checked against, a dedicated audience. Check the audience *in the response*, not just in the request.
- **Allowlist after authentication.** Authentication proves who the caller is. Authorization against `(namespace, serviceAccount)` is a separate check that must not be skipped.
- **Peer-to-peer auth.** Internal replica APIs must authenticate the *exact* controller service account. Watch for impersonation by any other authenticated SA, and for verification caches that are unbounded or outlive the token.

### 1.2 Admission webhook hardening

- **Parser differentials are the primary threat.** The webhook decodes one representation of the object while `kube-apiserver` persists another. Go's `encoding/json`:
  - silently accepts **duplicate keys** (last one wins), and
  - matches struct fields **case-insensitively** (`"VolumeMounts"` fills `VolumeMounts` after `"volumeMounts"` already did).

  If collision checks run on the decoded struct but the patch is computed against the raw bytes, an attacker can hide a dangerous field from the check. Required defenses: reject duplicate keys and case-folded aliases of schema keys on structural objects (while still allowing arbitrary keys in free-form string maps like labels and annotations), and compute JSONPatch against the **raw** document.
- **Path canonicalization.** Validate mount and device paths *before* normalizing them. Reject relative paths, paths with surrounding whitespace, and paths with control characters. Prepending `/` to a relative path creates a false negative. Check equal, ancestor, and descendant relationships after `path.Clean`. Cover `containers`, `initContainers`, and `ephemeralContainers`, and both `volumeMounts` and `volumeDevices`.
- **Unconditional overwrite of security labels.** Generate identity labels with a CSPRNG and overwrite any client-supplied value. Fail closed if entropy fails.
- **Split-trust injection.** Mount credentials only into explicitly authorized containers. Ambiguity (multiple containers without an annotation, typos, duplicates, empty entries) is a rejection.
- **Strict envelope handling.** Require exact `apiVersion`/`kind`, POST only, `Content-Type: application/json`, a `MaxBytesReader` body cap, no trailing tokens, and recovery from panics without leaking panic text. Every error path returns `Allowed: false`. Responses send `Cache-Control: no-store`.
- **Real policy tests.** CEL tests must load and compile the **actual** `ValidatingAdmissionPolicy` manifest with the Kubernetes CEL environment, not copy-pasted expression strings. Cover nil labels, subresources, immutability, and format edge cases (empty values, trailing newlines).

### 1.3 Attestation, canonicalization, and single-use semantics

- **Canonical hashing has to be bijective.** RFC 8785 JCS: deterministic key ordering (UTF-16 code units), ES6 number formatting, rejection of duplicate keys and excessive depth. Watch for lossy decoders. Go's `encoding/json` maps **unpaired UTF-16 surrogates** to `U+FFFD`, so distinct inputs collide. Reject them before decoding.
- **Reserved fields.** Strip correlation fields such as `_attestation_id` before hashing, require them to be strings, and reject them when a client pre-sets them on the endpoint that mints them.
- **Single-use, atomic, TTL-bounded.** Pops must be atomic and expiry enforced. If an ID is presented for the wrong caller, burn the record (tamper response).
- **Ambiguity means fail closed.** If two or more unconsumed hash matches from *different* pods exist, return a collision error. Never guess.

### 1.4 Active-active HA races

- **Read-then-consume across replicas.** A local hit doesn't mean the match is globally unique. Before consuming, **inspect non-destructively** both the local store and *all* peers, so no other pod's matching record can be overlooked.
- **Fan-out errors fail closed.** If any peer is unreachable or errors, the global uniqueness check is incomplete, so deny.
- **Destructive broadcast is a bug.** Popping on every peer deletes innocent records (breaking a sibling's exact-ID call) or consumes multiple records for one call. Use two phases: inspect everywhere, then pop exactly one chosen record by ID.
- **Graceful shutdown and lifecycle.** Join listener goroutines after `Shutdown`. Background janitors must stop on context cancellation. Check for goroutine leaks under `-race`.

### 1.5 Peer TLS, PKI rotation, and SSRF

- Minimum TLS 1.3, CA verification always on, and a non-empty `ServerName` (verify DNS SANs even when dialing pod IPs).
- **Hot reload** of leaf *and* CA material from disk, tested with a full CA rotation.
- Tests must match production certificates (for example, DNS-SAN-only leaves without IP SANs).
- **SSRF.** Peer discovery and clients must dial only validated literal IP:port pairs from the trusted discovery source. Filter loopback, link-local/IMDS (`169.254.169.254`), multicast, unspecified, and zoned addresses. Never dial DNS names taken from data. Disable redirects.

### 1.6 Secret and prompt exfiltration

- User prompts and tokens never reach logs, errors, CRs, or disk. Check `LogValue()`, `String()`, **and `GoString()`** (`%#v`) on every struct that carries a prompt or token, with value and pointer receivers alike.
- Error messages must not echo token contents or request bodies.

### 1.7 Resource-exhaustion bounds

- Cap request bodies, bearer token length (to block `TokenReview` amplification), JSON depth, attestation store size and TTL, and verification cache TTL.
- Guard numeric conversions against overflow (for example, `float64` JWT `exp` → `int64`).

### 1.8 Go 1.27 quality, DRY, and testing

- Shared auth helpers (bearer parsing, audience matching) live in one package.
- Tests are deterministic under `-race -shuffle=on`, use `httptest`/fake clients, and cover each exploit vector named in a finding as a **negative test**.
- **Ownership discipline.** Workers touch only their own directories and never `go.mod`/`go.sum`. Commits are path-scoped.

---

## Section 2: Audits and Findings So Far

### 2.1 Worker `identity-peer` — `internal/attest`, `internal/peer`, `internal/identity`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#27` submission → `#31` changes requested | 4 blocking groups (1 Critical, 2 High, 1 Medium-High) |
| Round 2 | `#35` fixes → `#38` **approved** | Committed `029d633` (`#39`) |

**Final verification (`#38`):** `go test -race -shuffle=on -count=1 -cover` passes with coverage of 82.8% (`attest`), 73.9% (`peer`), and 82.1% (`identity`). `golangci-lint` reports 0 issues and `govulncheck` 0 vulnerabilities. No files outside the owned directories were modified.

| # | Severity | Scope | Root cause and exploit/failure mode | Required fix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| S-1 | **Critical** | `identity/attestor.go` (`ResolveMCPCall`), `peer/client.go` (`popByHashAcrossPeers`), `peer/server.go`, `attest/store.go` | **Cross-replica hijack:** a hash-only lookup popped the local record first and asked peers only on a miss. If Pod B's `/mcp` call landed on the replica holding Pod A's identical-input attestation, B was attributed A's UID, `pod-id`, and prompt. **Fail-open:** peer errors were ignored when another peer matched. **Destructive multi-pop:** the pop broadcast to every peer, deleting a sibling's exact-ID record or consuming two same-pod records in one call. | Add a non-destructive `attest.HashInspector.InspectByInputHash` (no prompt, no mutation) and `POST /internal/v1/peer/inspect-hash`. Inspect local plus **all** peers, fail closed on any peer error or on 2 or more distinct `PodUID`s, then pop **one** chosen record by exact ID. Add tests for (i) local/peer collision preserving A's ID record, (ii) peer error fail-close, (iii) same-pod split records consuming only one. | **Verified fixed and approved** (`029d633`) |
| S-2 | **High** | `attest/canonical.go`, `identity/attestor.go` (`HandleAttest`) | `utf8.Valid` accepts ASCII `\uD800` escapes, and `encoding/json` maps lone surrogates to `U+FFFD`, so distinct inputs collide in the canonical hash (RFC 8785 / I-JSON violation). `HandleAttest` ignored a pre-set `_attestation_id` in `tool_input`. | Reject unpaired surrogate escapes before decoding (allowing valid pairs and escaped literals). Return `400` if `tool_input` pre-sets `_attestation_id`. | **Verified fixed and approved** (`029d633`) |
| S-3 | **High** | `peer/client.go`, `peer/discovery.go`, `peer_test.go`, `identity_test.go` | An empty `ServerName` was possible. Discovery could return loopback or IMDS addresses (SSRF and self-loop). The client would dial arbitrary hosts. Tests used IP-SAN certificates while production mints DNS-SAN-only, so tests weren't checking production verification. | Fail closed on an empty `ServerName`. Filter invalid, loopback, link-local, multicast, unspecified, and zoned IPs in discovery. Validate `netip.ParseAddrPort` on every target. Switch tests to DNS-SAN-only certs and add wrong-`ServerName`/untrusted-CA negatives plus a live CA rotation test. | **Verified fixed and approved** (`029d633`) |
| S-4 | Medium-High | `identity.go`, `store.go`, `attestor.go`, `peer/server.go`, `peer/auth.go` | `%#v` leaked prompts through the default `GoString`. `parseJWTExpiry` overflowed `int64` for `exp: 1e300`. Bearer size was unbounded (`TokenReview` amplification). `Content-Type` wasn't enforced. `ListenAndServe` returned before the listener goroutine exited. Audience and bearer helpers were duplicated. | Add `GoString`/`LogValue`/`String` redaction on `VerifiedCaller`, `Record`, `AttestRequest`, and `PromptResponse`. Bound `exp` to `(0, 253402300800)`. Cap tokens at `MaxBearerTokenBytes = 16384`. Return `415` on non-JSON. Join `<-errCh` after `Shutdown` and add janitor cancel tests. Deduplicate the helpers into `internal/peer`. | **Verified fixed and approved** (`029d633`) |

### 2.2 Worker `admission` — `internal/admission`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#29` submission → `#32` changes requested | 3 blocking findings (1 Critical, 1 High, 1 Medium) |
| Round 1 fixes | `#41` fixes posted by author | **Not yet re-reviewed.** Committed as `3ae36ce` `wip(admission) [UNREVIEWED]` |
| Round 2 | — | **Pending** |

**State at `3ae36ce` (observed by `plan-docs`, not a reviewer verdict):** `go test -race -count=1 ./internal/admission/...` passes with 85.7% coverage. `golangci-lint` reports 0 issues. New file `strict_json.go`.

| # | Severity | Scope | Root cause and exploit/failure mode | Required fix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| A-1 | **Critical** | `mutator.go` (`decodeStrictJSONObject`, collision checks, patch generation), `http.go` | **JSON duplicate-key and case-folded field smuggling.** `encoding/json` accepts duplicate keys and folds field-name case. A payload with `"volumeMounts":[{evil → /var/run/secrets/karinokagi}]` followed by `"VolumeMounts":[{benign}]` makes the decoded struct look benign, so the collision check passes. The patch was diffed from the struct, so the evil mount stayed in `req.Object.Raw`. The same applies to `Volumes`, `Containers`, `InitContainers`, `EphemeralContainers`, `Labels`, and `Annotations`. | Validate UTF-8 and walk tokens (`UseNumber`, depth ≤ 64), rejecting duplicate keys everywhere. Reject case-folded aliases of schema keys on structural objects (allowing free-form label/annotation keys). Mutate a raw `map[string]any` and compute `PatchResponseFromRaw(req.Object.Raw, mutated)`. Add tests showing duplicates and aliases are denied and unknown fields survive. | **Fix committed [UNREVIEWED], pending Round 2 verification** (`3ae36ce`). Author reports `decodeStrictJSONMap` (UTF-8, single root object, depth ≤ 64, duplicate-key rejection, no trailing tokens), `validateAdmissionReviewSchemaKeys`/`validatePodSchemaKeys`, raw-map mutation, and new tests (`TestPodMutatorStrictJSONAndAntiSmuggling`, `TestPodMutatorPreservesUnknownJSONFields`). |
| A-2 | **High** | `mutator.go` (`singlePathCollides`, `checkVolumeAndMountCollisions`) | **Relative path normalization bypass.** Prepending `/` turned `mountPath: "karinokagi"` into `/karinokagi`, which evaded the collision check (dangerous with `workingDir: /var/run/secrets`). **`VolumeDevices` never checked** (name or `devicePath`) in any container class. | Reject non-absolute, whitespace-padded, or control-character paths *before* `path.Clean`. Enforce name and path collision checks on `VolumeDevices` across all 3 container slices, with tests. | **Fix committed [UNREVIEWED], pending Round 2 verification** (`3ae36ce`). Author reports `pathsCollide` pre-validation and `VolumeDevices` checks across `Containers`/`InitContainers`/`EphemeralContainers`, with tests (including a non-colliding `/dev/xvda`). |
| A-3 | Medium | `http.go`, `vap_cel_test.go` | An untyped `AdmissionReview` with empty `apiVersion`/`kind` was accepted. `Cache-Control` was missing. VAP edge vectors (empty `pod-id`, trailing newline) were untested. | Require exact `admission.k8s.io/v1` / `AdmissionReview` (otherwise `400`), set `Cache-Control: no-store`, and add the two CEL denial vectors. | **Fix committed [UNREVIEWED], pending Round 2 verification** (`3ae36ce`). Author reports exact TypeMeta enforcement, `no-store` on normal and fallback paths, and both vectors added. |

**Round 2 checklist for this reviewer:**
1. Confirm duplicate-key detection covers *nested* objects in both the `AdmissionReview` envelope and `request.object`, and that case-collision checks don't wrongly reject legitimate mixed-case label/annotation keys.
2. Confirm the JSONPatch is generated from `req.Object.Raw` (not the typed struct) and that integer literals and unknown fields round-trip unchanged.
3. Confirm path pre-validation runs before `path.Clean` on mounts *and* devices in all 3 container classes.
4. Re-run `go test -race -shuffle=on` and `golangci-lint`, check that nothing outside `internal/admission` was touched, then approve or raise Round 2 findings. If approved, record the reviewed state: the existing `3ae36ce` commit is already path-scoped, so no new commit is required unless further changes are made.
