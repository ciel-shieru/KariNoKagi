package attest

// PromptTrust is the server-derived prompt-provenance trust level stamped on
// an attestation record (ADR 0014 §2; PLAN.md §3.1 item 5, §5.1 WP1). It is
// carried on Record and copied onto the resolved caller so every downstream
// consumer (reviewer prompt framing, server-side trust routing) can consume
// an explicit typed provenance state instead of an ambiguous string or a
// forgotten boolean.
//
// IMPOSSIBILITY BOUNDARY (PLAN.md §2.4; ADR 0014 §§1-2): Kubernetes
// TokenReview authenticates the CALLER — which Pod/ServiceAccount presented
// the projected JWT — never the prompt body. The hook credential, the staged
// prompt file and the POST /api/v1/attest submission all live inside the same
// untrusted agent container/UID, so a prompt-injected or fully compromised
// agent can read the credential and fabricate arbitrary user_prompt content.
// Captured prompt text is therefore evidence of a CLAIMED task, not
// authenticated human intent. Consequently NOTHING in the current topology may
// ever stamp PromptTrustVerified: there is no witness outside the agent
// boundary. A one-time nonce only prevents replay, not fabrication; a
// signature only proves key possession, not event authenticity, when the
// attacker can use the signing key; no field rename or mode bit applied
// inside the boundary changes this.
//
// PromptTrustVerified is RESERVED for a future trusted-witness architecture —
// a host-side harness integration, a separately trusted supervisor, or a
// control-plane gateway that receives the prompt BEFORE it enters the sandbox
// — whose assertion binds Pod UID, harness identity, session/turn/event ID,
// prompt digest, issue time, expiry and a single-use nonce, and which may be
// implemented only after proving the witness credential and event source are
// inaccessible to the agent. A hash alone is not authentication.
type PromptTrust string

const (
	// PromptTrustMissing means no user_prompt evidence was captured for the
	// attestation: the field was absent or explicitly empty. An explicitly
	// empty prompt carries no evidence and MUST stamp Missing rather than being
	// promoted to an ambiguous state. Server-side trust routing MUST NEVER
	// allow a Missing-provenance request (ADR 0014 §3).
	PromptTrustMissing PromptTrust = "missing"
	// PromptTrustUnverified means prompt bytes were captured in-agent by the
	// harness hook and stored verbatim as claimed-task evidence. The server
	// cannot distinguish them from agent-fabricated content. Under this state
	// an allow is permitted only if every expected permission item is
	// necessary_inference; explicit (prompt-citation) support is coerced to
	// uncertain (item-level rules land with Stage P10; ADR 0014 §3).
	PromptTrustUnverified PromptTrust = "unverified"
	// PromptTrustVerified is RESERVED for the future trusted-witness
	// architecture described above. No current-topology code path produces it;
	// popped records claiming it fail closed at resolution.
	PromptTrustVerified PromptTrust = "verified"
)
