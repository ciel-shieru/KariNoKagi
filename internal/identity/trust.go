package identity

import "karinokagi.jjgadgets.tech/internal/attest"

// PromptTrust is the prompt-provenance trust level carried on a resolved
// VerifiedCaller, copied verbatim from the consumed attestation record
// (ADR 0016 §2; PLAN.md §3.1 item 5, §5.1 WP1). The canonical definition
// lives in internal/attest next to attest.Record — the type cannot be
// declared here because internal/identity imports internal/attest — so this
// is a type ALIAS and the constants below are re-exports; identity.PromptTrust
// and attest.PromptTrust are the same type.
//
// IMPOSSIBILITY BOUNDARY (PLAN.md §2.4; ADR 0016 §§1-2): TokenReview
// authenticates the CALLER (which Pod/ServiceAccount), never the prompt body.
// The hook credential, the staged prompt file and the POST /api/v1/attest
// submission all live inside the same untrusted agent container/UID, so a
// prompt-injected or fully compromised agent can fabricate arbitrary
// user_prompt content. Captured prompt text under the current topology is
// UNVERIFIED evidence of a claimed task — never authenticated human intent —
// and nothing in this repository may stamp PromptTrustVerified. Verified is
// RESERVED for a future trusted-witness architecture (host-side harness
// integration, trusted supervisor, or control-plane gateway receiving the
// prompt before it enters the sandbox) binding Pod UID, harness identity,
// session/turn/event ID, prompt digest, issue time, expiry and a single-use
// nonce. See attest.PromptTrust for the full boundary documentation.
type PromptTrust = attest.PromptTrust

const (
	// PromptTrustMissing: no user_prompt evidence (absent or explicitly empty).
	// Never allow-routable (ADR 0016 §3).
	PromptTrustMissing = attest.PromptTrustMissing
	// PromptTrustUnverified: in-agent captured evidence of a claimed task;
	// auto-allow eligibility is governed by PROMPT_TRUST_MIN_FOR_AUTO_ALLOW (ADR 0018).
	PromptTrustUnverified = attest.PromptTrustUnverified
	// PromptTrustVerified: RESERVED for a future trusted-witness architecture;
	// no current-topology code path produces it.
	PromptTrustVerified = attest.PromptTrustVerified
)
