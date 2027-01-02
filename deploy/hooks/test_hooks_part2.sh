#!/usr/bin/env bash
# test_hooks_part2.sh — PLAN Stage B §3.2 (items 1-12): harness prompt-capture
# and per-turn correlation suites.
#
# Sourced by test_hooks.sh (which provides HOOK, SCRIPT_DIR, TEST_TMP,
# PROMPT_DIR, SERVER_STATE, REQ_LOG, TOKEN_FILE, PORT, req_count, last_req,
# pass/fail helpers, and the exported KARINOKAGI_* environment).
#
# Conventions:
#   - REGRESSION suites (flag 0) MUST pass; any failure aborts the whole run.
#   - EXPECTED-FAIL suites (flag 1) assert PLAN §3.2 behavior that is NOT yet
#     implemented. They fail TODAY on purpose; each carries a comment naming
#     the missing behavior. When the P11 work package implements it, the suite
#     passes and the runner prints NOW-PASSING so the maintainer flips the flag.
#     P11 (Stage E6 / WP7) implemented the four previously expected-fail
#     suites (2 no-assistant-fallback, 4 turn cross-association, 6b empty
#     prompt, 7 oversized prompt); their flags below are now 0 and they run
#     as regression suites. The convention remains for future hardening.
#   - Every suite asserts observable security behavior only: exit codes, staged
#     file bytes/permissions, and network-call counts against the mock server.
#     Synthetic markers only.

# shellcheck shell=bash
# shellcheck disable=SC2154  # globals are provided by the sourcing test_hooks.sh

# macOS system bash 3.2 and BSD stat/mv are unsupported by these scripts;
# GNU coreutils must win on PATH (same requirement as the full-suite runner).
if [[ -x /opt/homebrew/opt/coreutils/libexec/gnubin/stat ]]; then
  export PATH="/opt/homebrew/opt/coreutils/libexec/gnubin:${PATH}"
fi

P2_PASS=0
P2_EXPECTED_FAIL=0
P2_NOW_PASSING=0

p2_die() {
  printf '    FAIL: %s\n' "$*" >&2
  exit 1
}

p2_reset_server() {
  printf '{"status": 200, "attestation_id": "0123456789abcdef0123456789abcdef"}\n' > "$SERVER_STATE"
}

# p2_run_suite <name> <expected_fail 0|1> <PLAN clause> <function>
p2_run_suite() {
  local name="$1" expected_fail="$2" clause="$3" fn="$4"
  local rc=0
  ( set +e; "$fn" ) || rc=$?
  if (( rc == 0 )); then
    if (( expected_fail == 1 )); then
      P2_NOW_PASSING=$((P2_NOW_PASSING + 1))
      printf 'NOW-PASSING: %s (%s) — previously-unimplemented behavior now works; flip the suite EXPECTED_FAIL flag to 0\n' "$name" "$clause"
    else
      P2_PASS=$((P2_PASS + 1))
      printf 'PASS [%02d]: %s (%s)\n' "$P2_PASS" "$name" "$clause"
    fi
  else
    if (( expected_fail == 1 )); then
      P2_EXPECTED_FAIL=$((P2_EXPECTED_FAIL + 1))
      printf 'EXPECTED-FAIL: %s (%s) — asserts not-yet-implemented behavior (see suite comment for the missing behavior)\n' "$name" "$clause"
    else
      fail "part2 regression suite '${name}' (${clause}) failed with rc=${rc}"
    fi
  fi
}

# ---------------------------------------------------------------------------
# Suite 1 — PLAN 3.2.1: exact-field capture per harness (REGRESSION).
# ---------------------------------------------------------------------------
p2_suite_exact_field_capture() {
  # For every adapter config, verify the documented wiring (UserPromptSubmit ->
  # prompt-submit, PreToolUse -> pre-tool-use --format=<harness>, Stop ->
  # turn-end, SessionEnd -> session-end) and that the Claude-family
  # UserPromptSubmit payload's documented human field ("prompt") is captured
  # byte-exact into the 0600 staged file.
  local pair file fmt cfg upsc ptu stop send sid pf prompt_text mode rc
  for pair in \
    "claude-code.settings.json:claude" \
    "qwen-code.settings.json:qwen" \
    "codex.hooks.json:codex" \
    "deepseek-harness.hooks.json:deepseek"; do
    file="${pair%%:*}"; fmt="${pair##*:}"
    cfg="${SCRIPT_DIR}/${file}"
    [[ -f "$cfg" ]] || p2_die "${file} missing"
    upsc="$(jq -r '.hooks.UserPromptSubmit[0].hooks[0].command' "$cfg")"
    ptu="$(jq -r '.hooks.PreToolUse[0].hooks[0].command' "$cfg")"
    stop="$(jq -r '.hooks.Stop[0].hooks[0].command' "$cfg")"
    send="$(jq -r '.hooks.SessionEnd[0].hooks[0].command' "$cfg")"
    [[ "$upsc" == *"prompt-submit" ]] || p2_die "${file}: UserPromptSubmit does not invoke prompt-submit"
    [[ "$ptu" == *"pre-tool-use --format=${fmt}" ]] || p2_die "${file}: PreToolUse format mismatch: ${ptu}"
    [[ "$stop" == *"turn-end" ]] || p2_die "${file}: Stop does not invoke turn-end"
    [[ "$send" == *"session-end" ]] || p2_die "${file}: SessionEnd does not invoke session-end"

    # Functional capture: the documented human "prompt" field lands verbatim.
    sid="p2_field_${fmt}"
    pf="${PROMPT_DIR}/${sid}.prompt"
    rm -f "$pf"
    prompt_text=$'exact "bytes" for\nharness '"${fmt}"$' — $(not a command) \ backslash'
    rc=0
    jq -n --arg sid "$sid" --arg p "$prompt_text" '{session_id: $sid, prompt: $p}' \
      | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
    (( rc == 0 )) || p2_die "${file}: prompt-submit failed (rc=${rc})"
    [[ -f "$pf" ]] || p2_die "${file}: no staged prompt file"
    [[ "$(cat "$pf")" == "$prompt_text" ]] || p2_die "${file}: staged bytes differ from submitted prompt"
    mode="$(stat -c '%a' "$pf")"
    [[ "$mode" == "600" ]] || p2_die "${file}: staged mode ${mode} != 600"
    rm -f "$pf"
  done
}

# ---------------------------------------------------------------------------
# Suite 2 — PLAN 3.2.2 / 3.2.10: no assistant/tool-output fallback (P11 FIXED).
#
# IMPLEMENTED BEHAVIOR (P11):
#   (a) karinokagi-hook.sh extracts ONLY the exact audited human field
#       ("prompt") from UserPromptSubmit payloads; the assistant-ish `.message`
#       and unproven `.input.prompt` fallbacks are removed, and an absent or
#       non-string field exits 2 with nothing staged.
#   (b) opencode-plugin.ts (H4c) NEVER consults output.message.text, rejects
#       non-"user" roles and synthetic/ignored/empty parts, and THROWS
#       (fail closed, never staging "") when neither explicit human input
#       (input.prompt / input.text) nor valid stock OpenCode UserMessage
#       (role === "user") human text parts are present.
# Both fail closed instead of attesting assistant output.
# ---------------------------------------------------------------------------
p2_suite_no_assistant_output_fallback() {
  # (a) Shared hook: payload whose only prompt-like field is `.message`.
  local sid="p2_msgfallback" pf="${PROMPT_DIR}/p2_msgfallback.prompt" tm="${PROMPT_DIR}/p2_msgfallback.turn"
  rm -f "$pf" "$tm"
  local rc=0 err=""
  err="$(jq -n --arg sid "$sid" '{session_id: $sid, message: "ASSISTANT_OUTPUT_MARKER"}' \
    | "$HOOK" prompt-submit 2>&1 >/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "hook did not fail closed with rc=2 on .message-only payload (rc=${rc})"
  [[ "$err" == *"missing or non-string user prompt"* ]] || p2_die "unexpected stderr for .message-only payload: ${err}"
  [[ ! -e "$pf" ]] || p2_die "hook staged prompt file on .message-only payload"
  [[ ! -e "$tm" ]] || p2_die "hook created turn marker on .message-only payload"

  # (b) OpenCode plugin: chat.message with ONLY output/assistant fields must
  # fail closed (throw) and must not stage assistant text; a payload with no
  # human field at all must fail closed and never silently stage "".
  local oc_dir="${TEST_TMP}/p2_opencode_prompts"
  rm -rf "$oc_dir"
  mkdir -m 0700 "$oc_dir"
  p2_reset_server
  local node_rc=0
  KARINOKAGI_PROMPT_DIR="$oc_dir" node --experimental-strip-types --input-type=module - "${SCRIPT_DIR}/opencode-plugin.ts" "$oc_dir" "$SERVER_STATE" "$REQ_LOG" <<'JSEOF' || node_rc=$?
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [pluginPath, promptDir] = process.argv.slice(2);
const mod = await import(pathToFileURL(pluginPath).href);
const plugin = await mod.KariNoKagiPlugin();

// Case 1: ONLY assistant/output fields present (no role: "user") -> must fail
// closed (throw) and must NOT stage any file.
const p1 = path.join(promptDir, "p2_oc_assist.prompt");
await assert.rejects(
  () =>
    plugin["chat.message"](
      { sessionID: "p2_oc_assist" },
      { message: { text: "ASSISTANT_OUTPUT_MARKER" }, parts: [{ type: "text", text: "PARTS_MARKER" }] },
    ),
  /karinokagi/,
);
assert.equal(fs.existsSync(p1), false, "staged prompt on non-user output");
assert.equal(
  fs.existsSync(path.join(promptDir, "p2_oc_assist.turn")),
  false,
  "created turn marker on non-user output",
);

// Case 2: no human field at all -> must fail closed (throw) and never
// silently stage an empty prompt (P11).
const p2f = path.join(promptDir, "p2_oc_empty.prompt");
await assert.rejects(
  () => plugin["chat.message"]({ sessionID: "p2_oc_empty" }),
  /karinokagi/,
);
assert.equal(
  fs.existsSync(p2f),
  false,
  "silently staged an empty prompt when no human-authored field was present",
);
JSEOF
  (( node_rc == 0 )) || p2_die "OpenCode plugin staged assistant output or an empty prompt"
}

# ---------------------------------------------------------------------------
# Suite 3 — PLAN 3.2.3: capture-before-tool + correct attachment (REGRESSION).
# ---------------------------------------------------------------------------
p2_suite_capture_before_tool() {
  p2_reset_server
  local sid="p2_cbt" pf="${PROMPT_DIR}/p2_cbt.prompt"
  rm -f "$pf"
  local before rc=0 out req
  before="$(req_count)"
  jq -n --arg sid "$sid" '{session_id: $sid, prompt: "CAPTURE_BEFORE_TOOL_MARKER"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "staging failed"
  [[ "$(req_count)" == "$before" ]] || p2_die "prompt-submit made network calls"
  out="$(jq -n --arg sid "$sid" \
    '{session_id: $sid, tool_name: "request_network_access", tool_input: {justification: "cbt"}}' \
    | "$HOOK" pre-tool-use --format=claude)" || rc=$?
  (( rc == 0 )) || p2_die "pre-tool-use failed (rc=${rc})"
  [[ "$(jq -r '.hookSpecificOutput.updatedInput._attestation_id' <<< "$out")" == "0123456789abcdef0123456789abcdef" ]] \
    || p2_die "missing injected _attestation_id"
  req="$(last_req)"
  [[ "$(jq -r '.path' <<< "$req")" == "/api/v1/attest" ]] || p2_die "wrong attest path"
  [[ "$(jq -r '.body.session_id' <<< "$req")" == "$sid" ]] || p2_die "attestation session mismatch"
  [[ "$(jq -r '.body.user_prompt' <<< "$req")" == "CAPTURE_BEFORE_TOOL_MARKER" ]] \
    || p2_die "attested user_prompt does not match the staged prompt (cross-association)"
  rm -f "$pf"
}

# ---------------------------------------------------------------------------
# Suite 4 — PLAN 3.2.4: turn cross-association (P11 FIXED).
#
# IMPLEMENTED BEHAVIOR (P11): prompt-submit stages a per-session staged-turn
# marker <session_id>.turn (sequence counter, 0600). turn-end deletes the
# staged prompt only while the counter is exactly 1; when a newer turn was
# staged the counter decrements (each Stop ends one turn) but the possibly-
# newer evidence is kept, so a delayed Stop for an earlier turn cannot erase
# a newer active turn's prompt. session-end always purges all session
# evidence. Stop payloads carry no turn identity in the Claude-family
# harnesses, so this is a mitigation, not a cryptographic proof; the residual
# same-UID check-then-use race is accepted under the PLAN 2.4 impossibility
# boundary (documented in deploy/hooks/README.md).
# ---------------------------------------------------------------------------
p2_suite_turn_cross_association() {
  p2_reset_server
  local sid="p2_turnx" pf="${PROMPT_DIR}/p2_turnx.prompt"
  rm -f "$pf"
  jq -n --arg sid "$sid" '{session_id: $sid, prompt: "TURN_A_MARKER"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "turn A staging failed"
  jq -n --arg sid "$sid" '{session_id: $sid, prompt: "TURN_B_MARKER"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "turn B staging failed"
  [[ "$(cat "$pf")" == "TURN_B_MARKER" ]] || p2_die "turn B prompt did not replace turn A staging"
  # Delayed/late turn-end event for turn A (Stop payload referencing the session).
  jq -n --arg sid "$sid" '{session_id: $sid}' | "$HOOK" turn-end >/dev/null 2>&1 || true
  [[ -f "$pf" ]] || p2_die "turn-end for an earlier turn erased the newer active turn's staged prompt"
  [[ "$(cat "$pf")" == "TURN_B_MARKER" ]] || p2_die "newer turn's prompt content corrupted by turn-end"
  rm -f "$pf"
}

# ---------------------------------------------------------------------------
# Suite 5 — PLAN 3.2.5: same-turn concurrent requests (REGRESSION).
#
# Documents current single-turn semantics: the staged prompt is read (not
# consumed) by each attestation, so two pre-tool calls in one turn both attach
# the SAME turn's prompt (correct same-turn association, no cross-association).
# Server-side single-use ticket consumption is a server concern; if the server
# rejects a replayed ticket the hook layer must fail closed (exit 2), which is
# verified by the blocking suite (PLAN 3.2.11).
# ---------------------------------------------------------------------------
p2_suite_same_turn_concurrent() {
  p2_reset_server
  local sid="p2_same" pf="${PROMPT_DIR}/p2_same.prompt"
  rm -f "$pf"
  jq -n --arg sid "$sid" '{session_id: $sid, prompt: "SAME_TURN_PROMPT"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "staging failed"
  local before i out rc=0
  before="$(req_count)"
  for i in 1 2; do
    rc=0
    out="$(jq -n --arg sid "$sid" \
      '{session_id: $sid, tool_name: "karinokagi_request_network_access", tool_input: {justification: "same turn"}}' \
      | "$HOOK" pre-tool-use --format=claude)" || rc=$?
    (( rc == 0 )) || p2_die "same-turn call ${i} failed (rc=${rc}) — expected correct association or fail-closed"
    [[ "$(jq -r '.hookSpecificOutput.updatedInput._attestation_id' <<< "$out")" == "0123456789abcdef0123456789abcdef" ]] \
      || p2_die "same-turn call ${i} missing attestation id"
  done
  [[ "$(req_count)" == "$((before + 2))" ]] || p2_die "expected exactly two attest requests"
  # Both requests must carry the same turn's prompt for this session only.
  local n=0 line
  while IFS= read -r line; do
    n=$((n + 1))
    if (( n > before )); then
      [[ "$(jq -r '.body.session_id' <<< "$line")" == "$sid" ]] || p2_die "cross-associated session on same-turn call"
      [[ "$(jq -r '.body.user_prompt' <<< "$line")" == "SAME_TURN_PROMPT" ]] || p2_die "cross-associated prompt on same-turn call"
    fi
  done < "$REQ_LOG"
  rm -f "$pf"
}

# ---------------------------------------------------------------------------
# Suite 6a — PLAN 3.2.6: malformed events fail closed (REGRESSION).
# ---------------------------------------------------------------------------
p2_suite_malformed_fail_closed() {
  unset SESSION_ID KARINOKAGI_SESSION_ID 2>/dev/null || true
  local rc
  # prompt-submit: malformed JSON, non-object JSON, missing/non-string prompt,
  # missing or invalid session id — all must exit 2 and stage nothing.
  rc=0; printf '{not json' | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "malformed JSON prompt-submit rc=${rc}"
  rc=0; printf '[1,2]' | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "non-object JSON prompt-submit rc=${rc}"
  rc=0; jq -n '{session_id: "p2_mp1"}' | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "missing prompt field rc=${rc}"
  [[ ! -e "${PROMPT_DIR}/p2_mp1.prompt" ]] || p2_die "missing prompt staged garbage"
  rc=0; jq -n '{session_id: "p2_mp2", prompt: 123}' | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "non-string prompt rc=${rc}"
  [[ ! -e "${PROMPT_DIR}/p2_mp2.prompt" ]] || p2_die "non-string prompt staged garbage"
  rc=0; jq -n '{prompt: "no session"}' | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "missing session_id rc=${rc}"
  rc=0; jq -n '{session_id: "../evil", prompt: "x"}' | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "invalid session_id rc=${rc}"

  # pre-tool-use: malformed JSON, missing tool_name, non-object tool_input,
  # missing session id — all must exit 2.
  rc=0; printf 'garbage' | "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "malformed JSON pre-tool-use rc=${rc}"
  rc=0; jq -n '{session_id: "p2_mp3", tool_input: {}}' | "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "missing tool_name rc=${rc}"
  rc=0; jq -n '{session_id: "p2_mp4", tool_name: "request_network_access", tool_input: "str"}' | "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "non-object tool_input rc=${rc}"
  rc=0; jq -n '{tool_name: "request_network_access", tool_input: {}}' | "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "missing session_id pre-tool-use rc=${rc}"

  # turn-end / session-end: malformed JSON must exit 2.
  rc=0; printf 'oops' | "$HOOK" turn-end >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "malformed JSON turn-end rc=${rc}"
  rc=0; printf 'oops' | "$HOOK" session-end >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "malformed JSON session-end rc=${rc}"
}

# ---------------------------------------------------------------------------
# Suite 6b — PLAN 3.2.6 (empty prompt) (P11 FIXED).
#
# IMPLEMENTED BEHAVIOR (P11): prompt-submit now extracts the exact "prompt"
# field without `//`-style present-treated-as-valid semantics and rejects
# empty or whitespace-only prompts with exit 2 — nothing is staged and
# nothing is transmitted. PLAN 3.1.5 requires that "field absent", "empty
# prompt" and "provenance unverified" never collapse into one ambiguous
# state: absent/non-string field and empty/whitespace content are now
# distinct fail-closed paths.
# ---------------------------------------------------------------------------
p2_suite_empty_prompt_fail_closed() {
  local sid="p2_empty" pf="${PROMPT_DIR}/p2_empty.prompt" tm="${PROMPT_DIR}/p2_empty.turn"
  rm -f "$pf" "$tm"
  local rc=0 err=""
  err="$(jq -n --arg sid "$sid" '{session_id: $sid, prompt: ""}' \
    | "$HOOK" prompt-submit 2>&1 >/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "empty prompt did not fail closed with rc=2 (rc=${rc})"
  [[ "$err" == *"empty or whitespace-only"* ]] || p2_die "unexpected stderr for empty prompt: ${err}"
  [[ ! -e "$pf" ]] || p2_die "empty prompt staged a prompt file"
  [[ ! -e "$tm" ]] || p2_die "empty prompt created a turn marker"

  # Whitespace-only prompt must also fail closed with rc=2 and stage nothing.
  rc=0; err=""
  err="$(jq -n --arg sid "$sid" '{session_id: $sid, prompt: "  \t\n "}' \
    | "$HOOK" prompt-submit 2>&1 >/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "whitespace-only prompt did not fail closed with rc=2 (rc=${rc})"
  [[ "$err" == *"empty or whitespace-only"* ]] || p2_die "unexpected stderr for whitespace-only prompt: ${err}"
  [[ ! -e "$pf" ]] || p2_die "whitespace-only prompt staged a prompt file"
  [[ ! -e "$tm" ]] || p2_die "whitespace-only prompt created a turn marker"
}

# ---------------------------------------------------------------------------
# Suite 7 — PLAN 3.2.7: oversized prompt bound & pre-tool-use re-validation
# (H4a HARDENED).
#
# Enforces KARINOKAGI_MAX_PROMPT_BYTES (default 65536) via stdin piping
# (never CLI argv / MAX_ARG_STRLEN) at BOTH prompt-submit AND pre-tool-use:
#   - 131,072-byte payload rejected with rc=2 and exact stderr details
#   - Exact boundary: 65,536 bytes accepted; 65,537 bytes rejected with rc=2
#   - Tampered 65,537-byte and whitespace-only staged files rejected at
#     pre-tool-use with rc=2 and 0 network calls
#   - Large (>128 KiB) tool_input succeeds without MAX_ARG_STRLEN failure
# ---------------------------------------------------------------------------
p2_suite_oversize_prompt() {
  p2_reset_server
  local sid="p2_big" pf="${PROMPT_DIR}/p2_big.prompt" tm="${PROMPT_DIR}/p2_big.turn"
  rm -f "$pf" "$tm"
  local before rc=0 leftover err=""
  before="$(req_count)"

  # (a) 131,072-byte prompt piped directly from Python (no jq --arg argv).
  err="$(python3 -c 'import json, sys; print(json.dumps({"session_id": sys.argv[1], "prompt": "X" * int(sys.argv[2])}))' "$sid" 131072 \
    | "$HOOK" prompt-submit 2>&1 >/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "oversized (131072 B) prompt expected rc=2, got rc=${rc} (stderr=${err})"
  [[ "$err" == *"KARINOKAGI_MAX_PROMPT_BYTES=65536"* && "$err" == *"131072 bytes"* ]] \
    || p2_die "oversized stderr missing size diagnostic: ${err}"
  [[ ! -e "$pf" ]] || p2_die "oversized rejection left a staged prompt file behind"
  [[ ! -e "$tm" ]] || p2_die "oversized rejection left a turn marker behind"
  leftover="$(ls "${PROMPT_DIR}"/.tmp.* 2>/dev/null || true)"
  [[ -z "$leftover" ]] || p2_die "oversized rejection left temp file(s): ${leftover}"
  [[ "$(req_count)" == "$before" ]] || p2_die "oversized prompt triggered a network call"

  # (b) Exact boundary: 65,536 bytes MUST succeed.
  rc=0; err=""
  err="$(python3 -c 'import json, sys; print(json.dumps({"session_id": sys.argv[1], "prompt": "A" * int(sys.argv[2])}))' "$sid" 65536 \
    | "$HOOK" prompt-submit 2>&1 >/dev/null)" || rc=$?
  (( rc == 0 )) || p2_die "exact-boundary 65536 B prompt failed (rc=${rc}, stderr=${err})"
  [[ -f "$pf" ]] || p2_die "65536 B prompt did not stage file"
  [[ "$(wc -c < "$pf" | tr -d '[:space:]')" == "65536" ]] || p2_die "65536 B staged file byte count mismatch"
  [[ "$(stat -c '%a' "$pf")" == "600" ]] || p2_die "65536 B staged file mode != 600"
  rm -f "$pf" "$tm"

  # (c) Exact boundary + 1: 65,537 bytes MUST fail closed with rc=2.
  rc=0; err=""
  err="$(python3 -c 'import json, sys; print(json.dumps({"session_id": sys.argv[1], "prompt": "B" * int(sys.argv[2])}))' "$sid" 65537 \
    | "$HOOK" prompt-submit 2>&1 >/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "65537 B prompt expected rc=2, got rc=${rc}"
  [[ "$err" == *"KARINOKAGI_MAX_PROMPT_BYTES=65536"* && "$err" == *"65537 bytes"* ]] \
    || p2_die "65537 B stderr missing size diagnostic: ${err}"
  [[ ! -e "$pf" ]] || p2_die "65537 B rejection left staged prompt"
  [[ ! -e "$tm" ]] || p2_die "65537 B rejection left turn marker"
  [[ "$(req_count)" == "$before" ]] || p2_die "65537 B prompt triggered a network call"

  # (d) pre-tool-use re-validation: tampered 65,537-byte staged prompt rejected with 0 HTTP calls.
  python3 -c 'import sys; sys.stdout.write("T" * 65537)' > "$pf"
  chmod 0600 "$pf"
  rc=0; err=""
  err="$(jq -n --arg sid "$sid" '{session_id: $sid, tool_name: "request_network_access", tool_input: {}}' \
    | "$HOOK" pre-tool-use --format=claude 2>&1 >/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "pre-tool-use did not reject tampered 65537 B prompt (rc=${rc})"
  [[ "$err" == *"KARINOKAGI_MAX_PROMPT_BYTES=65536"* && "$err" == *"65537 bytes"* ]] \
    || p2_die "pre-tool-use tampered oversize stderr mismatch: ${err}"
  [[ "$(req_count)" == "$before" ]] || p2_die "pre-tool-use tampered oversize prompt triggered a network call"

  # (e) pre-tool-use re-validation: tampered whitespace-only staged prompt rejected with 0 HTTP calls.
  printf '  \t\n ' > "$pf"
  chmod 0600 "$pf"
  rc=0; err=""
  err="$(jq -n --arg sid "$sid" '{session_id: $sid, tool_name: "request_network_access", tool_input: {}}' \
    | "$HOOK" pre-tool-use --format=claude 2>&1 >/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "pre-tool-use did not reject tampered whitespace-only prompt (rc=${rc})"
  [[ "$err" == *"empty or whitespace-only"* ]] \
    || p2_die "pre-tool-use tampered whitespace stderr mismatch: ${err}"
  [[ "$(req_count)" == "$before" ]] || p2_die "pre-tool-use tampered whitespace prompt triggered a network call"
  rm -f "$pf" "$tm"

  # (f) Large (>128 KiB) tool_input in pre-tool-use succeeds with zero MAX_ARG_STRLEN hazard.
  jq -n --arg sid "$sid" '{session_id: $sid, prompt: "allow large tool input"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "staging for large tool_input failed"
  local out=""
  rc=0
  out="$(python3 -c 'import json, sys; print(json.dumps({"session_id": sys.argv[1], "tool_name": "request_network_access", "tool_input": {"justification": "L" * 140000}}))' "$sid" \
    | "$HOOK" pre-tool-use --format=claude)" || rc=$?
  (( rc == 0 )) || p2_die "pre-tool-use failed on >128 KiB tool_input (rc=${rc})"
  [[ "$(jq -r '.hookSpecificOutput.updatedInput._attestation_id' <<< "$out")" == "0123456789abcdef0123456789abcdef" ]] \
    || p2_die "large tool_input output missing _attestation_id"
  rm -f "$pf" "$tm"

  # (g) Invalid / leading-zero KARINOKAGI_MAX_PROMPT_BYTES values fail closed with exit 2
  #     (no bash octal arithmetic error on "08" or silent octal interpretation on "010").
  local bad_max
  for bad_max in "0" "08" "010" "-1" "abc"; do
    rc=0; err=""
    err="$(jq -n --arg sid "$sid" '{session_id: $sid, prompt: "hi"}' \
      | KARINOKAGI_MAX_PROMPT_BYTES="$bad_max" "$HOOK" prompt-submit 2>&1 >/dev/null)" || rc=$?
    (( rc == 2 )) || p2_die "invalid KARINOKAGI_MAX_PROMPT_BYTES=${bad_max} expected rc=2, got rc=${rc} (stderr=${err})"
    [[ "$err" == *"invalid KARINOKAGI_MAX_PROMPT_BYTES"* ]] \
      || p2_die "unexpected stderr for KARINOKAGI_MAX_PROMPT_BYTES=${bad_max}: ${err}"
  done
}

# ---------------------------------------------------------------------------
# Suite 8 — PLAN 3.2.8: symlink/race extensions (REGRESSION).
#
# RESIDUAL RACE (accepted under the PLAN 2.4 impossibility boundary — do not
# "fix" in tests): the -L/-f/-O checks before --rawfile are check-then-use.
# A same-UID attacker who owns the prompt directory can still swap the file
# between check and open; fully closing that needs O_NOFOLLOW/openat2-style
# opens that bash+curl cannot express. Staging itself is safe against
# predictable-path races (mktemp inside the target dir + atomic rename).
# ---------------------------------------------------------------------------
p2_suite_symlink_race_extensions() {
  p2_reset_server
  local sid="p2_symread" pf="${PROMPT_DIR}/p2_symread.prompt"
  local victim="${TEST_TMP}/p2_symread_victim"
  rm -f "$pf" "$victim"
  printf 'VICTIM_CONTENT' > "$victim"
  ln -s "$victim" "$pf"
  # Read path: pre-tool-use must refuse a symlinked prompt file, exit 2, and
  # make no network call nor touch the target.
  local before rc=0
  before="$(req_count)"
  rc=0
  jq -n --arg sid "$sid" '{session_id: $sid, tool_name: "request_network_access", tool_input: {}}' \
    | "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "pre-tool-use did not refuse symlinked prompt file (rc=${rc})"
  [[ "$(req_count)" == "$before" ]] || p2_die "symlinked prompt path triggered a network call"
  [[ "$(cat "$victim")" == "VICTIM_CONTENT" ]] || p2_die "symlink target was read or modified"
  # Cleanup path: turn-end must also refuse the symlink and leave the target.
  rc=0
  jq -n --arg sid "$sid" '{session_id: $sid}' | "$HOOK" turn-end >/dev/null 2>&1 || rc=$?
  (( rc != 0 )) || p2_die "turn-end operated on symlinked prompt path"
  [[ -e "$victim" ]] || p2_die "turn-end deleted the symlink target"
  rm -f "$pf" "$victim"

  # Predictable-path staging hygiene: atomic mktemp+rename leaves no temp
  # litter and exact 0600 permissions after a successful staging.
  local sid2="p2_atomic" pf2="${PROMPT_DIR}/p2_atomic.prompt"
  rm -f "$pf2"
  jq -n --arg sid "$sid2" '{session_id: $sid, prompt: "atomic check"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "atomic staging failed"
  [[ -f "$pf2" ]] || p2_die "atomic staging produced no file"
  [[ "$(stat -c '%a' "$pf2")" == "600" ]] || p2_die "atomic staging mode wrong"
  [[ -z "$(ls "${PROMPT_DIR}"/.tmp.* 2>/dev/null || true)" ]] || p2_die "staging left temp litter"
  rm -f "$pf2"
}

# ---------------------------------------------------------------------------
# Suite 9 — PLAN 3.2.9: turn-end vs session-end semantics (REGRESSION).
# ---------------------------------------------------------------------------
p2_suite_session_end_scope() {
  p2_reset_server
  local sa="p2_se_a" sb="p2_se_b" req
  rm -f "${PROMPT_DIR}/${sa}.prompt" "${PROMPT_DIR}/${sb}.prompt"
  jq -n --arg sid "$sa" '{session_id: $sid, prompt: "session A prompt"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "A staging failed"
  jq -n --arg sid "$sb" '{session_id: $sid, prompt: "session B prompt"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "B staging failed"
  # turn-end for session A must not erase session B's evidence.
  jq -n --arg sid "$sa" '{session_id: $sid}' | "$HOOK" turn-end >/dev/null 2>&1 || p2_die "turn-end A failed"
  [[ -f "${PROMPT_DIR}/${sb}.prompt" ]] || p2_die "turn-end for session A erased session B evidence"
  # session-end removes the session's staged evidence and calls the endpoint.
  jq -n --arg sid "$sa" '{session_id: $sid}' | "$HOOK" session-end >/dev/null 2>&1 || p2_die "session-end A failed"
  [[ ! -e "${PROMPT_DIR}/${sa}.prompt" ]] || p2_die "session-end did not remove session A evidence"
  [[ -f "${PROMPT_DIR}/${sb}.prompt" ]] || p2_die "session-end for A touched session B"
  req="$(last_req)"
  [[ "$(jq -r '.path' <<< "$req")" == "/api/v1/lifecycle/session-end" ]] || p2_die "wrong session-end path"
  [[ "$(jq -r '.body.session_id' <<< "$req")" == "$sa" ]] || p2_die "wrong session-end session_id"
  rm -f "${PROMPT_DIR}/${sb}.prompt"
}

# ---------------------------------------------------------------------------
# Suite 10 — PLAN 3.2.11: hook failure blocks the protected tool call
# (REGRESSION).
#
# Exit 2 is the documented blocking code for Claude Code / Qwen Code / Codex.
# A successful hook output only allows the call to REACH the server; the
# server-side review makes the actual allow/deny decision — success is never
# an approval of network access.
# ---------------------------------------------------------------------------
p2_suite_hook_failure_blocks() {
  local sid="p2_block" pf="${PROMPT_DIR}/p2_block.prompt"
  rm -f "$pf"
  jq -n --arg sid "$sid" '{session_id: $sid, prompt: "block check"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "staging failed"

  # HTTP 403 -> blocking exit 2 and NO stdout (no updatedInput that could be
  # misread as an allow).
  printf '{"status": 403}\n' > "$SERVER_STATE"
  local out rc=0
  out="$(jq -n --arg sid "$sid" \
    '{session_id: $sid, tool_name: "request_network_access", tool_input: {}}' \
    | "$HOOK" pre-tool-use --format=claude 2>/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "HTTP 403 did not block with exit 2 (rc=${rc})"
  [[ -z "$out" ]] || p2_die "failed hook emitted stdout that could be misread as allow"

  # Unreachable server -> blocking exit 2 as well.
  rc=0
  out="$(KARINOKAGI_URL="http://127.0.0.1:1" jq -n --arg sid "$sid" \
    '{session_id: $sid, tool_name: "request_network_access", tool_input: {}}' \
    | KARINOKAGI_URL="http://127.0.0.1:1" KARINOKAGI_CONNECT_TIMEOUT=1 \
      "$HOOK" pre-tool-use 2>/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "unreachable server did not block with exit 2 (rc=${rc})"

  # Success path: exit 0 + attestation injection; decision still server-side.
  p2_reset_server
  rc=0
  out="$(jq -n --arg sid "$sid" \
    '{session_id: $sid, tool_name: "request_network_access", tool_input: {}}' \
    | "$HOOK" pre-tool-use --format=claude)" || rc=$?
  (( rc == 0 )) || p2_die "successful attestation blocked the call (rc=${rc})"
  [[ "$(jq -r '.hookSpecificOutput.updatedInput._attestation_id' <<< "$out")" == "0123456789abcdef0123456789abcdef" ]] \
    || p2_die "success path missing _attestation_id"
  rm -f "$pf"
}

# ---------------------------------------------------------------------------
# Suite 11 — PLAN 3.2.12: reserved-field/hash-correlation regressions + gaps
# (REGRESSION).
# ---------------------------------------------------------------------------
p2_suite_reserved_and_aliases() {
  p2_reset_server
  local sid="p2_alias" pf="${PROMPT_DIR}/p2_alias.prompt"
  rm -f "$pf"
  jq -n --arg sid "$sid" '{session_id: $sid, prompt: "alias check"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "staging failed"

  # camelCase/alias payload fields normalize like the canonical ones.
  local out rc=0 req fmt
  out="$(jq -n --arg sid "$sid" \
    '{sessionId: $sid, toolName: "karinokagi_request_network_access", arguments: {justification: "aliases"}}' \
    | "$HOOK" pre-tool-use --format=claude)" || rc=$?
  (( rc == 0 )) || p2_die "alias payload rejected (rc=${rc})"
  [[ "$(jq -r '.hookSpecificOutput.updatedInput._attestation_id' <<< "$out")" == "0123456789abcdef0123456789abcdef" ]] \
    || p2_die "alias payload missing attestation id"
  req="$(last_req)"
  [[ "$(jq -r '.body.tool_name' <<< "$req")" == "request_network_access" ]] || p2_die "alias tool_name not normalized"
  [[ "$(jq -r '.body.user_prompt' <<< "$req")" == "alias check" ]] || p2_die "alias prompt mismatch"

  # Reserved _attestation_id smuggling rejected for EVERY output format.
  for fmt in claude qwen codex deepseek raw; do
    rc=0
    jq -n --arg sid "$sid" \
      '{session_id: $sid, tool_name: "request_network_access", tool_input: {_attestation_id: "forged"}}' \
      | "$HOOK" pre-tool-use --format="$fmt" >/dev/null 2>&1 || rc=$?
    (( rc == 2 )) || p2_die "format ${fmt} accepted smuggled _attestation_id (rc=${rc})"
  done

  # raw format (used by hermes/opencode adapters) exposes top-level
  # attestation_id for hash/ID correlation.
  rc=0
  out="$(jq -n --arg sid "$sid" \
    '{session_id: $sid, tool_name: "request_network_access", tool_input: {}}' \
    | "$HOOK" pre-tool-use --format=raw)" || rc=$?
  (( rc == 0 )) || p2_die "raw format failed (rc=${rc})"
  [[ "$(jq -r '.attestation_id' <<< "$out")" == "0123456789abcdef0123456789abcdef" ]] \
    || p2_die "raw format missing top-level attestation_id"
  rm -f "$pf"
}

# ---------------------------------------------------------------------------
# Suite 12 — PLAN 3.2.6/3.2.12: missing staged prompt fails closed for every
# output format (REGRESSION; extends the existing default-format-only
# coverage).
# ---------------------------------------------------------------------------
p2_suite_missing_prompt_fail_closed_all_formats() {
  local sid="p2_noprompt" fmt rc=0 before after
  rm -f "${PROMPT_DIR}/${sid}.prompt"
  before="$(req_count)"
  for fmt in claude qwen codex deepseek raw; do
    rc=0
    jq -n --arg sid "$sid" \
      '{session_id: $sid, tool_name: "request_network_access", tool_input: {}}' \
      | "$HOOK" pre-tool-use --format="$fmt" >/dev/null 2>&1 || rc=$?
    (( rc == 2 )) || p2_die "format ${fmt} did not fail closed on missing staged prompt (rc=${rc})"
  done
  after="$(req_count)"
  [[ "$before" == "$after" ]] || p2_die "missing staged prompt still attempted HTTP requests"
}

# ---------------------------------------------------------------------------
# Suite 14 — H4b: @-keyed per-turn isolation, portable locking, and Hermes
# optional turn_id (REGRESSION).
# ---------------------------------------------------------------------------
p2_suite_keyed_turns_and_locking() {
  p2_reset_server
  local sid="p2_keyed" pf1="${PROMPT_DIR}/p2_keyed@t1.prompt" pf2="${PROMPT_DIR}/p2_keyed@t2.prompt"
  local pf_unkeyed="${PROMPT_DIR}/p2_keyed.prompt" tm_unkeyed="${PROMPT_DIR}/p2_keyed.turn"
  rm -f "$pf1" "$pf2" "$pf_unkeyed" "$tm_unkeyed"

  # (a) Concurrent keyed turns t1 & t2 do not overwrite each other.
  jq -n --arg sid "$sid" '{session_id: $sid, turn_id: "t1", prompt: "KEYED_PROMPT_T1"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "keyed t1 staging failed"
  jq -n --arg sid "$sid" '{session_id: $sid, messageID: "t2", prompt: "KEYED_PROMPT_T2"}' \
    | "$HOOK" prompt-submit >/dev/null || p2_die "keyed t2 staging failed"
  [[ -f "$pf1" && "$(cat "$pf1")" == "KEYED_PROMPT_T1" ]] || p2_die "t1 keyed prompt missing or corrupted"
  [[ -f "$pf2" && "$(cat "$pf2")" == "KEYED_PROMPT_T2" ]] || p2_die "t2 keyed prompt missing or corrupted"
  [[ "$(stat -c '%a' "$pf1")" == "600" && "$(stat -c '%a' "$pf2")" == "600" ]] || p2_die "keyed prompt mode != 600"
  [[ ! -e "$pf_unkeyed" && ! -e "$tm_unkeyed" ]] || p2_die "keyed staging unexpectedly created unkeyed prompt/marker"

  # (b) Matching turn_id / messageID attaches the exact turn's prompt.
  local out="" req="" rc=0 err="" before=""
  out="$(jq -n --arg sid "$sid" \
    '{session_id: $sid, turn_id: "t1", tool_name: "request_network_access", tool_input: {justification: "for t1"}}' \
    | "$HOOK" pre-tool-use --format=claude)" || rc=$?
  (( rc == 0 )) || p2_die "keyed pre-tool-use t1 failed (rc=${rc})"
  [[ "$(jq -r '.hookSpecificOutput.updatedInput._attestation_id' <<< "$out")" == "0123456789abcdef0123456789abcdef" ]] \
    || p2_die "keyed t1 missing attestation_id"
  req="$(last_req)"
  [[ "$(jq -r '.body.user_prompt' <<< "$req")" == "KEYED_PROMPT_T1" ]] || p2_die "keyed t1 attached wrong prompt"

  rc=0
  out="$(jq -n --arg sid "$sid" \
    '{session_id: $sid, messageID: "t2", tool_name: "request_network_access", tool_input: {justification: "for t2"}}' \
    | "$HOOK" pre-tool-use --format=claude)" || rc=$?
  (( rc == 0 )) || p2_die "keyed pre-tool-use t2 failed (rc=${rc})"
  req="$(last_req)"
  [[ "$(jq -r '.body.user_prompt' <<< "$req")" == "KEYED_PROMPT_T2" ]] || p2_die "keyed t2 attached wrong prompt"

  # (c) Missing keyed turn_id fails closed with 0 network calls.
  before="$(req_count)"
  rc=0
  jq -n --arg sid "$sid" \
    '{session_id: $sid, turn_id: "t3", tool_name: "request_network_access", tool_input: {}}' \
    | "$HOOK" pre-tool-use --format=claude >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || p2_die "unknown turn_id t3 did not fail closed (rc=${rc})"
  [[ "$(req_count)" == "$before" ]] || p2_die "unknown turn_id t3 triggered network call"

  # (d) Unkeyed pre-tool-use with 2 active keyed turns fails closed (ambiguous).
  before="$(req_count)"
  rc=0; err=""
  err="$(jq -n --arg sid "$sid" \
    '{session_id: $sid, tool_name: "request_network_access", tool_input: {}}' \
    | "$HOOK" pre-tool-use --format=claude 2>&1 >/dev/null)" || rc=$?
  (( rc == 2 )) || p2_die "ambiguous unkeyed pre-tool-use did not fail closed (rc=${rc})"
  [[ "$err" == *"ambiguous"* ]] || p2_die "ambiguous pre-tool-use stderr missing reason: ${err}"
  [[ "$(req_count)" == "$before" ]] || p2_die "ambiguous unkeyed pre-tool-use triggered network call"

  # (e) Unkeyed turn-end with 2 active keyed turns warns and leaves both intact.
  err="$(jq -n --arg sid "$sid" '{session_id: $sid}' | "$HOOK" turn-end 2>&1 >/dev/null)" || p2_die "unkeyed turn-end with 2 keyed turns failed"
  [[ "$err" == *"WARNING"* ]] || p2_die "unkeyed turn-end with 2 keyed turns did not warn: ${err}"
  [[ -f "$pf1" && -f "$pf2" ]] || p2_die "unkeyed turn-end erased ambiguous keyed prompts"

  # (f) Keyed turn-end for t1 removes ONLY t1, leaving t2 intact.
  jq -n --arg sid "$sid" '{session_id: $sid, turn_id: "t1"}' | "$HOOK" turn-end >/dev/null || p2_die "keyed turn-end t1 failed"
  [[ ! -e "$pf1" ]] || p2_die "keyed turn-end t1 did not remove t1 prompt"
  [[ -f "$pf2" && "$(cat "$pf2")" == "KEYED_PROMPT_T2" ]] || p2_die "keyed turn-end t1 disturbed t2 prompt"

  # (g) With only 1 keyed turn remaining, unkeyed pre-tool-use resolves it unambiguously
  # and unkeyed turn-end shreds it.
  rc=0
  jq -n --arg sid "$sid" \
    '{session_id: $sid, tool_name: "request_network_access", tool_input: {justification: "single remaining"}}' \
    | "$HOOK" pre-tool-use --format=claude >/dev/null || rc=$?
  (( rc == 0 )) || p2_die "unkeyed pre-tool-use with single keyed turn failed (rc=${rc})"
  req="$(last_req)"
  [[ "$(jq -r '.body.user_prompt' <<< "$req")" == "KEYED_PROMPT_T2" ]] || p2_die "single keyed turn attached wrong prompt"
  jq -n --arg sid "$sid" '{session_id: $sid}' | "$HOOK" turn-end >/dev/null || p2_die "unkeyed turn-end for single keyed turn failed"
  [[ ! -e "$pf2" ]] || p2_die "unkeyed turn-end did not remove single remaining keyed turn"

  # (h) Invalid turn_id & session_id values (non-string, @, traversal, leading dot, whitespace, newline, NUL) fail closed.
  local bad_json
  for bad_json in \
    '{"session_id":"p2_badtid","turn_id":123,"prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":false,"prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":[],"prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":"a@b","prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":"../evil","prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":"a/b","prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":"a..b","prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":".hidden","prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":"t 1","prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":"t1\n","prompt":"x"}' \
    '{"session_id":"p2_badtid","turn_id":"t1\u0000","prompt":"x"}' \
    '{"session_id":"p2_badsid\u0000","prompt":"x"}' \
    '{"session_id":"p2_badsid\n","prompt":"x"}' \
    '{"session_id":123,"prompt":"x"}'; do
    rc=0
    printf '%s\n' "$bad_json" | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
    (( rc == 2 )) || p2_die "invalid turn_id/session_id payload accepted (rc=${rc}): ${bad_json}"
  done

  # (i) Dot-in-session_id collision immunity & session-end full @-keyed purge.
  rm -f "${PROMPT_DIR}/foo@"*.prompt "${PROMPT_DIR}/foo.prompt" "${PROMPT_DIR}/foo.turn" \
    "${PROMPT_DIR}/foo.bar.prompt" "${PROMPT_DIR}/foo.bar.turn"
  jq -n '{session_id: "foo", turn_id: "bar", prompt: "FOO_BAR_KEYED"}' | "$HOOK" prompt-submit >/dev/null || p2_die "foo@bar stage failed"
  jq -n '{session_id: "foo", turn_id: "baz", prompt: "FOO_BAZ_KEYED"}' | "$HOOK" prompt-submit >/dev/null || p2_die "foo@baz stage failed"
  jq -n '{session_id: "foo.bar", prompt: "SIBLING_DOT_SESSION"}' | "$HOOK" prompt-submit >/dev/null || p2_die "foo.bar stage failed"
  [[ -f "${PROMPT_DIR}/foo@bar.prompt" && -f "${PROMPT_DIR}/foo@baz.prompt" && -f "${PROMPT_DIR}/foo.bar.prompt" ]] \
    || p2_die "collision test files missing"
  jq -n '{session_id: "foo"}' | "$HOOK" session-end >/dev/null || p2_die "session-end for foo failed"
  [[ ! -e "${PROMPT_DIR}/foo@bar.prompt" && ! -e "${PROMPT_DIR}/foo@baz.prompt" ]] \
    || p2_die "session-end for foo did not purge all @-keyed turns"
  [[ -f "${PROMPT_DIR}/foo.bar.prompt" && "$(cat "${PROMPT_DIR}/foo.bar.prompt")" == "SIBLING_DOT_SESSION" ]] \
    || p2_die "session-end for foo deleted sibling dot-session foo.bar.prompt!"
  [[ -f "${PROMPT_DIR}/foo.bar.turn" ]] || p2_die "session-end for foo deleted foo.bar.turn!"
  rm -f "${PROMPT_DIR}/foo.bar.prompt" "${PROMPT_DIR}/foo.bar.turn"

  # (j) Concurrent parallel prompt-submit lock stress test (flock path): zero lost counter updates.
  local stress_sid="p2_lock_stress"
  rm -f "${PROMPT_DIR}/${stress_sid}.prompt" "${PROMPT_DIR}/${stress_sid}.turn"
  local -a pids=()
  local i pid
  for i in $(seq 1 12); do
    (
      jq -n --arg sid "$stress_sid" --arg p "stress_prompt_${i}" '{session_id: $sid, prompt: $p}' \
        | "$HOOK" prompt-submit >/dev/null
    ) &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || p2_die "parallel prompt-submit worker ${pid} failed"
  done
  [[ "$(cat "${PROMPT_DIR}/${stress_sid}.turn")" == "12" ]] \
    || p2_die "flock lock stress lost counter updates: got '$(cat "${PROMPT_DIR}/${stress_sid}.turn" 2>/dev/null || true)' != 12"
  rm -f "${PROMPT_DIR}/${stress_sid}.prompt" "${PROMPT_DIR}/${stress_sid}.turn"

  # (k) Portable mkdir fallback lock stress test (PATH without flock).
  local noflock_bin="${TEST_TMP}/noflock_bin"
  rm -rf "$noflock_bin"
  mkdir -p "$noflock_bin"
  local cmd_name cmd_path
  for cmd_name in bash jq curl wc tr chmod mkdir rmdir mv rm mktemp cat grep sleep shred stat; do
    if cmd_path="$(command -v "$cmd_name" 2>/dev/null)"; then
      ln -sf "$cmd_path" "${noflock_bin}/${cmd_name}"
    fi
  done
  local stress_fb_sid="p2_lock_mkdir"
  local fb_dir="${TEST_TMP}/prompts_mkdir_fb"
  rm -rf "$fb_dir"
  pids=()
  for i in $(seq 1 8); do
    (
      PATH="$noflock_bin" KARINOKAGI_PROMPT_DIR="$fb_dir" \
        jq -n --arg sid "$stress_fb_sid" --arg p "fb_prompt_${i}" '{session_id: $sid, prompt: $p}' \
        | PATH="$noflock_bin" KARINOKAGI_PROMPT_DIR="$fb_dir" "$HOOK" prompt-submit >/dev/null
    ) &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || p2_die "mkdir-fallback parallel worker ${pid} failed"
  done
  [[ "$(cat "${fb_dir}/${stress_fb_sid}.turn")" == "8" ]] \
    || p2_die "mkdir-fallback lock stress lost counter updates: got '$(cat "${fb_dir}/${stress_fb_sid}.turn" 2>/dev/null || true)' != 8"
  [[ ! -e "${fb_dir}/.karinokagi.lock.d" ]] || p2_die "mkdir-fallback left lock directory behind"
  rm -rf "$fb_dir" "$noflock_bin"

  # (l) Hermes Python plugin optional turn_id support (keyed + backward-compatible unkeyed).
  local py_rc=0
  PYTHONDONTWRITEBYTECODE=1 python3 - "$SCRIPT_DIR" "$PROMPT_DIR" "$REQ_LOG" <<'PYEOF' || py_rc=$?
import json
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import hermes_plugin

prompt_dir = Path(sys.argv[2])
req_log = Path(sys.argv[3])

def last_body():
    lines = [ln for ln in req_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return json.loads(lines[-1])["body"]

sid = "p2_hermes_tid"
hermes_plugin.on_user_prompt(sid, "HERMES_T1", turn_id="ht1")
hermes_plugin.on_user_prompt(sid, "HERMES_T2", turn_id="ht2")
assert (prompt_dir / f"{sid}@ht1.prompt").is_file()
assert (prompt_dir / f"{sid}@ht2.prompt").is_file()

u1 = hermes_plugin.pre_tool_call(sid, "request_network_access", {"justification": "j1"}, turn_id="ht1")
assert u1["_attestation_id"] == "0123456789abcdef0123456789abcdef"
assert last_body()["user_prompt"] == "HERMES_T1"

u2 = hermes_plugin.pre_tool_call(sid, "request_network_access", {"justification": "j2"}, turn_id="ht2")
assert u2["_attestation_id"] == "0123456789abcdef0123456789abcdef"
assert last_body()["user_prompt"] == "HERMES_T2"

hermes_plugin.on_turn_end(sid, turn_id="ht1")
assert not (prompt_dir / f"{sid}@ht1.prompt").exists()
assert (prompt_dir / f"{sid}@ht2.prompt").is_file()

hermes_plugin.on_session_end(sid)
assert not (prompt_dir / f"{sid}@ht2.prompt").exists()
PYEOF
  (( py_rc == 0 )) || p2_die "Hermes plugin optional turn_id test failed"
}

# ---------------------------------------------------------------------------
# Suite 15 — H4c: Stock OpenCode UserMessage part filtering & fail-closed
# negative cases (REGRESSION).
# ---------------------------------------------------------------------------
p2_suite_opencode_stock_usermessage() {
  p2_reset_server
  local oc_dir="${TEST_TMP}/p2_opencode_stock"
  rm -rf "$oc_dir"
  mkdir -m 0700 "$oc_dir"

  local node_rc=0
  KARINOKAGI_PROMPT_DIR="$oc_dir" node --experimental-strip-types --input-type=module - "${SCRIPT_DIR}/opencode-plugin.ts" "$oc_dir" "$REQ_LOG" <<'JSEOF' || node_rc=$?
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [pluginPath, promptDir, reqLog] = process.argv.slice(2);
const mod = await import(pathToFileURL(pluginPath).href);
const plugin = await mod.KariNoKagiPlugin();

const readLastReq = () => {
  const lines = fs.readFileSync(reqLog, "utf8").trim().split("\n");
  return JSON.parse(lines[lines.length - 1]);
};

// 1. Stock OpenCode role: "user" with mixed synthetic/ignored/file/human text parts
//    and messageID -> stages ONLY human text parts joined by "\n" to <sid>@<messageID>.prompt,
//    succeeds through tool.execute.before (unkeyed single-active AND keyed) and session.idle.
await plugin["chat.message"](
  { sessionID: "oc_stock_1", messageID: "msg_101" },
  {
    message: {
      id: "msg_101",
      sessionID: "oc_stock_1",
      role: "user",
      text: "MUST_NEVER_BE_CONSULTED",
    },
    parts: [
      { type: "text", text: "SYNTHETIC_SYSTEM_HINT", synthetic: true },
      { type: "text", text: "Human line one" },
      { type: "text", text: "IGNORED_ATTACHMENT", ignored: true },
      { type: "file", text: "FILE_PART_TEXT", url: "file:///tmp/a" },
      { type: "text", text: "Human line two", synthetic: false, ignored: false },
    ],
  },
);
const staged1 = path.join(promptDir, "oc_stock_1@msg_101.prompt");
assert.equal(fs.existsSync(staged1), true, "expected @-keyed staged prompt");
assert.equal(fs.statSync(staged1).mode & 0o777, 0o600);
assert.equal(fs.readFileSync(staged1, "utf8"), "Human line one\nHuman line two");

// Unkeyed tool.execute.before (stock OpenCode has no messageID here) resolves single active turn.
const out1 = { args: { justification: "stock opencode call" } };
await plugin["tool.execute.before"](
  { sessionID: "oc_stock_1", tool: "karinokagi_request_network_access" },
  out1,
);
assert.equal(out1.args._attestation_id, "0123456789abcdef0123456789abcdef");
assert.equal(readLastReq().body.user_prompt, "Human line one\nHuman line two");

// session.idle removes the single remaining keyed turn.
await plugin.event({ event: { type: "session.idle", properties: { sessionID: "oc_stock_1" } } });
assert.equal(fs.existsSync(staged1), false, "session.idle did not remove staged prompt");

// 2. Queued stock OpenCode messages (2 active messageIDs) -> unkeyed tool.execute.before
//    fails closed (ambiguous), keyed succeeds, session.deleted purges all.
await plugin["chat.message"](
  { sessionID: "oc_queue", messageID: "m1" },
  { message: { role: "user", sessionID: "oc_queue" }, parts: [{ type: "text", text: "First queued prompt" }] },
);
await plugin["chat.message"](
  { sessionID: "oc_queue", messageID: "m2" },
  { message: { role: "user", sessionID: "oc_queue" }, parts: [{ type: "text", text: "Second queued prompt" }] },
);
await assert.rejects(
  () =>
    plugin["tool.execute.before"](
      { sessionID: "oc_queue", tool: "request_network_access" },
      { args: {} },
    ),
  /ambiguous/,
);
const outQ = { args: { justification: "keyed m2" } };
await plugin["tool.execute.before"](
  { sessionID: "oc_queue", messageID: "m2", tool: "request_network_access" },
  outQ,
);
assert.equal(readLastReq().body.user_prompt, "Second queued prompt");
// Keyed session.idle with messageID removes only m1, leaving m2 intact.
await plugin.event({ event: { type: "session.idle", properties: { sessionID: "oc_queue", messageID: "m1" } } });
assert.equal(fs.existsSync(path.join(promptDir, "oc_queue@m1.prompt")), false);
assert.equal(fs.existsSync(path.join(promptDir, "oc_queue@m2.prompt")), true);
await plugin.event({ event: { type: "session.deleted", properties: { info: { id: "oc_queue" } } } });
assert.equal(fs.existsSync(path.join(promptDir, "oc_queue@m1.prompt")), false);
assert.equal(fs.existsSync(path.join(promptDir, "oc_queue@m2.prompt")), false);

// 3. Negative: role: "assistant" MUST throw fail-closed and stage nothing.
await assert.rejects(
  () =>
    plugin["chat.message"](
      { sessionID: "oc_neg_asst", messageID: "ma1" },
      { message: { role: "assistant", sessionID: "oc_neg_asst" }, parts: [{ type: "text", text: "Assistant text" }] },
    ),
  /karinokagi chat\.message/,
);
assert.equal(fs.existsSync(path.join(promptDir, "oc_neg_asst@ma1.prompt")), false);

// 4. Negative: role: "user" with output.message.text + only synthetic/ignored/blank parts MUST throw.
await assert.rejects(
  () =>
    plugin["chat.message"](
      { sessionID: "oc_neg_synth", messageID: "ms1" },
      {
        message: { role: "user", sessionID: "oc_neg_synth", text: "LEGACY_MESSAGE_TEXT_MUST_IGNORE" },
        parts: [
          { type: "text", text: "synthetic only", synthetic: true },
          { type: "text", text: "ignored only", ignored: true },
          { type: "text", text: "   \n\t  " },
        ],
      },
    ),
  /karinokagi chat\.message/,
);
assert.equal(fs.existsSync(path.join(promptDir, "oc_neg_synth@ms1.prompt")), false);

// 5. Negative: output.message.sessionID mismatch MUST throw fail-closed.
await assert.rejects(
  () =>
    plugin["chat.message"](
      { sessionID: "oc_sess_A", messageID: "mm1" },
      {
        message: { role: "user", sessionID: "oc_sess_B" },
        parts: [{ type: "text", text: "Cross-session prompt" }],
      },
    ),
  /sessionID mismatch/,
);
assert.equal(fs.existsSync(path.join(promptDir, "oc_sess_A@mm1.prompt")), false);

// 6. Negative: non-string input.prompt / input.text MUST throw WITHOUT falling through to valid output.parts.
await assert.rejects(
  () =>
    plugin["chat.message"](
      { sessionID: "oc_neg_p", prompt: 123 },
      {
        message: { role: "user", sessionID: "oc_neg_p" },
        parts: [{ type: "text", text: "Valid fallback must NOT be used" }],
      },
    ),
  /input\.prompt must be a string/,
);
assert.equal(fs.existsSync(path.join(promptDir, "oc_neg_p.prompt")), false);

await assert.rejects(
  () =>
    plugin["chat.message"](
      { sessionID: "oc_neg_t", text: null },
      {
        message: { role: "user", sessionID: "oc_neg_t" },
        parts: [{ type: "text", text: "Valid fallback must NOT be used" }],
      },
    ),
  /input\.text must be a string/,
);
assert.equal(fs.existsSync(path.join(promptDir, "oc_neg_t.prompt")), false);

// 7. Negative: non-string turn_id / messageID (123, false, {}, or empty turn_id + non-string messageID)
//    MUST throw fail-closed in chat.message, tool.execute.before, AND session.idle.
const countReqs = () => {
  const txt = fs.readFileSync(reqLog, "utf8").trim();
  return txt === "" ? 0 : txt.split("\n").length;
};
const badTurnPairs = [
  { turn_id: 123 },
  { turn_id: false },
  { turn_id: {} },
  { messageID: 123 },
  { messageID: false },
  { messageID: {} },
  { turn_id: "", messageID: 123 },
  { turn_id: "valid_t", messageID: {} },
];

// Stage a real prompt for oc_neg_tid so we prove tool.execute.before and session.idle
// neither attest nor delete it when given non-string turn_id/messageID.
await plugin["chat.message"](
  { sessionID: "oc_neg_tid", messageID: "good_t" },
  { message: { role: "user", sessionID: "oc_neg_tid" }, parts: [{ type: "text", text: "keep intact" }] },
);
const goodStaged = path.join(promptDir, "oc_neg_tid@good_t.prompt");
assert.equal(fs.existsSync(goodStaged), true);

const reqsBeforeBadTid = countReqs();
for (const badFields of badTurnPairs) {
  await assert.rejects(
    () =>
      plugin["chat.message"](
        { sessionID: "oc_neg_tid_cm", ...badFields },
        { message: { role: "user", sessionID: "oc_neg_tid_cm" }, parts: [{ type: "text", text: "must not stage" }] },
      ),
    /must be a string/,
  );
  assert.equal(fs.existsSync(path.join(promptDir, "oc_neg_tid_cm.prompt")), false);

  const outBad = { args: { justification: "should fail closed" } };
  await assert.rejects(
    () =>
      plugin["tool.execute.before"](
        { sessionID: "oc_neg_tid", tool: "request_network_access", ...badFields },
        outBad,
      ),
    /must be a string/,
  );
  assert.equal("_attestation_id" in outBad.args, false);

  await assert.rejects(
    () =>
      plugin.event({
        event: {
          type: "session.idle",
          properties: { sessionID: "oc_neg_tid", ...badFields },
        },
      }),
    /must be a string/,
  );
  assert.equal(fs.existsSync(goodStaged), true, "non-string turn_id/messageID in session.idle deleted staged prompt");
}
assert.equal(countReqs(), reqsBeforeBadTid, "non-string turn_id/messageID triggered network calls");
await plugin.event({ event: { type: "session.deleted", properties: { sessionID: "oc_neg_tid" } } });
assert.equal(fs.existsSync(goodStaged), false);
JSEOF
  (( node_rc == 0 )) || p2_die "OpenCode stock UserMessage filtering test failed"
  rm -rf "$oc_dir"
}

run_part2_suites() {
  printf '\n--- Part 2: PLAN Stage B §3.2 prompt-capture & per-turn correlation suites ---\n'
  p2_run_suite "exact-field capture per harness config" 0 "PLAN 3.2.1" p2_suite_exact_field_capture
  p2_run_suite "no assistant/output fallback (hook .message + OpenCode chat.message)" 0 "PLAN 3.2.2/3.2.10" p2_suite_no_assistant_output_fallback
  p2_run_suite "capture-before-tool with correct prompt attachment" 0 "PLAN 3.2.3" p2_suite_capture_before_tool
  p2_run_suite "turn-end must not erase a newer active turn's prompt" 0 "PLAN 3.2.4" p2_suite_turn_cross_association
  p2_run_suite "same-turn concurrent requests keep same-turn association" 0 "PLAN 3.2.5" p2_suite_same_turn_concurrent
  p2_run_suite "malformed events fail closed across subcommands" 0 "PLAN 3.2.6" p2_suite_malformed_fail_closed
  p2_run_suite "empty prompt fails closed (not silently staged)" 0 "PLAN 3.2.6/3.1.5" p2_suite_empty_prompt_fail_closed
  p2_run_suite "oversized prompt rejected at staging & pre-tool-use + zero MAX_ARG_STRLEN" 0 "PLAN 3.2.7/H4a" p2_suite_oversize_prompt
  p2_run_suite "symlink refusal on read/cleanup paths + staging hygiene" 0 "PLAN 3.2.8" p2_suite_symlink_race_extensions
  p2_run_suite "turn-end vs session-end scoping" 0 "PLAN 3.2.9" p2_suite_session_end_scope
  p2_run_suite "hook failure blocks the protected tool call (exit 2)" 0 "PLAN 3.2.11" p2_suite_hook_failure_blocks
  p2_run_suite "reserved-field rejection, alias normalization, raw-format correlation" 0 "PLAN 3.2.12" p2_suite_reserved_and_aliases
  p2_run_suite "missing staged prompt fails closed for all formats" 0 "PLAN 3.2.6/3.2.12" p2_suite_missing_prompt_fail_closed_all_formats
  p2_run_suite "@-keyed per-turn isolation, portable locking & Hermes turn_id" 0 "H4b" p2_suite_keyed_turns_and_locking
  p2_run_suite "stock OpenCode UserMessage part filtering & fail-closed negative cases" 0 "H4c" p2_suite_opencode_stock_usermessage
  printf '\nPart 2 summary: %d passed, %d expected-fail (not yet implemented), %d unexpected-pass\n' \
    "$P2_PASS" "$P2_EXPECTED_FAIL" "$P2_NOW_PASSING"
}
