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
#   (b) opencode-plugin.ts no longer falls back to output.message.text / parts
#       text (assistant/author output fields in the supported plugin API) and
#       never stages "" — it accepts only explicitly supplied human input
#       fields and THROWS (fail closed) when none is present.
# Both fail closed instead of attesting assistant output.
# ---------------------------------------------------------------------------
p2_suite_no_assistant_output_fallback() {
  # (a) Shared hook: payload whose only prompt-like field is `.message`.
  local sid="p2_msgfallback" pf="${PROMPT_DIR}/p2_msgfallback.prompt"
  rm -f "$pf"
  local rc=0
  jq -n --arg sid "$sid" '{session_id: $sid, message: "ASSISTANT_OUTPUT_MARKER"}' \
    | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
  if [[ -f "$pf" ]] && grep -q "ASSISTANT_OUTPUT_MARKER" "$pf"; then
    p2_die "hook staged assistant-ish .message content as the user prompt (rc=${rc})"
  fi
  rm -f "$pf"

  # (b) OpenCode plugin: chat.message with ONLY output/assistant fields must
  # not stage assistant text; a payload with no human field at all must not
  # silently stage "".
  local oc_dir="${TEST_TMP}/p2_opencode_prompts"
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

// Case 1: ONLY assistant/output fields present -> must fail closed (throw)
// and must NOT stage that text (P11; strengthens the original no-staging
// assertion with the fail-closed requirement).
const p1 = path.join(promptDir, "p2_oc_assist.prompt");
await assert.rejects(
  () =>
    plugin["chat.message"](
      { sessionID: "p2_oc_assist" },
      { message: { text: "ASSISTANT_OUTPUT_MARKER" }, parts: [{ type: "text", text: "PARTS_MARKER" }] },
    ),
  /karinokagi/,
);
if (fs.existsSync(p1)) {
  const body = fs.readFileSync(p1, "utf8");
  assert.ok(
    !body.includes("ASSISTANT_OUTPUT_MARKER") && !body.includes("PARTS_MARKER"),
    "staged assistant/parts output as the user prompt",
  );
}
fs.rmSync(p1, { force: true });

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
  local sid="p2_empty" pf="${PROMPT_DIR}/p2_empty.prompt"
  rm -f "$pf"
  local rc=0
  jq -n --arg sid "$sid" '{session_id: $sid, prompt: ""}' \
    | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
  if [[ -f "$pf" ]]; then
    p2_die "empty prompt was silently staged (rc=${rc}); must fail closed or be marked unverified"
  fi
}

# ---------------------------------------------------------------------------
# Suite 7 — PLAN 3.2.7: oversized prompt bound (P11 FIXED).
#
# IMPLEMENTED BEHAVIOR (P11): KARINOKAGI_MAX_PROMPT_BYTES (default 65536,
# matching the server's maxUserPromptBytes) is enforced in cmd_prompt_submit
# BEFORE the prompt becomes the staged file: an oversized prompt exits 2 with
# zero network calls, no staged file, and no leftover temp file (the transient
# 0600 temp file is removed by the EXIT trap). A 128 KiB synthetic prompt is
# rejected at staging.
# ---------------------------------------------------------------------------
p2_suite_oversize_prompt() {
  p2_reset_server
  local sid="p2_big" pf="${PROMPT_DIR}/p2_big.prompt"
  rm -f "$pf"
  local before rc=0 leftover big
  before="$(req_count)"
  big="$(python3 -c 'import sys; sys.stdout.write("X" * 131072)')"
  jq -n --arg sid "$sid" --arg p "$big" '{session_id: $sid, prompt: $p}' \
    | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
  if (( rc == 0 )); then
    p2_die "oversized (128 KiB) prompt accepted at staging with exit 0"
  fi
  [[ ! -e "$pf" ]] || p2_die "oversized rejection left a staged file behind"
  leftover="$(ls "${PROMPT_DIR}"/.tmp.* 2>/dev/null || true)"
  [[ -z "$leftover" ]] || p2_die "oversized rejection left temp file(s): ${leftover}"
  [[ "$(req_count)" == "$before" ]] || p2_die "oversized prompt triggered a network call"
  rm -f "$pf"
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

run_part2_suites() {
  printf '\n--- Part 2: PLAN Stage B §3.2 prompt-capture & per-turn correlation suites ---\n'
  p2_run_suite "exact-field capture per harness config" 0 "PLAN 3.2.1" p2_suite_exact_field_capture
  p2_run_suite "no assistant/output fallback (hook .message + OpenCode chat.message)" 0 "PLAN 3.2.2/3.2.10" p2_suite_no_assistant_output_fallback
  p2_run_suite "capture-before-tool with correct prompt attachment" 0 "PLAN 3.2.3" p2_suite_capture_before_tool
  p2_run_suite "turn-end must not erase a newer active turn's prompt" 0 "PLAN 3.2.4" p2_suite_turn_cross_association
  p2_run_suite "same-turn concurrent requests keep same-turn association" 0 "PLAN 3.2.5" p2_suite_same_turn_concurrent
  p2_run_suite "malformed events fail closed across subcommands" 0 "PLAN 3.2.6" p2_suite_malformed_fail_closed
  p2_run_suite "empty prompt fails closed (not silently staged)" 0 "PLAN 3.2.6/3.1.5" p2_suite_empty_prompt_fail_closed
  p2_run_suite "oversized prompt rejected at staging before any network call" 0 "PLAN 3.2.7" p2_suite_oversize_prompt
  p2_run_suite "symlink refusal on read/cleanup paths + staging hygiene" 0 "PLAN 3.2.8" p2_suite_symlink_race_extensions
  p2_run_suite "turn-end vs session-end scoping" 0 "PLAN 3.2.9" p2_suite_session_end_scope
  p2_run_suite "hook failure blocks the protected tool call (exit 2)" 0 "PLAN 3.2.11" p2_suite_hook_failure_blocks
  p2_run_suite "reserved-field rejection, alias normalization, raw-format correlation" 0 "PLAN 3.2.12" p2_suite_reserved_and_aliases
  p2_run_suite "missing staged prompt fails closed for all formats" 0 "PLAN 3.2.6/3.2.12" p2_suite_missing_prompt_fail_closed_all_formats
  printf '\nPart 2 summary: %d passed, %d expected-fail (not yet implemented), %d unexpected-pass\n' \
    "$P2_PASS" "$P2_EXPECTED_FAIL" "$P2_NOW_PASSING"
}
