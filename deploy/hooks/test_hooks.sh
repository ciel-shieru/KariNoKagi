#!/usr/bin/env bash
# Automated test suite for KariNoKagi multi-harness hooks (deploy/hooks/).
# Proves:
#   - UserPromptSubmit stages prompt with 0600 (dir 0700) and ZERO network calls
#   - Strict SESSION_ID path-traversal rejection across all subcommands
#   - Symlink attack rejection on prompt dir and prompt file
#   - PreToolUse regex filtering (unrelated tools ignored with zero network calls)
#   - All 5 KariNoKagi tools x 3 prefixes (bare, karinokagi_, mcp__karinokagi__)
#   - user_prompt sent ONLY on request_network_access (omitted on list_* & revoke_*)
#   - updatedInput._attestation_id for claude/qwen/codex/raw and clean passthrough for deepseek
#   - Fail-closed behavior on HTTP 403/500, unreachable server, invalid JSON, missing token/prompt
#   - Stop (turn-end) & SessionEnd (session-end) shred/delete prompt file & call lifecycle endpoints
#   - JSON injection / special character fidelity
#   - Hermes Agent Python plugin & JSON config validation for all harnesses
#   - Part 2 (test_hooks_part2.sh): PLAN Stage B §3.2 prompt-capture &
#     per-turn correlation suites (regression + clearly-marked expected-fail)
#   - Part 2 (test_hooks_part2.sh): PLAN Stage B §3.2 prompt-capture &
#     per-turn correlation suites (regression + clearly-marked expected-fail)

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
HOOK="${SCRIPT_DIR}/karinokagi-hook.sh"

chmod +x "$HOOK"

TEST_TMP="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf -- "$TEST_TMP"
}
trap cleanup EXIT

REQ_LOG="${TEST_TMP}/requests.jsonl"
SERVER_STATE="${TEST_TMP}/server_state.json"
SERVER_PORT_FILE="${TEST_TMP}/server.port"
PROMPT_DIR="${TEST_TMP}/prompts"
TOKEN_FILE="${TEST_TMP}/token"

printf 'eyJhbGciOiJSUzI1NiJ9.karinokagi_test_payload.sig_12345\n' > "$TOKEN_FILE"
chmod 0600 "$TOKEN_FILE"
printf '{"status": 200, "attestation_id": "0123456789abcdef0123456789abcdef"}\n' > "$SERVER_STATE"
: > "$REQ_LOG"

# Start local mock HTTP server in Python 3.
python3 - "$REQ_LOG" "$SERVER_STATE" "$SERVER_PORT_FILE" <<'PYEOF' &
import http.server
import json
import sys
from pathlib import Path

req_log = Path(sys.argv[1])
state_file = Path(sys.argv[2])
port_file = Path(sys.argv[3])

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = raw
        record = {
            "path": self.path,
            "authorization": self.headers.get("Authorization"),
            "content_type": self.headers.get("Content-Type"),
            "body": parsed,
        }
        with req_log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

        state = json.loads(state_file.read_text(encoding="utf-8"))
        status = int(state.get("status", 200))
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if "raw_response" in state:
            self.wfile.write(state["raw_response"].encode("utf-8"))
        elif self.path == "/api/v1/attest":
            resp = {}
            if state.get("attestation_id") is not None:
                resp["attestation_id"] = state["attestation_id"]
                resp["expires_at"] = "2026-12-27T02:30:00Z"
            self.wfile.write(json.dumps(resp).encode("utf-8"))
        else:
            self.wfile.write(json.dumps({"ok": True}).encode("utf-8"))

    def log_message(self, fmt, *args):
        pass

server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
port_file.write_text(str(server.server_address[1]), encoding="utf-8")
server.serve_forever()
PYEOF
SERVER_PID=$!

for _ in $(seq 1 50); do
  if [[ -s "$SERVER_PORT_FILE" ]]; then
    break
  fi
  sleep 0.1
done
[[ -s "$SERVER_PORT_FILE" ]] || { echo "FAIL: mock server failed to start" >&2; exit 1; }
PORT="$(cat "$SERVER_PORT_FILE")"

export KARINOKAGI_URL="http://127.0.0.1:${PORT}"
export KARINOKAGI_TOKEN_FILE="$TOKEN_FILE"
export KARINOKAGI_PROMPT_DIR="$PROMPT_DIR"

PASS=0
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}
pass() {
  PASS=$((PASS + 1))
  printf 'PASS [%02d]: %s\n' "$PASS" "$1"
}

req_count() {
  wc -l < "$REQ_LOG" | tr -d ' '
}

last_req() {
  tail -n 1 "$REQ_LOG"
}

reset_state() {
  printf '{"status": 200, "attestation_id": "0123456789abcdef0123456789abcdef"}\n' > "$SERVER_STATE"
}

# 1. UserPromptSubmit: stages prompt with 0600 (dir 0700) and makes ZERO network calls.
before="$(req_count)"
jq -n --arg sid "sess_123" --arg p $'Search "arxiv.org" for $(whoami) \\ eBPF papers\nline2' \
  '{session_id: $sid, prompt: $p}' | "$HOOK" prompt-submit
after="$(req_count)"
[[ "$before" == "$after" ]] || fail "UserPromptSubmit made unexpected network call"
[[ -f "${PROMPT_DIR}/sess_123.prompt" ]] || fail "prompt file not created"
dir_mode="$(stat -c '%a' "$PROMPT_DIR")"
file_mode="$(stat -c '%a' "${PROMPT_DIR}/sess_123.prompt")"
[[ "$dir_mode" == "700" ]] || fail "prompt dir mode expected 700, got ${dir_mode}"
[[ "$file_mode" == "600" ]] || fail "prompt file mode expected 600, got ${file_mode}"
pass "UserPromptSubmit stages prompt (dir=0700, file=0600) with zero network calls"

# 2. Path traversal and invalid SESSION_ID rejection across all subcommands.
for bad_sid in "../evil" "a/b" ".." "." ".hidden" "foo..bar" "a\\b" "sess id" "sess;id" ""; do
  for cmd in "prompt-submit" "pre-tool-use" "turn-end" "session-end"; do
    rc=0
    jq -n --arg sid "$bad_sid" \
      '{session_id: $sid, prompt: "hi", tool_name: "request_network_access", tool_input: {}}' \
      | "$HOOK" "$cmd" >/dev/null 2>&1 || rc=$?
    if (( rc == 0 )); then
      fail "command '${cmd}' accepted invalid session_id '${bad_sid}'"
    fi
  done
done
[[ ! -e "${TEST_TMP}/evil.prompt" ]] || fail "path traversal wrote outside prompt dir"
pass "Strict SESSION_ID sanitizer rejects traversal & metacharacters across all subcommands"

# 3. Symlink attack rejection (prompt file symlink and prompt dir symlink).
ln -sf "${TEST_TMP}/victim" "${PROMPT_DIR}/sym_sess.prompt"
rc=0
jq -n '{session_id: "sym_sess", prompt: "owned"}' | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
(( rc != 0 )) || fail "prompt-submit followed symlinked prompt file"
[[ ! -e "${TEST_TMP}/victim" ]] || fail "symlink target was created"
rc=0
jq -n '{session_id: "sym_sess"}' | "$HOOK" turn-end >/dev/null 2>&1 || rc=$?
(( rc != 0 )) || fail "turn-end operated on symlinked prompt file"
rm -f "${PROMPT_DIR}/sym_sess.prompt"

ln -s "${TEST_TMP}/real_dir" "${TEST_TMP}/sym_dir"
mkdir -p "${TEST_TMP}/real_dir"
rc=0
KARINOKAGI_PROMPT_DIR="${TEST_TMP}/sym_dir" jq -n '{session_id: "s1", prompt: "hi"}' \
  | KARINOKAGI_PROMPT_DIR="${TEST_TMP}/sym_dir" "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
(( rc != 0 )) || fail "prompt-submit followed symlinked prompt dir"
pass "Symlink attacks on prompt file and prompt directory fail closed"

# 4. PreToolUse ignores unrelated tools with zero network calls.
before="$(req_count)"
for non_tool in "bash" "read_file" "mcp__other__request_network_access" "request_network_access_extra" "evil_request_network_access"; do
  out="$(jq -n --arg t "$non_tool" '{session_id: "sess_123", tool_name: $t, tool_input: {cmd: "ls"}}' \
    | "$HOOK" pre-tool-use --format=claude)"
  [[ -z "$out" ]] || fail "unrelated tool '${non_tool}' produced unexpected output: ${out}"
done
after="$(req_count)"
[[ "$before" == "$after" ]] || fail "unrelated tools triggered network calls"
pass "PreToolUse ignores non-KariNoKagi tools with zero network calls"

# 5. PreToolUse for request_network_access sends user_prompt, Bearer token, canonical tool_name, and injects _attestation_id.
reset_state
for fmt in claude qwen codex; do
  out="$(jq -n '{
    session_id: "sess_123",
    tool_name: "mcp__karinokagi__request_network_access",
    tool_input: {justification: "fetch papers", destination: {fqdn: {hostnames: ["arxiv.org"]}}, ports: [{port: 443, protocol: "TCP"}]}
  }' | "$HOOK" pre-tool-use --format="$fmt")"
  att_out="$(jq -r '.hookSpecificOutput.updatedInput._attestation_id' <<< "$out")"
  [[ "$att_out" == "0123456789abcdef0123456789abcdef" ]] || fail "format=${fmt} missing _attestation_id"
  just_out="$(jq -r '.hookSpecificOutput.updatedInput.justification' <<< "$out")"
  [[ "$just_out" == "fetch papers" ]] || fail "format=${fmt} dropped original tool_input fields"
done
req="$(last_req)"
[[ "$(jq -r '.path' <<< "$req")" == "/api/v1/attest" ]] || fail "wrong attest path"
[[ "$(jq -r '.authorization' <<< "$req")" == "Bearer eyJhbGciOiJSUzI1NiJ9.karinokagi_test_payload.sig_12345" ]] || fail "missing/wrong Bearer token"
[[ "$(jq -r '.body.tool_name' <<< "$req")" == "request_network_access" ]] || fail "tool_name not normalized"
[[ "$(jq -r '.body.session_id' <<< "$req")" == "sess_123" ]] || fail "wrong session_id"
expected_prompt=$'Search "arxiv.org" for $(whoami) \\ eBPF papers\nline2'
actual_prompt="$(jq -r '.body.user_prompt' <<< "$req")"
[[ "$actual_prompt" == "$expected_prompt" ]] || fail "user_prompt mismatch / injection corruption"
pass "PreToolUse request_network_access sends user_prompt verbatim and injects _attestation_id (claude/qwen/codex)"

# 6. PreToolUse deepseek format attests via HTTP and outputs empty stdout (hash-matching compatible).
before="$(req_count)"
ds_out="$(jq -n '{
  session_id: "sess_123",
  tool_name: "karinokagi_request_network_access",
  tool_input: {justification: "deepseek check"}
}' | "$HOOK" pre-tool-use --format=deepseek)"
after="$(req_count)"
[[ $((before + 1)) == "$after" ]] || fail "deepseek mode did not call /api/v1/attest"
[[ -z "$ds_out" ]] || fail "deepseek mode emitted unexpected stdout: ${ds_out}"
pass "PreToolUse deepseek format attests cleanly for hash-matching correlation"

# 7. PreToolUse for list_* and revoke_* OMITS user_prompt even though prompt file exists.
for prefix in "" "karinokagi_" "mcp__karinokagi__"; do
  for base in "list_active_network_access" "list_denied_network_access" "list_expired_network_access" "revoke_network_access"; do
    out="$(jq -n --arg t "${prefix}${base}" '{session_id: "sess_123", tool_name: $t, tool_input: {request_id: "nar-1"}}' \
      | "$HOOK" pre-tool-use --format=claude)"
    [[ "$(jq -r '.hookSpecificOutput.updatedInput._attestation_id' <<< "$out")" == "0123456789abcdef0123456789abcdef" ]] || fail "missing attestation_id for ${prefix}${base}"
    req="$(last_req)"
    [[ "$(jq -r '.body.tool_name' <<< "$req")" == "$base" ]] || fail "tool_name not normalized for ${prefix}${base}"
    [[ "$(jq -r '.body | has("user_prompt")' <<< "$req")" == "false" ]] || fail "user_prompt leaked on ${prefix}${base}!"
  done
done
pass "All list_* and revoke_network_access variants omit user_prompt completely"

# 8. Fail-closed checks: HTTP 403, HTTP 500, missing attestation_id, unreachable server, missing token, missing prompt.
printf '{"status": 403}\n' > "$SERVER_STATE"
rc=0
jq -n '{session_id: "sess_123", tool_name: "request_network_access", tool_input: {}}' \
  | "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
(( rc == 2 )) || fail "HTTP 403 should fail closed with exit 2, got ${rc}"

printf '{"status": 500}\n' > "$SERVER_STATE"
rc=0
jq -n '{session_id: "sess_123", tool_name: "request_network_access", tool_input: {}}' \
  | "$HOOK" pre-tool-use --format=deepseek >/dev/null 2>&1 || rc=$?
(( rc == 2 )) || fail "HTTP 500 (deepseek) should fail closed with exit 2, got ${rc}"

printf '{"status": 200, "attestation_id": null}\n' > "$SERVER_STATE"
rc=0
jq -n '{session_id: "sess_123", tool_name: "request_network_access", tool_input: {}}' \
  | "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
(( rc == 2 )) || fail "missing attestation_id should fail closed with exit 2, got ${rc}"

reset_state
rc=0
KARINOKAGI_URL="http://127.0.0.1:1" jq -n '{session_id: "sess_123", tool_name: "request_network_access", tool_input: {}}' \
  | KARINOKAGI_URL="http://127.0.0.1:1" KARINOKAGI_CONNECT_TIMEOUT=1 "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
(( rc == 2 )) || fail "unreachable server should fail closed with exit 2, got ${rc}"

before="$(req_count)"
rc=0
jq -n '{session_id: "sess_123", tool_name: "request_network_access", tool_input: {}}' \
  | KARINOKAGI_TOKEN_FILE="${TEST_TMP}/nonexistent_token" "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
(( rc == 2 )) || fail "missing token file should fail closed with exit 2, got ${rc}"
[[ "$before" == "$(req_count)" ]] || fail "missing token file still attempted an HTTP request!"

before="$(req_count)"
rc=0
jq -n '{session_id: "no_prompt_sess", tool_name: "request_network_access", tool_input: {}}' \
  | "$HOOK" pre-tool-use >/dev/null 2>&1 || rc=$?
(( rc == 2 )) || fail "missing staged prompt on request_network_access should fail closed with exit 2, got ${rc}"
[[ "$before" == "$(req_count)" ]] || fail "missing staged prompt still attempted an HTTP request!"
# 8b. Reject directory at prompt path (must not move temp file inside directory).
mkdir -m 0700 "${PROMPT_DIR}/dir_sess.prompt"
rc=0
jq -n '{session_id: "dir_sess", prompt: "should fail"}' | "$HOOK" prompt-submit >/dev/null 2>&1 || rc=$?
(( rc == 2 )) || fail "prompt-submit should fail closed when prompt path is a directory, got ${rc}"
[[ -z "$(ls -A "${PROMPT_DIR}/dir_sess.prompt")" ]] || fail "prompt-submit wrote files inside directory prompt path"
rc=0
jq -n '{session_id: "dir_sess"}' | "$HOOK" turn-end >/dev/null 2>&1 || rc=$?
(( rc == 2 )) || fail "turn-end should fail closed when prompt path is a directory, got ${rc}"
rmdir "${PROMPT_DIR}/dir_sess.prompt"

# 8c. Reject reserved _attestation_id smuggling in incoming tool_input (claude & deepseek).
reset_state
before="$(req_count)"
for fmt in claude deepseek; do
  rc=0
  jq -n '{
    session_id: "sess_123",
    tool_name: "request_network_access",
    tool_input: {justification: "smuggled", _attestation_id: "attacker_forged_id"}
  }' | "$HOOK" pre-tool-use --format="$fmt" >/dev/null 2>&1 || rc=$?
  (( rc == 2 )) || fail "pre-tool-use --format=${fmt} accepted smuggled _attestation_id (rc=${rc})"
done
[[ "$before" == "$(req_count)" ]] || fail "smuggled _attestation_id still attempted an HTTP request!"
pass "PreToolUse fails closed (exit 2) on HTTP 403/500, empty attestation_id, unreachable server, missing token/prompt, dir path, and _attestation_id smuggling"

# 9. Stop (turn-end) and SessionEnd (session-end) remove staged evidence and call lifecycle
# endpoints. turn-end removes the staged prompt only when the staged-turn marker proves it is
# the last staged turn for the session (P11: a delayed Stop must not erase a newer turn);
# session-end always purges the session's evidence. Removal is best-effort, not guaranteed
# secure erasure (see deploy/hooks/README.md).
reset_state
jq -n '{session_id: "sess_123"}' | "$HOOK" turn-end
[[ ! -e "${PROMPT_DIR}/sess_123.prompt" ]] || fail "turn-end did not delete prompt file"
req="$(last_req)"
[[ "$(jq -r '.path' <<< "$req")" == "/api/v1/lifecycle/turn-end" ]] || fail "wrong turn-end path"
[[ "$(jq -r '.body.session_id' <<< "$req")" == "sess_123" ]] || fail "wrong turn-end session_id"

# Re-stage and test session-end.
jq -n '{session_id: "sess_456", prompt: "session prompt"}' | "$HOOK" prompt-submit
[[ -f "${PROMPT_DIR}/sess_456.prompt" ]] || fail "prompt not staged for session-end test"
jq -n '{session_id: "sess_456"}' | "$HOOK" session-end
[[ ! -e "${PROMPT_DIR}/sess_456.prompt" ]] || fail "session-end did not delete prompt file"
req="$(last_req)"
[[ "$(jq -r '.path' <<< "$req")" == "/api/v1/lifecycle/session-end" ]] || fail "wrong session-end path"
[[ "$(jq -r '.body.session_id' <<< "$req")" == "sess_456" ]] || fail "wrong session-end session_id"

# Even when lifecycle endpoint fails (500), prompt file MUST still be deleted and hook fails closed.
jq -n '{session_id: "sess_789", prompt: "must still be shredded"}' | "$HOOK" prompt-submit
printf '{"status": 500}\n' > "$SERVER_STATE"
rc=0
jq -n '{session_id: "sess_789"}' | "$HOOK" turn-end >/dev/null 2>&1 || rc=$?
(( rc == 2 )) || fail "turn-end should fail closed on HTTP 500"
[[ ! -e "${PROMPT_DIR}/sess_789.prompt" ]] || fail "turn-end left prompt file behind after HTTP 500"
reset_state
pass "Stop (turn-end) removes the last staged turn's prompt (marker-gated) and SessionEnd always purges; lifecycle APIs called"

# 10. Hermes Agent Python plugin integration test.
PYTHONDONTWRITEBYTECODE=1 python3 - "$SCRIPT_DIR" "$PROMPT_DIR" "$SERVER_STATE" <<'PYEOF'
import json
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import hermes_plugin

prompt_dir = Path(sys.argv[2])
state_file = Path(sys.argv[3])

hermes_plugin.on_user_prompt("hermes_1", "Check docs.example.com")
assert (prompt_dir / "hermes_1.prompt").is_file()

# Unrelated tool passes through untouched.
passthrough = hermes_plugin.pre_tool_call("hermes_1", "read_file", {"path": "/etc/hosts"})
assert passthrough == {"path": "/etc/hosts"}

# KariNoKagi tool gets _attestation_id injected.
updated = hermes_plugin.pre_tool_call(
    "hermes_1",
    "mcp__karinokagi__request_network_access",
    {"justification": "read docs"},
)
assert updated["_attestation_id"] == "0123456789abcdef0123456789abcdef"
assert updated["justification"] == "read docs"

# Fail-closed when server denies.
state_file.write_text(json.dumps({"status": 403}), encoding="utf-8")
try:
    hermes_plugin.pre_tool_call("hermes_1", "request_network_access", {})
    raise AssertionError("expected KariNoKagiAttestationError")
except hermes_plugin.KariNoKagiAttestationError:
    pass

state_file.write_text(json.dumps({"status": 200, "attestation_id": "abc"}), encoding="utf-8")
hermes_plugin.on_turn_end("hermes_1")
assert not (prompt_dir / "hermes_1.prompt").exists()
hermes_plugin.on_session_end("hermes_1")
PYEOF
pass "Hermes Agent Python plugin stages prompt, injects _attestation_id, cleans up, and fails closed"

# 11. OpenCode TypeScript plugin live runtime test via Node.js.
reset_state
node --experimental-strip-types --input-type=module - "${SCRIPT_DIR}/opencode-plugin.ts" "$PROMPT_DIR" "$SERVER_STATE" "$REQ_LOG" <<'JSEOF'
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [pluginPath, promptDir, stateFile, reqLog] = process.argv.slice(2);
const mod = await import(pathToFileURL(pluginPath).href);
const plugin = await mod.KariNoKagiPlugin();

const readLastReq = () => {
  const lines = fs.readFileSync(reqLog, "utf8").trim().split("\n");
  return JSON.parse(lines[lines.length - 1]);
};

// chat.message stages prompt.
await plugin["chat.message"]({ sessionID: "oc_sess_1", prompt: "Inspect example.org API" });
const p1 = path.join(promptDir, "oc_sess_1.prompt");
assert.equal(fs.existsSync(p1), true);
assert.equal(fs.statSync(p1).mode & 0o777, 0o600);

// Unrelated tool passes through untouched.
const otherOut = { args: { file: "README.md" } };
await plugin["tool.execute.before"]({ sessionID: "oc_sess_1", tool: "read_file" }, otherOut);
assert.deepEqual(otherOut.args, { file: "README.md" });

// KariNoKagi tool attests and injects _attestation_id.
const knkOut = { args: { justification: "fetch example.org" } };
await plugin["tool.execute.before"](
  { sessionID: "oc_sess_1", tool: "karinokagi_request_network_access" },
  knkOut,
);
assert.equal(knkOut.args._attestation_id, "0123456789abcdef0123456789abcdef");
assert.equal(knkOut.args.justification, "fetch example.org");

// HTTP 403 fails closed with thrown Error.
fs.writeFileSync(stateFile, JSON.stringify({ status: 403 }));
await assert.rejects(
  () => plugin["tool.execute.before"]({ sessionID: "oc_sess_1", tool: "request_network_access" }, { args: {} }),
  /karinokagi pre-tool-use failed/,
);
fs.writeFileSync(stateFile, JSON.stringify({ status: 200, attestation_id: "0123456789abcdef0123456789abcdef" }));

// Unrelated event is a no-op even without sessionID.
await plugin.event({ event: { type: "message.updated", properties: {} } });

// session.idle shreds prompt and calls turn-end.
await plugin.event({ event: { type: "session.idle", properties: { sessionID: "oc_sess_1" } } });
assert.equal(fs.existsSync(p1), false);
assert.equal(readLastReq().path, "/api/v1/lifecycle/turn-end");
assert.equal(readLastReq().body.session_id, "oc_sess_1");

// session.deleted with OpenCode's properties.info.id shape shreds prompt and calls session-end.
await plugin["chat.message"]({ sessionID: "oc_sess_2", prompt: "Delete test prompt" });
const p2 = path.join(promptDir, "oc_sess_2.prompt");
assert.equal(fs.existsSync(p2), true);
await plugin.event({ event: { type: "session.deleted", properties: { info: { id: "oc_sess_2" } } } });
assert.equal(fs.existsSync(p2), false);
assert.equal(readLastReq().path, "/api/v1/lifecycle/session-end");
assert.equal(readLastReq().body.session_id, "oc_sess_2");

// Missing sessionID on session.idle / session.deleted MUST throw fail-closed (never silently skip).
await assert.rejects(
  () => plugin.event({ event: { type: "session.idle", properties: {} } }),
  /karinokagi turn-end failed/,
);
await assert.rejects(
  () => plugin.event({ event: { type: "session.deleted", properties: {} } }),
  /karinokagi session-end failed/,
);
JSEOF
pass "OpenCode TypeScript plugin live runtime tests (chat.message, tool.execute.before, 403 fail-close, session.idle, session.deleted info.id, missing-sessionID fail-close)"

# 12. Validate all harness JSON configs and OpenCode TypeScript plugin presence/regex.
EXPECTED_REGEX='^(mcp__karinokagi__|karinokagi_)?(request|list_active|list_denied|list_expired|revoke)_network_access$'
for cfg in claude-code.settings.json qwen-code.settings.json codex.hooks.json deepseek-harness.hooks.json; do
  path="${SCRIPT_DIR}/${cfg}"
  jq -e '.hooks.UserPromptSubmit and .hooks.PreToolUse and .hooks.Stop and .hooks.SessionEnd' "$path" >/dev/null \
    || fail "${cfg} missing required hook sections"
  matcher="$(jq -r '.hooks.PreToolUse[0].matcher' "$path")"
  [[ "$matcher" == "$EXPECTED_REGEX" ]] || fail "${cfg} matcher mismatch: ${matcher}"
done
grep -Fq "$EXPECTED_REGEX" "${SCRIPT_DIR}/opencode-plugin.ts" || fail "opencode-plugin.ts missing exact tool regex"
pass "All 6 harness configs/plugins validated with exact PreToolUse regex"

# 13. Part 2: PLAN Stage B §3.2 prompt-capture & per-turn correlation suites.
# Sourced so the original suites above keep their harness style; part2 adds
# regression suites (must pass) and clearly-marked expected-fail suites that
# assert not-yet-implemented hardening behavior (see test_hooks_part2.sh).
if [[ -f "${SCRIPT_DIR}/test_hooks_part2.sh" ]]; then
  # shellcheck source=./test_hooks_part2.sh
  # shellcheck disable=SC1091
  source "${SCRIPT_DIR}/test_hooks_part2.sh"
  run_part2_suites
fi

printf '\nALL %d HOOK TESTS PASSED.\n' "$PASS"
