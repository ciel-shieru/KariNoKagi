#!/usr/bin/env bash
# Shared KariNoKagi out-of-band harness hook helper.
#
# Subcommands:
#   prompt-submit   Stage user prompt locally to <prompt_dir>/<session_id>.prompt
#                   (unkeyed, with <session_id>.turn counter) or
#                   <prompt_dir>/<session_id>@<turn_id>.prompt (keyed per-turn
#                   isolation), 0600, exact-field, size-bounded, zero network.
#   pre-tool-use    Attest KariNoKagi MCP tool calls via POST /api/v1/attest (fail-closed),
#                   re-validating staged prompt size/content under lock before reading.
#   turn-end        Delete the targeted turn's staged prompt (strictly <sid>@<tid>.prompt
#                   when keyed, or marker-gated / unambiguous single-keyed when unkeyed),
#                   then call POST /api/v1/lifecycle/turn-end.
#   session-end     Purge ALL staged evidence for the session (unkeyed, all @-keyed turns,
#                   and turn marker) and call POST /api/v1/lifecycle/session-end.
#
# Options:
#   --format=<claude|qwen|codex|deepseek|raw>   Output format for pre-tool-use (default: claude).
#
# Deletion caveat: overwrite+unlink of staged prompts is best-effort removal,
# NOT guaranteed secure erasure (shred semantics do not hold on SSD, copy-on-write,
# overlay, or memory-backed filesystems). The real controls are minimal persistence,
# 0700/0600 permissions, bounded lifetime, and RAM-only server-side storage; see
# deploy/hooks/README.md.

set -euo pipefail
shopt -s inherit_errexit
umask 077

readonly KARINOKAGI_TOOL_REGEX='^(mcp__karinokagi__|karinokagi_)?(request|list_active|list_denied|list_expired|revoke)_network_access$'
readonly SESSION_ID_REGEX='^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
readonly TURN_ID_REGEX='^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
readonly TOKEN_REGEX='^[A-Za-z0-9._+/=-]+$'

KARINOKAGI_URL="${KARINOKAGI_URL:-http://karinokagi.karinokagi.svc.cluster.local:8080}"
KARINOKAGI_TOKEN_FILE="${KARINOKAGI_TOKEN_FILE:-/var/run/secrets/karinokagi/token}"
KARINOKAGI_PROMPT_DIR="${KARINOKAGI_PROMPT_DIR:-/tmp/karinokagi}"
KARINOKAGI_CONNECT_TIMEOUT="${KARINOKAGI_CONNECT_TIMEOUT:-5}"
KARINOKAGI_MAX_TIME="${KARINOKAGI_MAX_TIME:-15}"
KARINOKAGI_CACERT="${KARINOKAGI_CACERT:-}"

# Prompt size bound enforced at staging and re-checked at attestation (PLAN 3.2.7).
# Default matches the server's maxUserPromptBytes (64 KiB) in
# internal/identity/attestor.go so an oversized prompt is rejected BEFORE staging
# or transmission.
KARINOKAGI_MAX_PROMPT_BYTES="${KARINOKAGI_MAX_PROMPT_BYTES:-65536}"

# Script-level lock and temp-file state managed by cleanup_on_exit.
PROMPT_LOCK_MODE=""
PROMPT_LOCK_DIR=""
ACTIVE_TMPFILE=""

# Exit code 2 explicitly blocks tool execution in Claude Code / Qwen Code / Codex.
die() {
  printf 'karinokagi-hook: ERROR: %s\n' "$*" >&2
  exit 2
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

validate_url() {
  local url="${KARINOKAGI_URL%/}"
  if [[ ! "$url" =~ ^https?://[^[:space:][:cntrl:]]+$ ]]; then
    die "invalid KARINOKAGI_URL"
  fi
  KARINOKAGI_URL="$url"
}

validate_session_id() {
  local sid="${1:-}"
  if [[ -z "$sid" ]]; then
    die "missing session_id"
  fi
  if [[ "$sid" == *"/"* || "$sid" == *"\\"* || "$sid" == *".."* ]]; then
    die "invalid session_id: path traversal characters rejected"
  fi
  if [[ ! "$sid" =~ $SESSION_ID_REGEX ]]; then
    die "invalid session_id: must match ${SESSION_ID_REGEX}"
  fi
}

validate_turn_id() {
  local tid="${1:-}"
  if [[ -z "$tid" ]]; then
    die "missing turn_id"
  fi
  if [[ "$tid" == *"/"* || "$tid" == *"\\"* || "$tid" == *".."* ]]; then
    die "invalid turn_id: path traversal characters rejected"
  fi
  if [[ ! "$tid" =~ $TURN_ID_REGEX ]]; then
    die "invalid turn_id: must match ${TURN_ID_REGEX}"
  fi
}

ensure_prompt_dir() {
  local dir="$KARINOKAGI_PROMPT_DIR"
  if [[ -z "$dir" || "$dir" == "/" ]]; then
    die "invalid KARINOKAGI_PROMPT_DIR"
  fi
  if [[ -L "$dir" ]]; then
    die "prompt directory must not be a symlink: $dir"
  fi
  if [[ ! -e "$dir" ]]; then
    mkdir -p -- "$dir" || die "failed to create prompt directory"
  fi
  if [[ ! -d "$dir" || -L "$dir" || ! -O "$dir" ]]; then
    die "prompt directory failed ownership/type check: $dir"
  fi
  chmod 0700 -- "$dir" || die "failed to chmod prompt directory"
}

# Acquires a process-serialized exclusive lock on <prompt_dir>/.karinokagi.lock
# (never unlinked, preventing flock inode races). Falls back to atomic mkdir
# spin-lock (10s timeout) when flock is unavailable. ALWAYS release before HTTP.
acquire_prompt_lock() {
  local lock_file="${KARINOKAGI_PROMPT_DIR%/}/.karinokagi.lock"
  if [[ -L "$lock_file" || -d "$lock_file" ]]; then
    die "refusing to use symlinked or directory prompt lock path"
  fi
  if [[ -e "$lock_file" && ! -O "$lock_file" ]]; then
    die "prompt lock file failed ownership check"
  fi

  if command -v flock >/dev/null 2>&1; then
    exec 9>>"$lock_file" || die "failed to open prompt lock file"
    if [[ -L "$lock_file" || -d "$lock_file" || ! -O "$lock_file" ]]; then
      exec 9>&- 2>/dev/null || true
      die "prompt lock file failed type/ownership check"
    fi
    chmod 0600 -- "$lock_file" || {
      exec 9>&- 2>/dev/null || true
      die "failed to chmod prompt lock file"
    }
    if ! flock -x -w 10 9; then
      exec 9>&- 2>/dev/null || true
      die "timed out acquiring prompt lock"
    fi
    PROMPT_LOCK_MODE="flock"
  else
    local lock_dir="${lock_file}.d"
    local attempts=0
    while true; do
      if [[ -L "$lock_dir" ]]; then
        die "refusing to use symlinked fallback lock path"
      fi
      if [[ -e "$lock_dir" && ! -d "$lock_dir" ]]; then
        die "non-directory exists at fallback lock path"
      fi
      if [[ -d "$lock_dir" && ! -O "$lock_dir" ]]; then
        die "fallback lock directory failed ownership check"
      fi
      if mkdir -- "$lock_dir" 2>/dev/null; then
        chmod 0700 -- "$lock_dir" 2>/dev/null || true
        PROMPT_LOCK_DIR="$lock_dir"
        PROMPT_LOCK_MODE="mkdir"
        break
      fi
      attempts=$((attempts + 1))
      if (( attempts >= 200 )); then
        die "timed out acquiring prompt lock"
      fi
      sleep 0.05
    done
  fi
}

release_prompt_lock() {
  case "${PROMPT_LOCK_MODE:-}" in
    flock)
      flock -u 9 2>/dev/null || true
      exec 9>&- 2>/dev/null || true
      PROMPT_LOCK_MODE=""
      ;;
    mkdir)
      if [[ -n "${PROMPT_LOCK_DIR:-}" && -d "$PROMPT_LOCK_DIR" && ! -L "$PROMPT_LOCK_DIR" ]]; then
        rmdir -- "$PROMPT_LOCK_DIR" 2>/dev/null || true
      fi
      PROMPT_LOCK_DIR=""
      PROMPT_LOCK_MODE=""
      ;;
    *)
      ;;
  esac
}

cleanup_on_exit() {
  if [[ -n "${ACTIVE_TMPFILE:-}" ]]; then
    rm -f -- "$ACTIVE_TMPFILE" 2>/dev/null || true
    ACTIVE_TMPFILE=""
  fi
  release_prompt_lock
}
trap cleanup_on_exit EXIT

mv_no_target_dir() {
  local src="$1" dst="$2" err_msg="$3"
  if grep -Fq -- '--no-target-directory' < <(mv --help 2>&1); then
    mv -f -T -- "$src" "$dst" || die "$err_msg"
  else
    mv -f -- "$src" "$dst" || die "$err_msg"
  fi
}

prompt_file_for() {
  local sid="$1"
  local tid="${2:-}"
  validate_session_id "$sid"
  if [[ -n "$tid" ]]; then
    validate_turn_id "$tid"
    printf '%s/%s@%s.prompt' "${KARINOKAGI_PROMPT_DIR%/}" "$sid" "$tid"
  else
    printf '%s/%s.prompt' "${KARINOKAGI_PROMPT_DIR%/}" "$sid"
  fi
}

turn_marker_for() {
  local sid="$1"
  validate_session_id "$sid"
  printf '%s/%s.turn' "${KARINOKAGI_PROMPT_DIR%/}" "$sid"
}

# Reads the per-session staged-turn counter (PLAN 3.2.4). Prints 0 when the
# marker is absent; fails closed on symlinked, directory, or corrupt markers.
read_pending_turns() {
  local marker_file="$1"
  local cur=""
  if [[ ! -e "$marker_file" && ! -L "$marker_file" ]]; then
    printf '0'
    return 0
  fi
  if [[ -L "$marker_file" || -d "$marker_file" ]]; then
    die "refusing to operate on symlinked or directory turn marker"
  fi
  cur="$(cat "$marker_file" 2>/dev/null || true)"
  if [[ ! "$cur" =~ ^[1-9][0-9]*$ ]]; then
    die "corrupt turn marker for session; refusing to continue"
  fi
  printf '%s' "$cur"
}

# Atomically writes the staged-turn counter (mktemp + rename inside the 0700
# prompt directory; 0600).
write_turn_marker() {
  local marker_file="$1" pending="$2" tmp
  tmp="$(mktemp "${KARINOKAGI_PROMPT_DIR%/}/.tmp.XXXXXX")" || die "failed to create turn marker temp file"
  if ! printf '%s\n' "$pending" > "$tmp"; then
    rm -f -- "$tmp"
    die "failed to write turn marker"
  fi
  chmod 0600 -- "$tmp" || { rm -f -- "$tmp"; die "failed to set 0600 permissions on turn marker"; }
  if grep -Fq -- '--no-target-directory' < <(mv --help 2>&1); then
    mv -f -T -- "$tmp" "$marker_file" || { rm -f -- "$tmp"; die "failed to stage turn marker"; }
  else
    mv -f -- "$tmp" "$marker_file" || { rm -f -- "$tmp"; die "failed to stage turn marker"; }
  fi
}

validate_max_prompt_bytes() {
  if [[ ! "$KARINOKAGI_MAX_PROMPT_BYTES" =~ ^[1-9][0-9]*$ ]]; then
    die "invalid KARINOKAGI_MAX_PROMPT_BYTES: ${KARINOKAGI_MAX_PROMPT_BYTES}"
  fi
}

# Shared size & non-empty/non-whitespace validation enforced BOTH before
# staging in cmd_prompt_submit AND under lock before attestation in
# cmd_pre_tool_use (PLAN 3.1.5 / 3.2.6 / 3.2.7).
validate_prompt_file_content() {
  local file="$1" size
  validate_max_prompt_bytes
  size="$(wc -c < "$file" | tr -d '[:space:]')"
  if [[ ! "$size" =~ ^[0-9]+$ ]]; then
    die "failed to measure prompt size"
  fi
  if (( size > KARINOKAGI_MAX_PROMPT_BYTES )); then
    die "prompt exceeds KARINOKAGI_MAX_PROMPT_BYTES=${KARINOKAGI_MAX_PROMPT_BYTES} (${size} bytes); rejected, no network call"
  fi
  if (( size == 0 )) || [[ -z "$(tr -d '[:space:]' < "$file")" ]]; then
    die "empty or whitespace-only user prompt rejected; no network call"
  fi
}

read_token() {
  local token_file="$KARINOKAGI_TOKEN_FILE"
  if [[ ! -f "$token_file" || ! -r "$token_file" ]]; then
    die "token file missing or unreadable: $token_file"
  fi
  local token
  token="$(tr -d '\r\n' < "$token_file")" || die "failed to read token file"
  if [[ -z "$token" ]]; then
    die "token file is empty"
  fi
  if [[ ! "$token" =~ $TOKEN_REGEX ]]; then
    die "token contains disallowed characters"
  fi
  printf '%s' "$token"
}

# Sends a POST request with JSON body on stdin ($2) to path ($1), passing the
# Bearer token via file descriptor 3 so it never appears in /proc/<pid>/cmdline.
post_json() {
  local path="$1"
  local body="$2"
  local token
  token="$(read_token)" || exit 2
  validate_url

  local -a curl_args=(
    -fsS
    --connect-timeout "$KARINOKAGI_CONNECT_TIMEOUT"
    --max-time "$KARINOKAGI_MAX_TIME"
    -X POST
    -H "Content-Type: application/json"
    --config /dev/fd/3
    --data-binary @-
  )
  if [[ -n "$KARINOKAGI_CACERT" ]]; then
    curl_args+=(--cacert "$KARINOKAGI_CACERT")
  fi

  local resp=""
  local rc=0
  exec 3<<<"header = \"Authorization: Bearer ${token}\""
  resp="$(printf '%s' "$body" | curl "${curl_args[@]}" "${KARINOKAGI_URL}${path}")" || rc=$?
  exec 3<&-

  if (( rc != 0 )); then
    die "HTTP POST ${path} failed (curl exit ${rc})"
  fi
  printf '%s' "$resp"
}

read_payload() {
  local raw=""
  if [[ ! -t 0 ]]; then
    raw="$(cat)"
  fi
  if [[ -z "$raw" ]]; then
    raw="{}"
  fi
  if ! jq -e 'type == "object"' >/dev/null 2>&1 <<< "$raw"; then
    die "stdin payload must be a valid JSON object"
  fi
  printf '%s' "$raw"
}

extract_session_id() {
  local payload="$1"
  local sid
  if ! sid="$(jq -r '
    (
      if (has("session_id") and .session_id != null) then .session_id
      elif (has("sessionId") and .sessionId != null) then .sessionId
      else null
      end
    )
    | if . == null then ""
      elif type == "string" then
        if (contains("\u0000") or contains("\n") or contains("\r")) then error("session_id contains control character")
        else .
        end
      else error("session_id must be a string")
      end
  ' <<< "$payload" 2>/dev/null)"; then
    die "invalid session_id: must be a string without control characters"
  fi
  if [[ -z "$sid" ]]; then
    sid="${SESSION_ID:-${KARINOKAGI_SESSION_ID:-}}"
  fi
  validate_session_id "$sid"
  printf '%s' "$sid"
}

# Extracts an optional per-turn identifier from the first non-null key among
# .turn_id, .turnId, .message_id, .messageID. Fails closed (exit 2) if the
# present key is not a string or fails TURN_ID_REGEX; prints empty string when
# absent, null, or "".
extract_turn_id() {
  local payload="$1"
  local tid=""
  if ! tid="$(jq -r '
    (
      if (has("turn_id") and .turn_id != null) then .turn_id
      elif (has("turnId") and .turnId != null) then .turnId
      elif (has("message_id") and .message_id != null) then .message_id
      elif (has("messageID") and .messageID != null) then .messageID
      else null
      end
    )
    | if . == null then ""
      elif type == "string" then
        if (contains("\u0000") or contains("\n") or contains("\r")) then error("turn_id contains control character")
        else .
        end
      else error("turn_id must be a string")
      end
  ' <<< "$payload" 2>/dev/null)"; then
    die "invalid turn_id: must be a string without control characters"
  fi
  if [[ -n "$tid" ]]; then
    validate_turn_id "$tid"
  fi
  printf '%s' "$tid"
}

# Best-effort overwrite + unlink. NOTE: this does NOT guarantee secure deletion
# on SSD, copy-on-write, overlay, or memory-backed filesystems (see header
# caveat). The primary controls are minimal persistence, 0700/0600 permissions,
# and bounded lifetime.
shred_prompt_file() {
  local prompt_file="$1"
  if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
    die "refusing to operate on symlinked or directory prompt path"
  fi
  if [[ -f "$prompt_file" ]]; then
    if [[ ! -O "$prompt_file" ]]; then
      die "refusing to remove prompt file not owned by current user"
    fi
    if command -v shred >/dev/null 2>&1; then
      shred -u -n 1 -- "$prompt_file" 2>/dev/null || {
        : > "$prompt_file"
        rm -f -- "$prompt_file"
      }
    else
      : > "$prompt_file"
      rm -f -- "$prompt_file"
    fi
  fi
  if [[ -e "$prompt_file" || -L "$prompt_file" ]]; then
    die "failed to remove prompt file"
  fi
}

cmd_prompt_submit() {
  require_cmd jq
  local payload sid tid prompt_file marker_file tmpfile pending
  validate_max_prompt_bytes
  payload="$(read_payload)" || exit 2
  sid="$(extract_session_id "$payload")" || exit 2
  tid="$(extract_turn_id "$payload")" || exit 2

  ensure_prompt_dir

  tmpfile="$(mktemp "${KARINOKAGI_PROMPT_DIR%/}/.tmp.XXXXXX")"
  ACTIVE_TMPFILE="$tmpfile"

  # Audited per-harness mapping (PLAN 5.7): Claude-family UserPromptSubmit
  # payloads carry the human prompt in the exact top-level "prompt" field
  # (Claude Code documents it; Qwen Code / Codex / DeepSeek Harness wiring and
  # the Hermes/OpenCode adapters feed the shared hook the same field). The
  # former assistant-ish fallbacks (.message, .input.prompt, ...) are
  # deliberately NOT consulted: attesting model output or stale message text
  # as human intent is forbidden (PLAN 2.8 / 3.2.2 / 3.2.10). An absent or
  # non-string field fails closed.
  if ! jq -ej '.prompt | if type == "string" then . else error("missing string prompt") end' <<< "$payload" > "$tmpfile" 2>/dev/null; then
    die "missing or non-string user prompt in payload"
  fi

  # Size and non-empty/non-whitespace bounds enforced BEFORE staging (PLAN
  # 3.1.5 / 3.2.6 / 3.2.7): nothing is staged, nothing is transmitted. The
  # transient temp file is removed by cleanup_on_exit on failure.
  validate_prompt_file_content "$tmpfile"
  chmod 0600 -- "$tmpfile" || die "failed to set 0600 permissions on prompt file"

  acquire_prompt_lock
  if [[ -n "$tid" ]]; then
    # Keyed per-turn isolation: <sid>@<tid>.prompt is mathematically disjoint
    # from <other_sid>.prompt and sibling turns.
    prompt_file="$(prompt_file_for "$sid" "$tid")" || exit 2
    if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
      die "refusing to write to symlinked or directory prompt path"
    fi
    mv_no_target_dir "$tmpfile" "$prompt_file" "failed to stage prompt file"
    ACTIVE_TMPFILE=""
  else
    prompt_file="$(prompt_file_for "$sid")" || exit 2
    marker_file="$(turn_marker_for "$sid")" || exit 2
    if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
      die "refusing to write to symlinked or directory prompt path"
    fi
    if [[ -L "$marker_file" || -d "$marker_file" ]]; then
      die "refusing to write to symlinked or directory turn marker path"
    fi

    # Per-session staged-turn counter (PLAN 3.2.4) serialized under lock:
    # turn-end erases the staged prompt only while this counter is exactly 1,
    # so a delayed Stop for an earlier turn cannot erase a newer turn's evidence.
    pending="$(read_pending_turns "$marker_file")" || exit 2
    pending=$((pending + 1))

    mv_no_target_dir "$tmpfile" "$prompt_file" "failed to stage prompt file"
    ACTIVE_TMPFILE=""
    write_turn_marker "$marker_file" "$pending" || exit 2
  fi
  release_prompt_lock
}

cmd_pre_tool_use() {
  local format="$1"
  require_cmd jq
  require_cmd curl

  local payload tool_name canonical_tool_name sid tid tool_input
  payload="$(read_payload)" || exit 2

  tool_name="$(jq -r '(.tool_name // .toolName // .name // "") | if type == "string" then . else "" end' <<< "$payload")" || die "failed to parse tool_name"
  if [[ -z "$tool_name" ]]; then
    die "missing tool_name in PreToolUse payload"
  fi

  # Ignore unrelated tools cleanly with zero network traffic.
  if [[ ! "$tool_name" =~ $KARINOKAGI_TOOL_REGEX ]]; then
    exit 0
  fi

  canonical_tool_name="${tool_name#mcp__karinokagi__}"
  canonical_tool_name="${canonical_tool_name#karinokagi_}"

  sid="$(extract_session_id "$payload")" || exit 2
  tid="$(extract_turn_id "$payload")" || exit 2

  if ! tool_input="$(jq -ce '(.tool_input // .toolInput // .arguments // .args // {}) | if type == "object" then . else error("tool_input must be object") end' <<< "$payload" 2>/dev/null)"; then
    die "tool_input must be a JSON object"
  fi

  if jq -e 'has("_attestation_id")' >/dev/null 2>&1 <<< "$tool_input"; then
    die "tool_input must not pre-set reserved _attestation_id"
  fi

  local req_body
  if [[ "$canonical_tool_name" == "request_network_access" ]]; then
    ensure_prompt_dir
    acquire_prompt_lock
    local prompt_file=""
    if [[ -n "$tid" ]]; then
      prompt_file="$(prompt_file_for "$sid" "$tid")" || exit 2
    else
      local unkeyed_file keyed_path has_unkeyed=0 prev_nullglob=0 total_candidates=0
      local -a keyed_files=()
      unkeyed_file="$(prompt_file_for "$sid")" || exit 2
      if [[ -L "$unkeyed_file" || -d "$unkeyed_file" ]]; then
        die "refusing to read symlinked or directory prompt path"
      fi
      if [[ -e "$unkeyed_file" ]]; then
        has_unkeyed=1
      fi
      if shopt -q nullglob; then
        prev_nullglob=1
      else
        shopt -s nullglob
      fi
      for keyed_path in "${KARINOKAGI_PROMPT_DIR%/}/${sid}"@*.prompt; do
        if [[ -L "$keyed_path" || -d "$keyed_path" ]]; then
          die "refusing to read symlinked or directory keyed prompt path"
        fi
        keyed_files+=("$keyed_path")
      done
      if (( prev_nullglob == 0 )); then
        shopt -u nullglob
      fi

      total_candidates=$((has_unkeyed + ${#keyed_files[@]}))
      if (( total_candidates == 0 )); then
        die "staged user prompt file missing or invalid for request_network_access"
      elif (( total_candidates >= 2 )); then
        die "ambiguous concurrent active turns for session ${sid}; supply turn_id"
      elif (( has_unkeyed == 1 )); then
        prompt_file="$unkeyed_file"
      else
        prompt_file="${keyed_files[0]}"
      fi
    fi

    if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
      die "refusing to read symlinked or directory prompt path"
    fi
    if [[ ! -f "$prompt_file" || ! -r "$prompt_file" || ! -O "$prompt_file" ]]; then
      die "staged user prompt file missing or invalid for request_network_access"
    fi
    validate_prompt_file_content "$prompt_file"
    # Pipe tool_input via stdin (never --argjson argv) to avoid MAX_ARG_STRLEN.
    req_body="$(jq -c \
      --arg tool_name "$canonical_tool_name" \
      --arg session_id "$sid" \
      --rawfile user_prompt "$prompt_file" \
      '{tool_name: $tool_name, tool_input: ., session_id: $session_id, user_prompt: $user_prompt}' <<< "$tool_input")" || die "failed to build attestation request JSON"
    release_prompt_lock
  else
    # Explicitly omit user_prompt for list_* and revoke_network_access.
    req_body="$(jq -c \
      --arg tool_name "$canonical_tool_name" \
      --arg session_id "$sid" \
      '{tool_name: $tool_name, tool_input: ., session_id: $session_id}' <<< "$tool_input")" || die "failed to build attestation request JSON"
  fi

  local resp att_id
  resp="$(post_json "/api/v1/attest" "$req_body")" || exit 2
  if ! att_id="$(jq -er '.attestation_id | select(type == "string" and length > 0)' <<< "$resp" 2>/dev/null)"; then
    die "attestation response missing valid attestation_id"
  fi

  case "$format" in
    claude|qwen|codex)
      jq -c \
        --arg att_id "$att_id" \
        '{
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "allow",
            updatedInput: (. + {_attestation_id: $att_id})
          }
        }' <<< "$tool_input"
      ;;
    deepseek)
      # DeepSeek Harness ignores updatedInput and correlates via (tool_name, canonical_input_hash).
      ;;
    raw)
      jq -c \
        --arg att_id "$att_id" \
        '{
          attestation_id: $att_id,
          updated_input: (. + {_attestation_id: $att_id})
        }' <<< "$tool_input"
      ;;
    *)
      die "unsupported output format: $format"
      ;;
  esac
}

cmd_lifecycle() {
  local endpoint="$1"
  require_cmd jq
  require_cmd curl

  local payload sid tid prompt_file marker_file pending req_body
  payload="$(read_payload)" || exit 2
  sid="$(extract_session_id "$payload")" || exit 2
  tid="$(extract_turn_id "$payload")" || exit 2

  # Always remove staged evidence before network cleanup so secrets never
  # linger even when the lifecycle endpoint fails. Removal is best-effort,
  # not guaranteed secure erasure (see header caveat).
  if [[ -e "$KARINOKAGI_PROMPT_DIR" || -L "$KARINOKAGI_PROMPT_DIR" ]]; then
    ensure_prompt_dir
    acquire_prompt_lock
    prompt_file="$(prompt_file_for "$sid")" || exit 2
    marker_file="$(turn_marker_for "$sid")" || exit 2

    if [[ "$endpoint" == "session-end" ]]; then
      # Session end always purges ALL staged evidence for this session
      # (unkeyed, all @-keyed turns, and marker), regardless of counter (PLAN 3.2.9).
      if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
        die "refusing to operate on symlinked or directory prompt path"
      fi
      shred_prompt_file "$prompt_file"

      local keyed_path prev_nullglob=0
      if shopt -q nullglob; then
        prev_nullglob=1
      else
        shopt -s nullglob
      fi
      for keyed_path in "${KARINOKAGI_PROMPT_DIR%/}/${sid}"@*.prompt; do
        if [[ -L "$keyed_path" || -d "$keyed_path" ]]; then
          die "refusing to operate on symlinked or directory keyed prompt path"
        fi
        shred_prompt_file "$keyed_path"
      done
      if (( prev_nullglob == 0 )); then
        shopt -u nullglob
      fi

      if [[ -e "$marker_file" || -L "$marker_file" ]]; then
        if [[ -L "$marker_file" || -d "$marker_file" ]]; then
          die "refusing to operate on symlinked or directory turn marker"
        fi
        rm -f -- "$marker_file" || die "failed to remove turn marker"
      fi
    else
      # turn-end (Stop):
      if [[ -n "$tid" ]]; then
        # Keyed turn-end: shred ONLY <sid>@<tid>.prompt, leaving sibling turns
        # and <sid>.prompt intact.
        local keyed_prompt_file
        keyed_prompt_file="$(prompt_file_for "$sid" "$tid")" || exit 2
        if [[ -L "$keyed_prompt_file" || -d "$keyed_prompt_file" ]]; then
          die "refusing to operate on symlinked or directory prompt path"
        fi
        shred_prompt_file "$keyed_prompt_file"
      else
        # Unkeyed turn-end: validate unkeyed, marker, and all keyed paths first.
        if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
          die "refusing to operate on symlinked or directory prompt path"
        fi
        if [[ -L "$marker_file" || -d "$marker_file" ]]; then
          die "refusing to operate on symlinked or directory turn marker"
        fi
        local keyed_path prev_nullglob=0
        local -a keyed_files=()
        if shopt -q nullglob; then
          prev_nullglob=1
        else
          shopt -s nullglob
        fi
        for keyed_path in "${KARINOKAGI_PROMPT_DIR%/}/${sid}"@*.prompt; do
          if [[ -L "$keyed_path" || -d "$keyed_path" ]]; then
            die "refusing to operate on symlinked or directory keyed prompt path"
          fi
          keyed_files+=("$keyed_path")
        done
        if (( prev_nullglob == 0 )); then
          shopt -u nullglob
        fi

        if [[ -e "$prompt_file" || -e "$marker_file" ]]; then
          # Unkeyed turn counter logic (PLAN 3.2.4): erase the staged prompt ONLY
          # when it is provably the last staged turn for this session.
          if [[ ! -e "$marker_file" && ! -L "$marker_file" ]]; then
            if [[ -f "$prompt_file" ]]; then
              printf 'karinokagi-hook: WARNING: no turn marker for session %s; leaving staged prompt in place (session-end will purge it)\n' "$sid" >&2
            fi
          else
            pending="$(read_pending_turns "$marker_file")" || exit 2
            if (( pending > 1 )); then
              write_turn_marker "$marker_file" "$((pending - 1))" || exit 2
              printf 'karinokagi-hook: WARNING: newer turn staging detected for session %s; turn-end left the staged prompt in place\n' "$sid" >&2
            else
              shred_prompt_file "$prompt_file"
              rm -f -- "$marker_file" || die "failed to remove turn marker"
            fi
          fi
        elif (( ${#keyed_files[@]} == 1 )); then
          shred_prompt_file "${keyed_files[0]}"
        elif (( ${#keyed_files[@]} >= 2 )); then
          printf 'karinokagi-hook: WARNING: multiple keyed turns active for session %s; unkeyed turn-end left staged prompts in place (keyed turn-end or session-end will purge them)\n' "$sid" >&2
        fi
      fi
    fi
    release_prompt_lock
  fi

  req_body="$(jq -cn --arg session_id "$sid" '{session_id: $session_id}')" || die "failed to build lifecycle request JSON"
  post_json "/api/v1/lifecycle/${endpoint}" "$req_body" >/dev/null || exit 2
}

main() {
  local subcmd="${1:-}"
  shift || true

  local format="claude"
  while (( $# > 0 )); do
    case "$1" in
      --format=*)
        format="${1#--format=}"
        ;;
      --format)
        shift || die "--format requires a value"
        format="${1:-}"
        ;;
      *)
        die "unknown option: $1"
        ;;
    esac
    shift
  done

  case "$subcmd" in
    prompt-submit)
      cmd_prompt_submit
      ;;
    pre-tool-use)
      cmd_pre_tool_use "$format"
      ;;
    turn-end)
      cmd_lifecycle "turn-end"
      ;;
    session-end)
      cmd_lifecycle "session-end"
      ;;
    *)
      die "usage: karinokagi-hook.sh <prompt-submit|pre-tool-use|turn-end|session-end> [--format=<claude|qwen|codex|deepseek|raw>]"
      ;;
  esac
}

main "$@"
