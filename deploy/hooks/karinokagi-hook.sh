#!/usr/bin/env bash
# Shared KariNoKagi out-of-band harness hook helper.
#
# Subcommands:
#   prompt-submit   Stage user prompt locally to <prompt_dir>/<session_id>.prompt (0600,
#                   exact-field, size-bounded, zero network) plus a per-session staged-turn
#                   marker <session_id>.turn used by turn-end correlation.
#   pre-tool-use    Attest KariNoKagi MCP tool calls via POST /api/v1/attest (fail-closed).
#   turn-end        Delete the staged prompt only when it is provably the LAST staged turn
#                   for the session (a delayed Stop must not erase a newer turn's prompt),
#                   then call POST /api/v1/lifecycle/turn-end.
#   session-end     Purge ALL staged evidence for the session and call
#                   POST /api/v1/lifecycle/session-end.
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
readonly TOKEN_REGEX='^[A-Za-z0-9._+/=-]+$'

KARINOKAGI_URL="${KARINOKAGI_URL:-http://karinokagi.karinokagi.svc.cluster.local:8080}"
KARINOKAGI_TOKEN_FILE="${KARINOKAGI_TOKEN_FILE:-/var/run/secrets/karinokagi/token}"
KARINOKAGI_PROMPT_DIR="${KARINOKAGI_PROMPT_DIR:-/tmp/karinokagi}"
KARINOKAGI_CONNECT_TIMEOUT="${KARINOKAGI_CONNECT_TIMEOUT:-5}"
KARINOKAGI_MAX_TIME="${KARINOKAGI_MAX_TIME:-15}"
KARINOKAGI_CACERT="${KARINOKAGI_CACERT:-}"

# Prompt size bound enforced at staging (PLAN 3.2.7). Default matches the
# server's maxUserPromptBytes (64 KiB) in internal/identity/attestor.go so an
# oversized prompt is rejected BEFORE staging instead of being transmitted.
KARINOKAGI_MAX_PROMPT_BYTES="${KARINOKAGI_MAX_PROMPT_BYTES:-65536}"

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

prompt_file_for() {
  local sid="$1"
  validate_session_id "$sid"
  printf '%s/%s.prompt' "${KARINOKAGI_PROMPT_DIR%/}" "$sid"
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
  if [[ ! "$cur" =~ ^[0-9]+$ ]] || (( cur < 1 )); then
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
  mv -f -- "$tmp" "$marker_file" || { rm -f -- "$tmp"; die "failed to stage turn marker"; }
}

validate_max_prompt_bytes() {
  if [[ ! "$KARINOKAGI_MAX_PROMPT_BYTES" =~ ^[0-9]+$ ]] || (( KARINOKAGI_MAX_PROMPT_BYTES < 1 )); then
    die "invalid KARINOKAGI_MAX_PROMPT_BYTES: ${KARINOKAGI_MAX_PROMPT_BYTES}"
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
  sid="$(jq -r '(.session_id // .sessionId // "") | if type == "string" then . else "" end' <<< "$payload")" || die "failed to extract session_id"
  if [[ -z "$sid" ]]; then
    sid="${SESSION_ID:-${KARINOKAGI_SESSION_ID:-}}"
  fi
  validate_session_id "$sid"
  printf '%s' "$sid"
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
  local payload sid prompt_file marker_file tmpfile pending size
  validate_max_prompt_bytes
  payload="$(read_payload)" || exit 2
  sid="$(extract_session_id "$payload")" || exit 2

  ensure_prompt_dir
  prompt_file="$(prompt_file_for "$sid")" || exit 2
  marker_file="$(turn_marker_for "$sid")" || exit 2
  if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
    die "refusing to write to symlinked or directory prompt path"
  fi
  if [[ -L "$marker_file" || -d "$marker_file" ]]; then
    die "refusing to write to symlinked or directory turn marker path"
  fi

  # Per-session staged-turn counter (PLAN 3.2.4): turn-end erases the staged
  # prompt only while this counter is exactly 1, so a delayed Stop for an
  # earlier turn cannot erase a newer turn's evidence. Corrupt markers fail
  # closed above (read_pending_turns).
  pending="$(read_pending_turns "$marker_file")" || exit 2
  if (( pending > 0 )); then
    pending=$((pending + 1))
  else
    pending=1
  fi

  tmpfile="$(mktemp "${KARINOKAGI_PROMPT_DIR%/}/.tmp.XXXXXX")"
  trap 'rm -f -- "${tmpfile:-}"' EXIT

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

  # Size bound enforced BEFORE the file becomes the staged prompt (PLAN
  # 3.2.7): nothing is staged, nothing is transmitted. The transient temp
  # file is removed by the EXIT trap on this failure path.
  size="$(wc -c < "$tmpfile" | tr -d '[:space:]')"
  if [[ ! "$size" =~ ^[0-9]+$ ]]; then
    die "failed to measure prompt size"
  fi
  if (( size > KARINOKAGI_MAX_PROMPT_BYTES )); then
    die "prompt exceeds KARINOKAGI_MAX_PROMPT_BYTES=${KARINOKAGI_MAX_PROMPT_BYTES} (${size} bytes); rejected before staging, no network call"
  fi

  # Empty/whitespace-only prompts fail closed (PLAN 3.1.5 / 3.2.6): an empty
  # or blank submission is never staged or transmitted as human evidence.
  if [[ -z "$(tr -d '[:space:]' < "$tmpfile")" ]]; then
    die "empty or whitespace-only user prompt rejected; nothing staged, no network call"
  fi

  chmod 0600 -- "$tmpfile" || die "failed to set 0600 permissions on prompt file"
  if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
    die "refusing to overwrite symlinked or directory prompt path"
  fi
  if grep -Fq -- '--no-target-directory' < <(mv --help 2>&1); then
    mv -f -T -- "$tmpfile" "$prompt_file" || die "failed to stage prompt file"
  else
    mv -f -- "$tmpfile" "$prompt_file" || die "failed to stage prompt file"
  fi
  trap - EXIT

  write_turn_marker "$marker_file" "$pending" || exit 2
}

cmd_pre_tool_use() {
  local format="$1"
  require_cmd jq
  require_cmd curl

  local payload tool_name canonical_tool_name sid tool_input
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

  if ! tool_input="$(jq -ce '(.tool_input // .toolInput // .arguments // .args // {}) | if type == "object" then . else error("tool_input must be object") end' <<< "$payload" 2>/dev/null)"; then
    die "tool_input must be a JSON object"
  fi

  if jq -e 'has("_attestation_id")' >/dev/null 2>&1 <<< "$tool_input"; then
    die "tool_input must not pre-set reserved _attestation_id"
  fi

  local req_body
  if [[ "$canonical_tool_name" == "request_network_access" ]]; then
    ensure_prompt_dir
    local prompt_file
    prompt_file="$(prompt_file_for "$sid")" || exit 2
    if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
      die "refusing to read symlinked or directory prompt path"
    fi
    if [[ ! -f "$prompt_file" || ! -r "$prompt_file" || ! -O "$prompt_file" ]]; then
      die "staged user prompt file missing or invalid for request_network_access"
    fi
    req_body="$(jq -cn \
      --arg tool_name "$canonical_tool_name" \
      --argjson tool_input "$tool_input" \
      --arg session_id "$sid" \
      --rawfile user_prompt "$prompt_file" \
      '{tool_name: $tool_name, tool_input: $tool_input, session_id: $session_id, user_prompt: $user_prompt}')" || die "failed to build attestation request JSON"
  else
    # Explicitly omit user_prompt for list_* and revoke_network_access.
    req_body="$(jq -cn \
      --arg tool_name "$canonical_tool_name" \
      --argjson tool_input "$tool_input" \
      --arg session_id "$sid" \
      '{tool_name: $tool_name, tool_input: $tool_input, session_id: $session_id}')" || die "failed to build attestation request JSON"
  fi

  local resp att_id
  resp="$(post_json "/api/v1/attest" "$req_body")" || exit 2
  if ! att_id="$(jq -er '.attestation_id | select(type == "string" and length > 0)' <<< "$resp" 2>/dev/null)"; then
    die "attestation response missing valid attestation_id"
  fi

  case "$format" in
    claude|qwen|codex)
      jq -cn \
        --argjson tool_input "$tool_input" \
        --arg att_id "$att_id" \
        '{
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "allow",
            updatedInput: ($tool_input + {_attestation_id: $att_id})
          }
        }'
      ;;
    deepseek)
      # DeepSeek Harness ignores updatedInput and correlates via (tool_name, canonical_input_hash).
      ;;
    raw)
      jq -cn \
        --argjson tool_input "$tool_input" \
        --arg att_id "$att_id" \
        '{
          attestation_id: $att_id,
          updated_input: ($tool_input + {_attestation_id: $att_id})
        }'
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

  local payload sid prompt_file marker_file pending req_body
  payload="$(read_payload)" || exit 2
  sid="$(extract_session_id "$payload")" || exit 2

  # Always remove staged evidence before network cleanup so secrets never
  # linger even when the lifecycle endpoint fails. Removal is best-effort,
  # not guaranteed secure erasure (see header caveat).
  if [[ -e "$KARINOKAGI_PROMPT_DIR" || -L "$KARINOKAGI_PROMPT_DIR" ]]; then
    ensure_prompt_dir
    prompt_file="$(prompt_file_for "$sid")" || exit 2
    marker_file="$(turn_marker_for "$sid")" || exit 2

    if [[ "$endpoint" == "session-end" ]]; then
      # Session end always purges ALL staged evidence for this session,
      # regardless of the staged-turn counter (PLAN 3.2.9).
      if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
        die "refusing to operate on symlinked or directory prompt path"
      fi
      shred_prompt_file "$prompt_file"
      if [[ -e "$marker_file" || -L "$marker_file" ]]; then
        if [[ -L "$marker_file" || -d "$marker_file" ]]; then
          die "refusing to operate on symlinked or directory turn marker"
        fi
        rm -f -- "$marker_file" || die "failed to remove turn marker"
      fi
    else
      # turn-end (Stop): erase the staged prompt ONLY when it is provably the
      # last staged turn for this session. A delayed Stop for an earlier turn
      # must not erase a newer turn's prompt (PLAN 3.2.4). Each Stop still
      # legitimately ends exactly one turn, so the counter decrements by one
      # even when deletion is withheld; the residual same-UID check-then-use
      # race is accepted under the PLAN 2.4 impossibility boundary (see
      # deploy/hooks/README.md).
      if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
        die "refusing to operate on symlinked or directory prompt path"
      fi
      if [[ ! -e "$marker_file" && ! -L "$marker_file" ]]; then
        # No marker: provenance of the staged prompt cannot be tied to this
        # turn. Fail closed: leave the evidence in place; session-end or the
        # next submit bounds its lifetime.
        if [[ -f "$prompt_file" ]]; then
          printf 'karinokagi-hook: WARNING: no turn marker for session %s; leaving staged prompt in place (session-end will purge it)\n' "$sid" >&2
        fi
      else
        if [[ -L "$marker_file" || -d "$marker_file" ]]; then
          die "refusing to operate on symlinked or directory turn marker"
        fi
        pending="$(read_pending_turns "$marker_file")" || exit 2
        if (( pending > 1 )); then
          # A newer turn was staged after this turn's prompt; this Stop may
          # be delayed. Record that one turn ended but keep the possibly-
          # newer evidence (PLAN 3.2.4).
          write_turn_marker "$marker_file" "$((pending - 1))" || exit 2
          printf 'karinokagi-hook: WARNING: newer turn staging detected for session %s; turn-end left the staged prompt in place\n' "$sid" >&2
        else
          shred_prompt_file "$prompt_file"
          rm -f -- "$marker_file" || die "failed to remove turn marker"
        fi
      fi
    fi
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
