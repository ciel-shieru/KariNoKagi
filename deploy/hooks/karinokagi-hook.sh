#!/usr/bin/env bash
# Shared KariNoKagi out-of-band harness hook helper.
#
# Subcommands:
#   prompt-submit   Stage user prompt locally to /tmp/karinokagi/<session_id>.prompt (0600, zero network).
#   pre-tool-use    Attest KariNoKagi MCP tool calls via POST /api/v1/attest (fail-closed).
#   turn-end        Shred/remove prompt file and call POST /api/v1/lifecycle/turn-end.
#   session-end     Shred/remove prompt file and call POST /api/v1/lifecycle/session-end.
#
# Options:
#   --format=<claude|qwen|codex|deepseek|raw>   Output format for pre-tool-use (default: claude).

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
  local payload sid prompt_file tmpfile
  payload="$(read_payload)" || exit 2
  sid="$(extract_session_id "$payload")" || exit 2

  ensure_prompt_dir
  prompt_file="$(prompt_file_for "$sid")" || exit 2
  if [[ -L "$prompt_file" || -d "$prompt_file" ]]; then
    die "refusing to write to symlinked or directory prompt path"
  fi

  tmpfile="$(mktemp "${KARINOKAGI_PROMPT_DIR%/}/.tmp.XXXXXX")"
  trap 'rm -f -- "${tmpfile:-}"' EXIT

  if ! jq -ej '(.prompt // .user_prompt // .message // .input.prompt // null) | if type == "string" then . else error("missing string prompt") end' <<< "$payload" > "$tmpfile" 2>/dev/null; then
    die "missing or non-string user prompt in payload"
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

  local payload sid prompt_file req_body
  payload="$(read_payload)" || exit 2
  sid="$(extract_session_id "$payload")" || exit 2

  # Always shred/remove any staged prompt before network cleanup so secrets never linger.
  if [[ -e "$KARINOKAGI_PROMPT_DIR" || -L "$KARINOKAGI_PROMPT_DIR" ]]; then
    ensure_prompt_dir
    prompt_file="$(prompt_file_for "$sid")" || exit 2
    shred_prompt_file "$prompt_file"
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
