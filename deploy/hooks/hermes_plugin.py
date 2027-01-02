"""Hermes Agent plugin for KariNoKagi out-of-band hook attestation.

Delegates all prompt staging, attestation, and lifecycle revocation to the shared
karinokagi-hook.sh helper via argv-only subprocess invocation (no shell interpolation)
and fails closed on any error.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

TOOL_REGEX = re.compile(
    r"^(mcp__karinokagi__|karinokagi_)?(request|list_active|list_denied|list_expired|revoke)_network_access$"
)

DEFAULT_HOOK_SCRIPT = os.environ.get(
    "KARINOKAGI_HOOK_SCRIPT",
    str(Path(__file__).resolve().with_name("karinokagi-hook.sh")),
)


class KariNoKagiAttestationError(RuntimeError):
    """Raised when KariNoKagi hook attestation or lifecycle enforcement fails."""


def _run_hook(subcommand: str, payload: dict[str, Any], *extra_args: str) -> str:
    hook_script = os.environ.get("KARINOKAGI_HOOK_SCRIPT", DEFAULT_HOOK_SCRIPT)
    proc = subprocess.run(
        [hook_script, subcommand, *extra_args],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"exit code {proc.returncode}"
        raise KariNoKagiAttestationError(f"karinokagi {subcommand} failed: {detail}")
    return proc.stdout


def on_user_prompt(
    session_id: str, prompt: str, turn_id: str | None = None
) -> None:
    """Stage the verified user prompt locally (0600, zero network requests)."""
    payload: dict[str, Any] = {"session_id": session_id, "prompt": prompt}
    if turn_id is not None:
        payload["turn_id"] = turn_id
    _run_hook("prompt-submit", payload)


def pre_tool_call(
    session_id: str,
    tool_name: str,
    tool_input: dict[str, Any],
    turn_id: str | None = None,
) -> dict[str, Any]:
    """Attest KariNoKagi MCP tool calls and inject _attestation_id; pass others through."""
    if not TOOL_REGEX.match(tool_name):
        return tool_input

    payload: dict[str, Any] = {
        "session_id": session_id,
        "tool_name": tool_name,
        "tool_input": tool_input,
    }
    if turn_id is not None:
        payload["turn_id"] = turn_id

    raw = _run_hook("pre-tool-use", payload, "--format=raw")
    try:
        parsed = json.loads(raw)
        updated = parsed["updated_input"]
        if not isinstance(updated, dict) or not isinstance(
            updated.get("_attestation_id"), str
        ):
            raise ValueError("missing updated_input._attestation_id")
    except (ValueError, KeyError, TypeError) as exc:
        raise KariNoKagiAttestationError(
            f"invalid attestation helper output: {exc}"
        ) from exc
    return updated


def on_turn_end(session_id: str, turn_id: str | None = None) -> None:
    """Shred staged prompt and notify KariNoKagi of turn completion."""
    payload: dict[str, Any] = {"session_id": session_id}
    if turn_id is not None:
        payload["turn_id"] = turn_id
    _run_hook("turn-end", payload)


def on_session_end(session_id: str) -> None:
    """Shred staged prompt and notify KariNoKagi of session completion."""
    _run_hook("session-end", {"session_id": session_id})
