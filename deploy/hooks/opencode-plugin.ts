/**
 * OpenCode plugin for KariNoKagi out-of-band hook attestation.
 *
 * Delegates all prompt staging, attestation, and lifecycle revocation to the
 * shared karinokagi-hook.sh helper via execFileSync (no shell interpolation)
 * and fails closed on any error.
 *
 * Prompt provenance (PLAN 5.7 / ADR 0016): verified against the supported
 * OpenCode plugin API (@opencode-ai/plugin v1.18.x, Hooks["chat.message"]):
 * the documented hook input carries sessionID/agent/model/messageID/variant
 * and NO prompt/text field, and the output's message is a UserMessage with no
 * text field (message text lives in parts that mix human text with
 * system-injected synthetic parts). No documented field is provably and
 * exclusively human-authored, so this adapter accepts ONLY explicitly
 * supplied human input fields (input.prompt / input.text) and throws
 * fail-closed when none is present — it never stages assistant/output
 * content and never stages "". See deploy/hooks/README.md for the
 * verification record and source URLs.
 */

import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const TOOL_REGEX =
  /^(mcp__karinokagi__|karinokagi_)?(request|list_active|list_denied|list_expired|revoke)_network_access$/;

const DEFAULT_HOOK_SCRIPT = join(
  dirname(fileURLToPath(import.meta.url)),
  "karinokagi-hook.sh",
);

function getHookScript(): string {
  return process.env.KARINOKAGI_HOOK_SCRIPT || DEFAULT_HOOK_SCRIPT;
}

function runHook(
  subcommand: string,
  payload: Record<string, unknown>,
  extraArgs: string[] = [],
): string {
  try {
    return execFileSync(getHookScript(), [subcommand, ...extraArgs], {
      input: JSON.stringify(payload),
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch (err: unknown) {
    const stderr =
      err && typeof err === "object" && "stderr" in err
        ? String((err as { stderr?: unknown }).stderr ?? "").trim()
        : String(err);
    throw new Error(`karinokagi ${subcommand} failed: ${stderr}`);
  }
}

export interface OpenCodeHookContext {
  sessionID?: string;
  session_id?: string;
}

export const KariNoKagiPlugin = async () => ({
  "chat.message": async (
    input: OpenCodeHookContext & { text?: string; prompt?: string },
    _output?: unknown,
  ) => {
    const sessionId = input.sessionID ?? input.session_id ?? "";
    // Only explicitly supplied human input fields may supply prompt evidence
    // (PLAN 3.2.2/3.2.10, 5.7). The former fallbacks to output.message.text /
    // output parts (model/assistant-authored fields in the supported plugin
    // API) are removed: attesting assistant output as human intent is
    // forbidden, and silently staging "" is equally forbidden. Absent human
    // field => throw (fail closed; blocks the turn instead of attesting
    // guessed content). Empty/oversized prompts are rejected by the shared
    // hook (single source of staging policy).
    const prompt = input.prompt ?? input.text;
    if (typeof prompt !== "string") {
      throw new Error(
        "karinokagi chat.message: no human-authored prompt field in input; refusing to stage assistant/output content",
      );
    }
    runHook("prompt-submit", { session_id: sessionId, prompt });
  },

  "tool.execute.before": async (
    input: OpenCodeHookContext & { tool: string },
    output: { args: Record<string, unknown> },
  ) => {
    if (!TOOL_REGEX.test(input.tool)) {
      return;
    }
    const sessionId = input.sessionID ?? input.session_id ?? "";
    const raw = runHook(
      "pre-tool-use",
      {
        session_id: sessionId,
        tool_name: input.tool,
        tool_input: output.args ?? {},
      },
      ["--format=raw"],
    );
    const parsed = JSON.parse(raw) as {
      attestation_id?: string;
      updated_input?: Record<string, unknown>;
    };
    if (!parsed.attestation_id || typeof parsed.attestation_id !== "string") {
      throw new Error("karinokagi pre-tool-use returned no attestation_id");
    }
    output.args = {
      ...(output.args ?? {}),
      _attestation_id: parsed.attestation_id,
    };
  },

  event: async ({
    event,
  }: {
    event: {
      type: string;
      properties?: {
        sessionID?: string;
        session_id?: string;
        id?: string;
        info?: { id?: string };
      };
    };
  }) => {
    if (event.type !== "session.idle" && event.type !== "session.deleted") {
      return;
    }
    const sessionId =
      event.properties?.sessionID ??
      event.properties?.session_id ??
      event.properties?.info?.id ??
      event.properties?.id ??
      "";
    if (event.type === "session.idle") {
      runHook("turn-end", { session_id: sessionId });
    } else {
      runHook("session-end", { session_id: sessionId });
    }
  },
});

export default KariNoKagiPlugin;
