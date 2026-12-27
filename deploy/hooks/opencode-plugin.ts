/**
 * OpenCode plugin for KariNoKagi out-of-band hook attestation.
 *
 * Delegates all prompt staging, attestation, and lifecycle revocation to the
 * shared karinokagi-hook.sh helper via execFileSync (no shell interpolation)
 * and fails closed on any error.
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
    output?: { message?: { text?: string }; parts?: Array<{ type?: string; text?: string }> },
  ) => {
    const sessionId = input.sessionID ?? input.session_id ?? "";
    const partsText = output?.parts
      ?.filter((p) => p.type === "text" && typeof p.text === "string")
      .map((p) => p.text)
      .join("\n");
    const prompt = input.prompt ?? input.text ?? output?.message?.text ?? partsText ?? "";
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
