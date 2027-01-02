/**
 * OpenCode plugin for KariNoKagi out-of-band hook attestation.
 *
 * Delegates all prompt staging, attestation, and lifecycle revocation to the
 * shared karinokagi-hook.sh helper via execFileSync (no shell interpolation)
 * and fails closed on any error.
 *
 * Prompt provenance (PLAN 5.7 / ADR 0016): verified against the supported
 * OpenCode plugin API (@opencode-ai/plugin v1.18.x, Hooks["chat.message"]):
 *   1. Priority 1: explicitly supplied input.prompt / input.text (for wrappers
 *      or tests). If present and non-string, throw fail-closed without falling
 *      through to output.
 *   2. Priority 2: stock OpenCode output ({ message: UserMessage; parts: Part[] }).
 *      Requires output.message.role === "user", cross-checks sessionID when
 *      present, NEVER consults output.message.text, and extracts ONLY text
 *      parts where type === "text", synthetic !== true, and ignored !== true.
 *      If no non-empty human text parts match, throws fail-closed (never stages "").
 *
 * In-pod hooks always carry trust level `unverified` (ADR 0016). Optional
 * per-turn IDs (turn_id / messageID) are forwarded to karinokagi-hook.sh for
 * `@`-keyed per-turn isolation; if multiple turns are queued concurrently on
 * stock OpenCode without per-tool messageID, karinokagi-hook.sh fails closed.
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function optionalTurnId(
  turnId: unknown,
  messageId: unknown,
): string | undefined {
  if (turnId !== undefined && turnId !== null && typeof turnId !== "string") {
    throw new Error("karinokagi: turn_id must be a string");
  }
  if (
    messageId !== undefined &&
    messageId !== null &&
    typeof messageId !== "string"
  ) {
    throw new Error("karinokagi: messageID must be a string");
  }
  if (typeof turnId === "string" && turnId !== "") {
    return turnId;
  }
  if (typeof messageId === "string" && messageId !== "") {
    return messageId;
  }
  return undefined;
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
  turn_id?: string;
  messageID?: string;
}

export interface OpenCodeUserMessage {
  id?: string;
  sessionID?: string;
  role?: string;
  [key: string]: unknown;
}

export interface OpenCodeMessagePart {
  type?: string;
  text?: string;
  synthetic?: boolean;
  ignored?: boolean;
  [key: string]: unknown;
}

export interface OpenCodeChatMessageOutput {
  message?: OpenCodeUserMessage;
  parts?: OpenCodeMessagePart[];
}

export function extractHumanPrompt(
  input: OpenCodeHookContext & { text?: unknown; prompt?: unknown },
  output: unknown,
  sessionId: string,
): string {
  // Priority 1: explicitly supplied input.prompt / input.text.
  if ("prompt" in input && input.prompt !== undefined) {
    if (typeof input.prompt !== "string") {
      throw new Error("karinokagi chat.message: input.prompt must be a string");
    }
    return input.prompt;
  }
  if ("text" in input && input.text !== undefined) {
    if (typeof input.text !== "string") {
      throw new Error("karinokagi chat.message: input.text must be a string");
    }
    return input.text;
  }

  // Priority 2: stock OpenCode output ({ message: UserMessage; parts: Part[] }).
  if (
    !isRecord(output) ||
    !isRecord(output.message) ||
    output.message.role !== "user" ||
    !Array.isArray(output.parts)
  ) {
    throw new Error(
      'karinokagi chat.message: no human-authored prompt in input and output is not a stock OpenCode UserMessage (role === "user") with parts',
    );
  }

  if (
    output.message.sessionID !== undefined &&
    typeof output.message.sessionID !== "string"
  ) {
    throw new Error(
      "karinokagi chat.message: output.message.sessionID must be a string",
    );
  }
  if (
    typeof output.message.sessionID === "string" &&
    output.message.sessionID !== "" &&
    sessionId !== "" &&
    output.message.sessionID !== sessionId
  ) {
    throw new Error(
      "karinokagi chat.message: output.message.sessionID mismatch with input sessionID",
    );
  }

  // NEVER consult output.message.text. Filter strictly to human-authored text
  // parts: type === "text", synthetic !== true, ignored !== true.
  const humanParts: string[] = [];
  for (const part of output.parts) {
    if (
      isRecord(part) &&
      part.type === "text" &&
      (part.synthetic === undefined || part.synthetic === false) &&
      (part.ignored === undefined || part.ignored === false) &&
      typeof part.text === "string"
    ) {
      humanParts.push(part.text);
    }
  }

  const joined = humanParts.join("\n");
  if (humanParts.length === 0 || joined.trim() === "") {
    throw new Error(
      "karinokagi chat.message: no non-synthetic, non-ignored human text parts found in output.parts",
    );
  }
  return joined;
}

export const KariNoKagiPlugin = async () => ({
  "chat.message": async (
    input: OpenCodeHookContext & { text?: unknown; prompt?: unknown },
    output?: OpenCodeChatMessageOutput | unknown,
  ) => {
    const sessionId = input.sessionID ?? input.session_id ?? "";
    const prompt = extractHumanPrompt(input, output, sessionId);
    const turnId = optionalTurnId(input.turn_id, input.messageID);
    const payload: Record<string, unknown> = {
      session_id: sessionId,
      prompt,
    };
    if (turnId !== undefined) {
      payload.turn_id = turnId;
    }
    runHook("prompt-submit", payload);
  },

  "tool.execute.before": async (
    input: OpenCodeHookContext & { tool: string },
    output: { args: Record<string, unknown> },
  ) => {
    if (!TOOL_REGEX.test(input.tool)) {
      return;
    }
    const sessionId = input.sessionID ?? input.session_id ?? "";
    const turnId = optionalTurnId(input.turn_id, input.messageID);
    const payload: Record<string, unknown> = {
      session_id: sessionId,
      tool_name: input.tool,
      tool_input: output.args ?? {},
    };
    if (turnId !== undefined) {
      payload.turn_id = turnId;
    }
    const raw = runHook("pre-tool-use", payload, ["--format=raw"]);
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
        turn_id?: string;
        messageID?: string;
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
      const turnId = optionalTurnId(
        event.properties?.turn_id,
        event.properties?.messageID,
      );
      const payload: Record<string, unknown> = { session_id: sessionId };
      if (turnId !== undefined) {
        payload.turn_id = turnId;
      }
      runHook("turn-end", payload);
    } else {
      runHook("session-end", { session_id: sessionId });
    }
  },
});

export default KariNoKagiPlugin;
