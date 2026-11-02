// The copilot terminal. Commands are deterministic and every one writes to the
// append-only activity log; releasing a quarantined message needs an explicit
// typed sign-off, never a single click.

export const RELEASE_PHRASE = "I SIGN OFF";
export const BIOMETRIC_PHRASE = "BIOMETRIC CONFIRMED";

export type CopilotIntent =
  | { kind: "scan" }
  | { kind: "release"; messageId: string; phrase: string; method: "terminal" | "biometric" }
  | { kind: "revoke" }
  | { kind: "status" }
  | { kind: "disconnect" }
  | { kind: "help" }
  | { kind: "unknown"; input: string };

/** Parse one terminal line. Pure: the route decides what to execute. */
export function parseCommand(input: string): CopilotIntent {
  const line = input.trim().replace(/\s+/g, " ");
  if (!line) return { kind: "unknown", input };
  const lower = line.toLowerCase();

  if (/^(help|\?)$/.test(lower)) return { kind: "help" };
  if (/^(status|state)$/.test(lower)) return { kind: "status" };
  if (/^(scan|scan now|rescan)$/.test(lower)) return { kind: "scan" };
  if (/^(revoke|revoke sessions|lockdown)$/.test(lower)) return { kind: "revoke" };
  if (/^(disconnect|disconnect mail)$/.test(lower)) return { kind: "disconnect" };

  const release = /^release\s+(\S+)(?:\s+"([^"]*)"|\s+(.*))?$/.exec(line);
  if (release) {
    const messageId = release[1]!;
    const phrase = (release[2] ?? release[3] ?? "").trim();
    const method = phrase.toUpperCase() === BIOMETRIC_PHRASE ? "biometric" : "terminal";
    return { kind: "release", messageId, phrase, method };
  }

  return { kind: "unknown", input: line };
}

/** A release only executes with the exact sign-off phrase. */
export function releaseAuthorized(phrase: string): { ok: boolean; method: "terminal" | "biometric"; error?: string } {
  const normalised = phrase.trim().toUpperCase();
  if (normalised === RELEASE_PHRASE) return { ok: true, method: "terminal" };
  if (normalised === BIOMETRIC_PHRASE) return { ok: true, method: "biometric" };
  return { ok: false, method: "terminal", error: `Sign-off required. Type: release <message-id> "${RELEASE_PHRASE}"` };
}

export const HELP_TEXT = [
  "status               show mailbox and firewall posture",
  "scan                 pull new mail and scan it now",
  `release <id> "${RELEASE_PHRASE}"   release one quarantined message`,
  "revoke               revoke every session on this account",
  "disconnect           disconnect Gmail and delete stored mail metadata",
  "help                 this list",
].join("\n");

export interface TerminalLine {
  at: number;
  role: "user" | "deebo";
  text: string;
}

/** Bounded transcript for the terminal panel. */
export function appendLine(lines: TerminalLine[], role: TerminalLine["role"], text: string, at: number, max = 60): TerminalLine[] {
  return [...lines, { at, role, text: text.slice(0, 2000) }].slice(-max);
}
