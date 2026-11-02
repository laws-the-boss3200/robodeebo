// Phishing pretext detection. Reads the message before it is rendered and names
// the tactic it leaned on, because "suspicious" without a reason is useless.

import type { Tactic } from "./types";

interface TacticRule {
  id: string;
  label: string;
  pattern: RegExp;
}

/**
 * Three families the product promises to catch: urgency, authority appeals and
 * credential-harvesting pretexts. Patterns are deliberately specific phrases so
 * ordinary business mail does not trip them.
 */
export const TACTIC_RULES: TacticRule[] = [
  // ---- urgency ----
  {
    id: "URG-001",
    label: "Urgency",
    pattern: /\b(immediately|urgent(ly)?|right away|within \d+ (minutes|hours)|in the next \d+ hours|before (midnight|close of business|end of day))\b/i,
  },
  {
    id: "URG-002",
    label: "Urgency",
    pattern: /\b(final (notice|warning|reminder)|last chance|expires (today|tonight|in \d+ hours?)|act now|time is running out)\b/i,
  },
  {
    id: "URG-003",
    label: "Urgency",
    pattern: /\b(account|access|mailbox|profile|subscription) (will be|has been|is being) (suspended|locked|disabled|deactivated|terminated|closed)\b/i,
  },

  // ---- authority appeals ----
  {
    id: "AUTH-001",
    label: "Authority appeal",
    pattern: /\b(this is|i am|i'm|we are|we're|from|on behalf of)?\s*(the )?(it|i\.t\.|security|payroll|finance|hr|human resources|legal|compliance) (department|team|desk)\b/i,
  },
  {
    id: "AUTH-002",
    label: "Authority appeal",
    pattern: /\b(ceo|cfo|cto|chief executive|chief financial officer|managing director|head of (finance|hr|security))\b/i,
  },
  {
    id: "AUTH-003",
    label: "Authority appeal",
    pattern: /\b(microsoft|google|apple|paypal|amazon|docusign|dropbox|adobe|bank of america|chase|wells fargo|stripe|coinbase) (support|security|account|team|help ?desk)\b/i,
  },
  {
    id: "AUTH-004",
    label: "Authority appeal",
    pattern: /\b(administrator|system admin|it support|service desk)\b.{0,40}\b(requires?|has requested|has flagged|must|needs?)\b/i,
  },

  // ---- credential harvesting ----
  {
    id: "CRED-001",
    label: "Credential harvesting",
    pattern: /\b(verify|confirm|validate|re-?enter|update|confirm) (your )?(account|identity|password|credentials|login|log-?in|billing|payment (details|information)|card (details|number)|ssn|social security)\b/i,
  },
  {
    id: "CRED-002",
    label: "Credential harvesting",
    pattern: /\b(sign|log) ?in (to|into) (continue|your account|verify|confirm|complete|restore|unlock)\b/i,
  },
  {
    id: "CRED-003",
    label: "Credential harvesting",
    pattern: /\b(enter|provide|submit) (your )?(username|password|pin|one-?time (code|passcode)|2fa code|verification code|security code)\b/i,
  },
  {
    id: "CRED-004",
    label: "Credential harvesting",
    pattern: /\b(unusual|suspicious|unauthori[sz]ed) (sign-?in|login|activity|access) (attempt|detected|was detected|from)\b/i,
  },
  {
    id: "CRED-005",
    label: "Credential harvesting",
    pattern: /\b(password|credentials) (has|have) (expired|been compromised|been reset)|\bupdate your (payment|billing|payroll) (method|details|information)\b/i,
  },
];

const MAX_EVIDENCE = 120;

function evidenceFor(text: string, index: number, length: number): string {
  const start = Math.max(0, index - 24);
  const raw = text.slice(start, start + Math.min(MAX_EVIDENCE, length + 48));
  return raw.replace(/\s+/g, " ").trim();
}

/**
 * Scan subject + body. Deduplicated by tactic id so one message produces one
 * finding per tactic, with the first piece of evidence that triggered it.
 */
export function detectPhishing(subject: string, body: string): Tactic[] {
  const haystack = `${subject}\n${body}`.slice(0, 20_000);
  const found = new Map<string, Tactic>();
  for (const rule of TACTIC_RULES) {
    if (found.has(rule.id)) continue;
    const m = rule.pattern.exec(haystack);
    if (m) {
      found.set(rule.id, { id: rule.id, label: rule.label, evidence: evidenceFor(haystack, m.index, m[0].length) });
    }
  }
  return [...found.values()];
}

/** True when the message combines more than one manipulation family. */
export function isCoordinatedAttack(tactics: Tactic[]): boolean {
  const families = new Set(tactics.map((t) => t.label));
  return families.size >= 2;
}
