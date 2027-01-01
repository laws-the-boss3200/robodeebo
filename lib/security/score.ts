// Security score. Computed only from real recorded activity (link scans, Gmail
// guard findings, verified breach monitors, password checks and extension
// blocks). With no data the score is null: never a made-up number.

import type { BreachHit } from "./breach";

export interface ScoreInput {
  linkScans: { safe: number; caution: number; avoid: number };
  gmail: { cleared: number; flagged: number };
  breaches: { monitored: number; breached: number };
  passwordChecks: { strong: number; weak: number; compromised: number };
  extension: { scans: number; blocked: number };
}

export interface ScoreFactor {
  id: string;
  label: string;
  /** Points subtracted from 100. 0 means the area is clean. */
  penalty: number;
  detail: string;
}

export type ScoreGrade = "strong" | "good" | "attention" | "risk" | "no_data";

export interface SecurityScore {
  score: number | null;
  grade: ScoreGrade;
  gradeLabel: string;
  factors: ScoreFactor[];
  /** Plain-English explanation of how the score is calculated. */
  explanation: string[];
  hasData: boolean;
}

export const SCORE_WEIGHTS = {
  breachPerEmail: 25,
  breachMax: 50,
  compromisedPassword: 20,
  compromisedMax: 40,
  weakPassword: 5,
  weakMax: 15,
  gmailMax: 40,
  extensionMax: 30,
  linkAvoid: 30,
  linkCaution: 10,
} as const;

export function emptyScoreInput(): ScoreInput {
  return {
    linkScans: { safe: 0, caution: 0, avoid: 0 },
    gmail: { cleared: 0, flagged: 0 },
    breaches: { monitored: 0, breached: 0 },
    passwordChecks: { strong: 0, weak: 0, compromised: 0 },
    extension: { scans: 0, blocked: 0 },
  };
}

export function totalSamples(input: ScoreInput): number {
  return (
    input.linkScans.safe +
    input.linkScans.caution +
    input.linkScans.avoid +
    input.gmail.cleared +
    input.gmail.flagged +
    input.breaches.monitored +
    input.passwordChecks.strong +
    input.passwordChecks.weak +
    input.passwordChecks.compromised +
    input.extension.scans +
    input.extension.blocked
  );
}

function clean(n: number): number {
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

export function computeSecurityScore(raw: ScoreInput): SecurityScore {
  const input: ScoreInput = {
    linkScans: { safe: clean(raw.linkScans.safe), caution: clean(raw.linkScans.caution), avoid: clean(raw.linkScans.avoid) },
    gmail: { cleared: clean(raw.gmail.cleared), flagged: clean(raw.gmail.flagged) },
    breaches: { monitored: clean(raw.breaches.monitored), breached: clean(raw.breaches.breached) },
    passwordChecks: { strong: clean(raw.passwordChecks.strong), weak: clean(raw.passwordChecks.weak), compromised: clean(raw.passwordChecks.compromised) },
    extension: { scans: clean(raw.extension.scans), blocked: clean(raw.extension.blocked) },
  };
  const factors: ScoreFactor[] = [];
  const explanation = [
    "The score starts at 100 and subtracts points only for real findings recorded on your account.",
    "Each area is capped so one problem cannot hide the rest. No checks means no score: Deebo never shows a made-up number.",
  ];

  if (totalSamples(input) === 0) {
    return {
      score: null,
      grade: "no_data",
      gradeLabel: "No data yet",
      factors: [],
      explanation,
      hasData: false,
    };
  }

  // Breach monitors
  if (input.breaches.monitored > 0) {
    const breached = Math.min(input.breaches.monitored, input.breaches.breached);
    const penalty = Math.min(SCORE_WEIGHTS.breachMax, breached * SCORE_WEIGHTS.breachPerEmail);
    factors.push({
      id: "breaches",
      label: "Breach monitoring",
      penalty,
      detail:
        breached > 0
          ? `${breached} of ${input.breaches.monitored} monitored email(s) appear in known breaches.`
          : `No breaches found for ${input.breaches.monitored} monitored email(s).`,
    });
  }

  // Password checks
  const pwCount = input.passwordChecks.strong + input.passwordChecks.weak + input.passwordChecks.compromised;
  if (pwCount > 0) {
    const compromisedPenalty = Math.min(SCORE_WEIGHTS.compromisedMax, input.passwordChecks.compromised * SCORE_WEIGHTS.compromisedPassword);
    const weakPenalty = Math.min(SCORE_WEIGHTS.weakMax, input.passwordChecks.weak * SCORE_WEIGHTS.weakPassword);
    factors.push({
      id: "passwords",
      label: "Password checks",
      penalty: compromisedPenalty + weakPenalty,
      detail:
        input.passwordChecks.compromised > 0
          ? `${input.passwordChecks.compromised} checked password(s) appeared in known breaches.`
          : input.passwordChecks.weak > 0
            ? `${input.passwordChecks.weak} checked password(s) were weak.`
            : `${pwCount} checked password(s) were strong and not in known breaches.`,
    });
  }

  // Gmail guard findings
  const mailCount = input.gmail.cleared + input.gmail.flagged;
  if (mailCount > 0) {
    const penalty = Math.round(SCORE_WEIGHTS.gmailMax * (input.gmail.flagged / mailCount));
    factors.push({
      id: "gmail",
      label: "Gmail guard",
      penalty,
      detail:
        input.gmail.flagged > 0
          ? `${input.gmail.flagged} of ${mailCount} scanned email(s) were dangerous and held.`
          : `${mailCount} scanned email(s) cleared with no dangerous findings.`,
    });
  }

  // Browser extension
  const extCount = input.extension.scans + input.extension.blocked;
  if (extCount > 0) {
    const blocked = Math.min(extCount, input.extension.blocked);
    const penalty = Math.round(SCORE_WEIGHTS.extensionMax * (blocked / extCount));
    factors.push({
      id: "extension",
      label: "Browser extension",
      penalty,
      detail:
        blocked > 0
          ? `${blocked} dangerous site(s) were blocked out of ${extCount} extension checks.`
          : `${extCount} extension check(s) found nothing dangerous.`,
    });
  }

  // Link scans
  const linkCount = input.linkScans.safe + input.linkScans.caution + input.linkScans.avoid;
  if (linkCount > 0) {
    const raw = input.linkScans.avoid * SCORE_WEIGHTS.linkAvoid + input.linkScans.caution * SCORE_WEIGHTS.linkCaution;
    const penalty = Math.round(raw / linkCount);
    factors.push({
      id: "links",
      label: "Link scans",
      penalty,
      detail:
        input.linkScans.avoid > 0
          ? `${input.linkScans.avoid} dangerous link(s) found out of ${linkCount} scans.`
          : input.linkScans.caution > 0
            ? `${input.linkScans.caution} caution link(s) out of ${linkCount} scans.`
            : `${linkCount} scanned link(s) were safe.`,
    });
  }

  const totalPenalty = factors.reduce((sum, f) => sum + f.penalty, 0);
  const score = Math.max(0, Math.min(100, Math.round(100 - totalPenalty)));
  const grade: ScoreGrade = score >= 90 ? "strong" : score >= 70 ? "good" : score >= 40 ? "attention" : "risk";
  const gradeLabel = grade === "strong" ? "Strong" : grade === "good" ? "Good" : grade === "attention" ? "Needs attention" : "At risk";
  explanation.push(`100 − ${totalPenalty} points from ${factors.length} area(s) = ${score}.`);

  return { score, grade, gradeLabel, factors, explanation, hasData: true };
}

export interface ScoreEventLike {
  kind: string;
}

export interface ScoreMonitorLike {
  verified?: boolean;
  verdict?: string | null;
}

/** Turn recorded events and verified breach monitors into score inputs. */
export function scoreInputFromEvents(events: ScoreEventLike[], monitors: ScoreMonitorLike[] = []): ScoreInput {
  const input = emptyScoreInput();
  for (const event of events) {
    switch (event.kind) {
      case "link.scan.safe":
        input.linkScans.safe++;
        break;
      case "link.scan.caution":
        input.linkScans.caution++;
        break;
      case "link.scan.avoid":
        input.linkScans.avoid++;
        break;
      case "gmail.cleared":
        input.gmail.cleared++;
        break;
      case "gmail.flagged":
        input.gmail.flagged++;
        break;
      case "password.strong":
        input.passwordChecks.strong++;
        break;
      case "password.weak":
        input.passwordChecks.weak++;
        break;
      case "password.compromised":
        input.passwordChecks.compromised++;
        break;
      case "extension.scan.safe":
        input.extension.scans++;
        break;
      case "extension.scan.caution":
        input.extension.scans++;
        break;
      case "extension.scan.avoid":
        input.extension.scans++;
        break;
      case "extension.block":
        input.extension.blocked++;
        break;
      default:
        break;
    }
  }
  const verified = monitors.filter((m) => m.verified !== false);
  input.breaches.monitored = verified.length;
  input.breaches.breached = verified.filter((m) => m.verdict === "flagged").length;
  return input;
}

/** Share of the score lost, for the UI meter. Null when there is no score. */
export function scoreTone(score: number | null): "safe" | "warn" | "danger" | "dim" {
  if (score === null) return "dim";
  if (score >= 70) return "safe";
  if (score >= 40) return "warn";
  return "danger";
}

/** Breach details stored with a monitor, kept opaque to the score module. */
export type { BreachHit };
