// Aggregates recent inspections into the security state shown on the dashboard.
// Shared by the Convex query and the in-memory fallback store.

export type Posture = "secure" | "elevated" | "under_attack" | "unverified";

export interface InspectionRecord {
  id: string;
  at: number;
  clientKey: string;
  method: string;
  path: string;
  verdict: "allow" | "flag" | "block";
  score: number;
  categories: string[];
  findings: { ruleId: string; category: string; severity: string; description: string; location: string; evidence: string }[];
  trafficSignals: string[];
  source: string;
}

export interface AuditRecord {
  id: string;
  commit: string;
  branch: string;
  environment: string;
  passed: boolean;
  detectionRate: number;
  falsePositiveRate: number;
  p95Ms: number;
  checks: { name: string; passed: boolean; detail: string }[];
  createdAt: number;
}

export interface SecurityState {
  posture: Posture;
  reasons: string[];
  backend: "convex" | "memory";
  generatedAt: number;
  totals: { inspected: number; allowed: number; flagged: number; blocked: number };
  last5m: { inspected: number; flagged: number; blocked: number };
  timeline: { minute: number; allow: number; flag: number; block: number }[]; // last 30 minutes
  topCategories: { category: string; count: number }[];
  hostileClients: number;
  recent: InspectionRecord[];
  audit: AuditRecord | null;
}

/** How long a build audit stays meaningful. Older than this and it is reported as out of date. */
export const AUDIT_MAX_AGE_MS = 7 * 24 * 60 * 60_000;

/**
 * True when there is no audit at all, or the newest one is older than
 * AUDIT_MAX_AGE_MS. A missing audit cannot vouch for the current build.
 */
export function auditIsStale(audit: AuditRecord | null, now: number): boolean {
  return !audit || now - audit.createdAt > AUDIT_MAX_AGE_MS;
}

export type PostureLabel = "SECURE" | "ELEVATED" | "UNDER ATTACK" | "UNVERIFIED" | "No traffic yet" | "Audit out of date";

/**
 * The headline the dashboard may show for a state. Two conditions outrank the
 * posture: nothing inspected is not evidence of security, and an audit older
 * than a week is not evidence about this build. `state.posture` itself is left
 * untouched for every other consumer.
 */
export function postureLabel(state: Pick<SecurityState, "posture" | "totals" | "audit">, now: number): PostureLabel {
  if (state.totals.inspected === 0) return "No traffic yet";
  if (auditIsStale(state.audit, now)) return "Audit out of date";
  switch (state.posture) {
    case "secure":
      return "SECURE";
    case "elevated":
      return "ELEVATED";
    case "under_attack":
      return "UNDER ATTACK";
    default:
      return "UNVERIFIED";
  }
}

export function summarizeState(records: InspectionRecord[], audit: AuditRecord | null, now: number, backend: SecurityState["backend"]): SecurityState {
  const hour = records.filter((r) => now - r.at <= 60 * 60_000);
  const five = hour.filter((r) => now - r.at <= 5 * 60_000);
  const count = (rs: InspectionRecord[], v: InspectionRecord["verdict"]) => rs.filter((r) => r.verdict === v).length;

  const minuteNow = Math.floor(now / 60_000);
  const timeline = Array.from({ length: 30 }, (_, i) => ({ minute: (minuteNow - 29 + i) * 60_000, allow: 0, flag: 0, block: 0 }));
  for (const r of hour) {
    const idx = Math.floor(r.at / 60_000) - (minuteNow - 29);
    if (idx >= 0 && idx < 30) timeline[idx][r.verdict]++;
  }

  const cats = new Map<string, number>();
  for (const r of hour) for (const c of r.categories) cats.set(c, (cats.get(c) ?? 0) + 1);
  const topCategories = [...cats.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([category, n]) => ({ category, count: n }));

  const hostile = new Set(five.filter((r) => r.verdict === "block" || r.trafficSignals.length > 0).map((r) => r.clientKey));

  const blocked5 = count(five, "block");
  const flagged5 = count(five, "flag");
  const reasons: string[] = [];
  let posture: Posture = "secure";

  if (blocked5 >= 10 || hostile.size >= 3 || five.some((r) => r.trafficSignals.includes("TRAFFIC-BURST"))) {
    posture = "under_attack";
    reasons.push(`${blocked5} blocked payloads and ${hostile.size} hostile clients in the last 5 minutes`);
  } else if (blocked5 > 0 || flagged5 > 0) {
    posture = "elevated";
    reasons.push(`${blocked5} blocked / ${flagged5} flagged payloads in the last 5 minutes`);
  }
  if (!audit) {
    if (posture === "secure") posture = "unverified";
    reasons.push("No build security audit recorded yet");
  } else if (!audit.passed) {
    if (posture === "secure") posture = "elevated";
    reasons.push(`Latest build audit failed (${audit.commit.slice(0, 7)})`);
  }
  if (reasons.length === 0) reasons.push("No hostile traffic in the last 5 minutes and the latest build audit passed");

  return {
    posture,
    reasons,
    backend,
    generatedAt: now,
    totals: { inspected: hour.length, allowed: count(hour, "allow"), flagged: count(hour, "flag"), blocked: count(hour, "block") },
    last5m: { inspected: five.length, flagged: flagged5, blocked: blocked5 },
    timeline,
    topCategories,
    hostileClients: hostile.size,
    recent: [...hour].sort((a, b) => b.at - a.at).slice(0, 25),
    audit,
  };
}
