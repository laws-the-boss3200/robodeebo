import type { Strategy, StrategyRule } from "./config";

/**
 * Pure alert evaluation. No IO, no clock of its own, no logging: the caller
 * supplies readings and a timestamp, so the exact decision is reproducible in a
 * test and in production.
 */

export interface Reading {
  key: string;
  value: number;
  at: number;
}

export interface Alert {
  ruleId: string;
  metric: string;
  severity: StrategyRule["severity"];
  route: string;
  comparator: StrategyRule["comparator"];
  threshold: number;
  value: number;
  window: string;
  note: string;
  message: string;
  /** Stable key for dedupe storage; include the window so a new window re-alerts. */
  dedupeKey: string;
  dedupeMinutes: number;
  escalateAfterMinutes?: number;
  at: number;
}

export interface Suppressed {
  ruleId: string;
  reason: "quiet hours" | "hourly cap" | "duplicate";
  alert: Alert;
}

export interface Skipped {
  ruleId: string;
  reason: string;
}

export interface Evaluation {
  alerts: Alert[];
  suppressed: Suppressed[];
  skipped: Skipped[];
  quiet: boolean;
  evaluatedAt: number;
}

const SEVERITY_RANK: Record<Alert["severity"], number> = { critical: 0, warn: 1, info: 2 };

const COMPARATOR_TEXT: Record<StrategyRule["comparator"], string> = {
  gt: ">",
  gte: ">=",
  lt: "<",
  lte: "<=",
  eq: "=",
  neq: "!=",
};

export function compare(comparator: StrategyRule["comparator"], value: number, threshold: number): boolean {
  switch (comparator) {
    case "gt":
      return value > threshold;
    case "gte":
      return value >= threshold;
    case "lt":
      return value < threshold;
    case "lte":
      return value <= threshold;
    case "eq":
      return value === threshold;
    case "neq":
      return value !== threshold;
    default:
      return false;
  }
}

function minutesSinceMidnight(hhmm: string): number {
  const [h, m] = hhmm.split(":").map(Number);
  return h * 60 + m;
}

/** Local wall-clock minutes for `now` in `timeZone`, independent of the host TZ. */
export function localMinutes(now: number, timeZone: string): number {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone,
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).formatToParts(new Date(now));
  const hour = Number(parts.find((p) => p.type === "hour")?.value ?? "0") % 24;
  const minute = Number(parts.find((p) => p.type === "minute")?.value ?? "0");
  return hour * 60 + minute;
}

/** True when `now` falls inside the quiet window; handles a window that wraps midnight. */
export function inQuietHours(now: number, timeZone: string, start: string, end: string): boolean {
  const current = localMinutes(now, timeZone);
  const from = minutesSinceMidnight(start);
  const to = minutesSinceMidnight(end);
  if (from === to) return false;
  return from < to ? current >= from && current < to : current >= from || current < to;
}

/**
 * Evaluate every enabled rule against the readings. A rule with no reading is
 * skipped rather than compared against zero, so a quiet source cannot fake an
 * "all clear" or a spike.
 */
export function evaluateAlerts(strategy: Strategy, readings: Reading[], now = Date.now()): Evaluation {
  const byKey = new Map<string, Reading>();
  for (const reading of readings) {
    if (Number.isFinite(reading.value)) byKey.set(reading.key, reading);
  }
  const metricKeys = new Set(strategy.monitoring.readings.map((r) => r.key));
  const channelIds = new Set(strategy.routing.channels.map((c) => c.id));
  const quiet = inQuietHours(now, strategy.monitoring.timezone, strategy.monitoring.quietHours.start, strategy.monitoring.quietHours.end);

  const alerts: Alert[] = [];
  const skipped: Skipped[] = [];

  for (const rule of strategy.alerting.rules) {
    if (!rule.enabled) {
      skipped.push({ ruleId: rule.id, reason: "rule disabled" });
      continue;
    }
    if (!metricKeys.has(rule.metric)) {
      skipped.push({ ruleId: rule.id, reason: `unknown metric ${rule.metric}` });
      continue;
    }
    if (!channelIds.has(rule.route)) {
      skipped.push({ ruleId: rule.id, reason: `unknown channel ${rule.route}` });
      continue;
    }
    const reading = byKey.get(rule.metric);
    if (!reading) {
      skipped.push({ ruleId: rule.id, reason: `no reading for ${rule.metric}` });
      continue;
    }
    if (!compare(rule.comparator, reading.value, rule.threshold)) continue;

    alerts.push({
      ruleId: rule.id,
      metric: rule.metric,
      severity: rule.severity,
      route: rule.route,
      comparator: rule.comparator,
      threshold: rule.threshold,
      value: reading.value,
      window: rule.window,
      note: rule.note,
      message: `${rule.metric} is ${reading.value} (${COMPARATOR_TEXT[rule.comparator]} ${rule.threshold} in ${rule.window})`,
      dedupeKey: `agi:${rule.id}:${rule.window}`,
      dedupeMinutes: rule.dedupeMinutes,
      escalateAfterMinutes: rule.escalateAfterMinutes,
      at: now,
    });
  }

  alerts.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.ruleId.localeCompare(b.ruleId));

  const suppressed: Suppressed[] = [];
  const allowed: Alert[] = [];
  for (const alert of alerts) {
    // Critical rules are the only ones permitted to break quiet hours.
    if (quiet && alert.severity !== "critical") {
      suppressed.push({ ruleId: alert.ruleId, reason: "quiet hours", alert });
      continue;
    }
    if (allowed.length >= strategy.alerting.maxAlertsPerHour) {
      suppressed.push({ ruleId: alert.ruleId, reason: "hourly cap", alert });
      continue;
    }
    allowed.push(alert);
  }

  return { alerts: allowed, suppressed, skipped, quiet, evaluatedAt: now };
}

/** Readings older than the rule window are stale; report them instead of alerting. */
export function staleReadings(strategy: Strategy, readings: Reading[], now = Date.now()): Skipped[] {
  const limits: Record<string, number> = { m: 60_000, h: 3_600_000, d: 86_400_000, w: 604_800_000 };
  const stale: Skipped[] = [];
  for (const rule of strategy.alerting.rules) {
    const match = /^(\d+)([mhdw])$/.exec(rule.window);
    if (!match) continue;
    const maxAge = Number(match[1]) * limits[match[2]];
    const reading = readings.find((r) => r.key === rule.metric);
    if (reading && now - reading.at > maxAge) {
      stale.push({ ruleId: rule.id, reason: `reading is ${Math.round((now - reading.at) / 60_000)}m old, window is ${rule.window}` });
    }
  }
  return stale;
}
