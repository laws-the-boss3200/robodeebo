import { readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

/**
 * The strategy file is the operator-facing control surface: monitoring criteria,
 * alert logic, routing and pricing live here, not in the security engine or the
 * route handlers. Nothing in `lib/security` or `lib/workspace` imports this file,
 * so editing it can never change how a request is inspected.
 */

export const DEFAULT_STRATEGY_PATH = "config/agi.strategy.json";

const id = z.string().min(1).regex(/^[a-z0-9][a-z0-9-]*$/, "use lowercase letters, digits and dashes");
const envName = z.string().regex(/^[A-Z][A-Z0-9_]*$/, "must be an environment variable name");

export const readingSchema = z.object({
  key: z.string().regex(/^[a-z0-9_]+$/, "use lowercase letters, digits and underscores"),
  label: z.string().min(1),
  unit: z.string().min(1),
  source: z.enum(["internal", "carbonarc"]),
});

export const watchTargetSchema = z.object({
  id,
  label: z.string().min(1),
  representation: z.string().min(1),
  carcId: z.number().int().positive().optional(),
  insightIds: z.array(z.number().int().positive()).default([]),
  insightSearch: z.string().min(1).optional(),
  why: z.string().min(1),
  enabled: z.boolean().default(true),
});

export const ruleSchema = z.object({
  id,
  metric: z.string().min(1),
  comparator: z.enum(["gt", "gte", "lt", "lte", "eq", "neq"]),
  threshold: z.number().finite(),
  severity: z.enum(["info", "warn", "critical"]),
  route: z.string().min(1),
  window: z.string().min(1),
  dedupeMinutes: z.number().int().nonnegative(),
  escalateAfterMinutes: z.number().int().positive().optional(),
  enabled: z.boolean(),
  note: z.string().min(1),
});

export const channelSchema = z.object({
  id: z.string().min(1),
  kind: z.enum(["email", "webhook", "digest"]),
  targetEnv: envName,
  description: z.string().min(1),
  // Optional fixed address used when targetEnv is unset (the owner-email channel).
  defaultTo: z.string().email().optional(),
});

export const tierSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  priceUsd: z.number().nonnegative(),
  cadence: z.enum(["month", "year", "one-off"]),
  limit: z.string().min(1),
  includes: z.array(z.string().min(1)).min(1),
});

const hhmm = z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/, "use 24-hour HH:MM");

export const strategySchema = z.object({
  version: z.string().min(1),
  updated: z.string().min(1),
  purpose: z.string().min(1),
  directives: z.array(z.string().min(1)).min(1),
  monitoring: z.object({
    cadenceMinutes: z.number().int().positive(),
    timezone: z.string().min(1),
    quietHours: z.object({ start: hhmm, end: hhmm }),
    readings: z.array(readingSchema).min(1),
    watchlist: z.array(watchTargetSchema),
  }),
  alerting: z.object({
    maxAlertsPerHour: z.number().int().positive(),
    rules: z.array(ruleSchema).min(1),
  }),
  routing: z.object({ channels: z.array(channelSchema).min(1) }),
  carbonArc: z.object({
    enabled: z.boolean(),
    host: z.string().url(),
    tokenEnv: envName,
    timeoutMs: z.number().int().positive(),
    cacheSeconds: z.number().int().nonnegative(),
    maxEntitiesPerInsight: z.number().int().positive(),
  }),
  monetization: z.object({
    currency: z.string().length(3),
    tiers: z.array(tierSchema).min(1),
  }),
});

export type Strategy = z.infer<typeof strategySchema>;
export type StrategyRule = z.infer<typeof ruleSchema>;

let cached: { path: string; strategy: Strategy } | null = null;

/** Absolute path to the strategy file, honouring AGI_STRATEGY_PATH. */
export function strategyPath(env: Record<string, string | undefined> = process.env): string {
  return env.AGI_STRATEGY_PATH || join(process.cwd(), DEFAULT_STRATEGY_PATH);
}

/** Parse and validate a strategy document. Throws with every problem found. */
export function parseStrategy(raw: string): Strategy {
  let doc: unknown;
  try {
    doc = JSON.parse(raw);
  } catch (e) {
    throw new Error(`strategy is not valid JSON: ${e instanceof Error ? e.message : String(e)}`);
  }
  const parsed = strategySchema.safeParse(doc);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join(".") || "root"}: ${i.message}`).join("; ");
    throw new Error(`strategy does not match the schema: ${issues}`);
  }
  return parsed.data;
}

/** Load (and memoise) the strategy file. Safe to call per request. */
export function loadStrategy(path = strategyPath()): Strategy {
  if (cached?.path === path) return cached.strategy;
  const strategy = parseStrategy(readFileSync(path, "utf8"));
  cached = { path, strategy };
  return strategy;
}

/** Forget the memoised copy, for tests or after an edit. */
export function clearStrategyCache(): void {
  cached = null;
}

/**
 * Cross-reference checks the schema cannot express: a rule that names a metric
 * nobody produces, or a channel that does not exist, would otherwise look valid
 * and simply never fire. Returned as strings so the API can show them verbatim.
 */
export function lintStrategy(strategy: Strategy): string[] {
  const issues: string[] = [];
  const metricKeys = new Set(strategy.monitoring.readings.map((r) => r.key));
  const channelIds = new Set(strategy.routing.channels.map((c) => c.id));

  const ruleIds = new Set<string>();
  for (const rule of strategy.alerting.rules) {
    if (ruleIds.has(rule.id)) issues.push(`duplicate rule id: ${rule.id}`);
    ruleIds.add(rule.id);
    if (!metricKeys.has(rule.metric)) issues.push(`rule ${rule.id} reads unknown metric: ${rule.metric}`);
    if (!channelIds.has(rule.route)) issues.push(`rule ${rule.id} routes to unknown channel: ${rule.route}`);
    if (rule.comparator === "eq" || rule.comparator === "neq") {
      if (!rule.note.toLowerCase().includes("exact")) issues.push(`rule ${rule.id} uses ${rule.comparator}; say in note why an exact match is intended`);
    }
  }

  const targetIds = new Set<string>();
  for (const target of strategy.monitoring.watchlist) {
    if (targetIds.has(target.id)) issues.push(`duplicate watch target id: ${target.id}`);
    targetIds.add(target.id);
    if (target.enabled && target.insightIds.length === 0 && !target.insightSearch) {
      issues.push(`watch target ${target.id} is enabled but has neither insightIds nor insightSearch`);
    }
  }

  const prices = strategy.monetization.tiers.map((t) => t.priceUsd);
  for (let i = 1; i < prices.length; i++) {
    if (prices[i] < prices[i - 1]) issues.push("tier prices must not decrease as tiers get richer");
  }

  return issues;
}

/**
 * Advisory findings: the file is valid and every rule points somewhere real, but
 * something is not wired up yet. Kept separate from lintStrategy so a legitimate
 * staged rollout (Carbon Arc credentials or insight IDs still pending) is not
 * reported as a broken configuration.
 */
export function strategyWarnings(strategy: Strategy): string[] {
  const warnings: string[] = [];
  const carbonMetrics = strategy.monitoring.readings.filter((r) => r.source === "carbonarc");
  if (carbonMetrics.length > 0 && strategy.monitoring.watchlist.every((t) => t.insightIds.length === 0)) {
    warnings.push("carbonarc readings exist but no watch target has insight IDs yet");
  }
  for (const target of strategy.monitoring.watchlist) {
    if (target.enabled && !strategy.carbonArc.enabled) {
      warnings.push(`watch target ${target.id} is enabled while carbonArc.enabled is false; it will never refresh`);
    }
    if (target.enabled && target.insightIds.length === 0) {
      warnings.push(`watch target ${target.id} falls back to name search until insightIds are filled in`);
    }
  }
  return warnings;
}

/** Small, safe projection for API responses and health checks. */
export function strategySummary(strategy: Strategy) {
  return {
    version: strategy.version,
    updated: strategy.updated,
    cadenceMinutes: strategy.monitoring.cadenceMinutes,
    timezone: strategy.monitoring.timezone,
    quietHours: strategy.monitoring.quietHours,
    readings: strategy.monitoring.readings.map((r) => ({ key: r.key, source: r.source })),
    watchTargets: strategy.monitoring.watchlist.map((t) => ({
      id: t.id,
      label: t.label,
      representation: t.representation,
      enabled: t.enabled,
      insightIds: t.insightIds,
    })),
    rules: strategy.alerting.rules.map((r) => ({
      id: r.id,
      metric: r.metric,
      comparator: r.comparator,
      threshold: r.threshold,
      severity: r.severity,
      route: r.route,
      enabled: r.enabled,
    })),
    channels: strategy.routing.channels.map((c) => ({ id: c.id, kind: c.kind, targetEnv: c.targetEnv })),
    carbonArc: {
      enabled: strategy.carbonArc.enabled,
      host: strategy.carbonArc.host,
      tokenEnv: strategy.carbonArc.tokenEnv,
    },
    tiers: strategy.monetization.tiers.map((t) => ({ id: t.id, priceUsd: t.priceUsd, cadence: t.cadence })),
  };
}
