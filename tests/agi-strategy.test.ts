import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { clearStrategyCache, lintStrategy, loadStrategy, parseStrategy, strategySummary, strategyWarnings, type Strategy } from "@/lib/agi/config";
import { evaluateAlerts, inQuietHours, staleReadings, type Reading } from "@/lib/agi/watch";
import { CarbonArcError, carbonArcConfig, createCarbonArc } from "@/lib/agi/carbonarc";

const root = join(__dirname, "..");
const raw = readFileSync(join(root, "config/agi.strategy.json"), "utf8");
const at = (hourUtc: number) => Date.UTC(2026, 4, 12, hourUtc, 0, 0);

describe("strategy config file", () => {
  it("parses and passes every cross-reference check", () => {
    const strategy = parseStrategy(raw);
    expect(lintStrategy(strategy)).toEqual([]);
    expect(strategyWarnings(strategy).join(" ")).toContain("no watch target has insight IDs yet");
    expect(strategy.alerting.rules.length).toBeGreaterThan(3);
    expect(strategy.routing.channels.map((c) => c.id)).toContain("owner-email");
  });

  it("loads from disk and memoises by path", () => {
    clearStrategyCache();
    const first = loadStrategy(join(root, "config/agi.strategy.json"));
    const second = loadStrategy(join(root, "config/agi.strategy.json"));
    expect(first).toBe(second);
  });

  it("rejects a rule that reads a metric nobody produces", () => {
    const doc = JSON.parse(raw);
    doc.alerting.rules[0].metric = "made_up_metric";
    expect(lintStrategy(parseStrategy(JSON.stringify(doc)))).toContain("rule hold-backlog reads unknown metric: made_up_metric");
  });

  it("rejects an unknown route and a bad quiet-hours value", () => {
    const doc = JSON.parse(raw);
    doc.alerting.rules[0].route = "carrier-pigeon";
    expect(lintStrategy(parseStrategy(JSON.stringify(doc))).some((i) => i.includes("unknown channel"))).toBe(true);

    const bad = JSON.parse(raw);
    bad.monitoring.quietHours.start = "25:00";
    expect(() => parseStrategy(JSON.stringify(bad))).toThrow(/quietHours/);
  });

  it("reports a carbon-backed reading with no insight IDs as a warning, not an error", () => {
    const doc = JSON.parse(raw);
    doc.monitoring.watchlist = doc.monitoring.watchlist.map((t: { insightIds: number[] }) => ({ ...t, insightIds: [] }));
    const parsed = parseStrategy(JSON.stringify(doc));
    expect(lintStrategy(parsed)).toEqual([]);
    expect(strategyWarnings(parsed)).toContain("carbonarc readings exist but no watch target has insight IDs yet");
  });

  it("summarises without leaking directives or tier copy", () => {
    const summary = strategySummary(parseStrategy(raw));
    expect(summary.rules.length).toBeGreaterThan(0);
    expect(JSON.stringify(summary)).not.toContain("I beat malware");
    expect(Object.keys(summary.channels[0])).toEqual(["id", "kind", "targetEnv"]);
  });
});

describe("alert evaluation", () => {
  const base = parseStrategy(raw);
  const strategy: Strategy = {
    ...base,
    monitoring: { ...base.monitoring, timezone: "UTC", quietHours: { start: "22:00", end: "07:00" } },
  };
  const reading = (key: string, value: number, ts = at(12)): Reading => ({ key, value, at: ts });

  it("fires when a threshold is crossed and stays quiet when it is not", () => {
    const hit = evaluateAlerts(strategy, [reading("held_messages", 5)], at(12));
    expect(hit.alerts.map((a) => a.ruleId)).toContain("hold-backlog");
    expect(hit.alerts[0].message).toContain(">=");

    const miss = evaluateAlerts(strategy, [reading("held_messages", 4)], at(12));
    expect(miss.alerts).toEqual([]);
  });

  it("supports a less-than rule", () => {
    const s: Strategy = {
      ...strategy,
      alerting: {
        ...strategy.alerting,
        rules: [
          ...strategy.alerting.rules,
          {
            ...strategy.alerting.rules[0],
            id: "traffic-floor",
            metric: "entity_traffic_index",
            comparator: "lt",
            threshold: 40,
            severity: "warn",
            route: "digest",
            window: "7d",
            dedupeMinutes: 60,
            enabled: true,
            note: "floor",
          },
        ],
      },
    };
    const out = evaluateAlerts(s, [{ key: "entity_traffic_index", value: 12, at: at(12) }], at(12));
    expect(out.alerts.some((a) => a.ruleId === "traffic-floor")).toBe(true);
  });

  it("skips a rule with no reading instead of treating it as zero", () => {
    const out = evaluateAlerts(strategy, [], at(12));
    expect(out.alerts).toEqual([]);
    expect(out.skipped.some((s) => s.reason.includes("no reading"))).toBe(true);
  });

  it("skips disabled rules", () => {
    const out = evaluateAlerts(strategy, [reading("entity_traffic_index", 1)], at(12));
    expect(out.skipped.some((s) => s.ruleId === "demand-collapse" && s.reason === "rule disabled")).toBe(true);
  });

  it("holds warnings during quiet hours but lets a critical through", () => {
    expect(inQuietHours(at(23), "UTC", "22:00", "07:00")).toBe(true);
    expect(inQuietHours(at(12), "UTC", "22:00", "07:00")).toBe(false);
    const out = evaluateAlerts(strategy, [reading("held_messages", 9, at(23)), reading("held_over_24h", 2, at(23))], at(23));
    expect(out.quiet).toBe(true);
    const quietIds = out.suppressed.filter((s) => s.reason === "quiet hours").map((s) => s.ruleId);
    expect(quietIds).toContain("hold-backlog");
    expect(out.alerts.map((a) => a.ruleId)).toEqual(["hold-aged-out"]);
  });

  it("caps alerts per hour and reports the overflow", () => {
    const capped: Strategy = { ...strategy, alerting: { ...strategy.alerting, maxAlertsPerHour: 1 } };
    const out = evaluateAlerts(
      capped,
      [reading("held_messages", 9), reading("blocked_requests", 900), reading("new_breaches", 3)],
      at(12),
    );
    expect(out.alerts).toHaveLength(1);
    expect(out.alerts[0].severity).toBe("critical");
    expect(out.suppressed.filter((s) => s.reason === "hourly cap").length).toBe(2);
  });

  it("flags a reading older than the rule window", () => {
    const stale = staleReadings(strategy, [{ key: "new_breaches", value: 1, at: at(12) - 3 * 86_400_000 }], at(12));
    expect(stale.map((s) => s.ruleId)).toContain("new-breach");
  });

  it("is deterministic and attaches a stable dedupe key", () => {
    const a = evaluateAlerts(strategy, [reading("held_messages", 7)], at(12));
    const b = evaluateAlerts(strategy, [reading("held_messages", 7)], at(12));
    expect(a).toEqual(b);
    expect(a.alerts[0].dedupeKey).toBe("agi:hold-backlog:1h");
  });
});

describe("carbon arc client", () => {
  const calls: { url: string; auth: string | null }[] = [];
  const stub = (status = 200, body: unknown = { insights: [{ insight_id: 1 }] }) =>
    (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), auth: new Headers(init?.headers).get("authorization") });
      return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    }) as typeof fetch;

  it("reports not configured without a token and never calls out", async () => {
    const client = createCarbonArc({ env: {}, fetchImpl: stub() });
    expect(client.configured).toBe(false);
    await expect(client.insightsForEntity(1, "company")).rejects.toBeInstanceOf(CarbonArcError);
    expect(calls).toHaveLength(0);
  });

  it("reads the token from either env spelling", () => {
    expect(carbonArcConfig({ CARBON_ARC_TOKEN: "a" }).configured).toBe(true);
    expect(carbonArcConfig({ CARBONARC_TOKEN: "b" }).configured).toBe(true);
    expect(carbonArcConfig({}).configured).toBe(false);
  });

  it("builds the documented ontology paths and sends a bearer token", async () => {
    const client = createCarbonArc({ env: { CARBON_ARC_TOKEN: "secret-token" }, fetchImpl: stub() });
    await client.insightsForEntity(64719, "company", { search: "traffic", limit: 5 });
    await client.entitiesForInsight(465, { page: 2, size: 25, representation: "company" });
    await client.getEntity(64719, "company");

    expect(calls[0].url).toContain("/v2/ontology/entity/64719/insights?");
    expect(calls[0].url).toContain("entity_representation=company");
    expect(calls[0].url).toContain("limit=5");
    expect(calls[0].auth).toBe("Bearer secret-token");
    expect(calls[1].url).toContain("/v2/ontology/insight/465/entities?");
    expect(calls[2].url).toContain("/v2/ontology/entities/64719?entity_representation=company");
    expect(calls.every((c) => c.url.startsWith("https://api.carbonarc.co/"))).toBe(true);
  });

  it("honours a host override and strips trailing slashes", async () => {
    const client = createCarbonArc({ env: { CARBON_ARC_TOKEN: "t", CARBON_ARC_HOST: "https://proxy.example/" }, fetchImpl: stub() });
    expect(client.host).toBe("https://proxy.example");
    await client.searchEntities("Tesla", { size: 3 });
    expect(calls.at(-1)?.url).toContain("https://proxy.example/v2/ontology/internal/entities?search=Tesla");
  });

  it("maps auth failures and missing data to typed errors without leaking the token", async () => {
    const denied = createCarbonArc({ env: { CARBON_ARC_TOKEN: "super-secret" }, fetchImpl: stub(401) });
    await expect(denied.getEntity(1, "company")).rejects.toMatchObject({ status: 401 });
    await denied.getEntity(1, "company").catch((e: Error) => expect(e.message).not.toContain("super-secret"));

    const missing = createCarbonArc({ env: { CARBON_ARC_TOKEN: "t" }, fetchImpl: stub(404) });
    await expect(missing.getEntity(999, "company")).rejects.toMatchObject({ status: 404 });
  });
});
