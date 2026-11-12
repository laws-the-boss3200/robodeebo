import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { sessionFrom } from "@/lib/workspace/http";
import { lintStrategy, loadStrategy, strategyPath, strategySummary, strategyWarnings } from "@/lib/agi/config";
import { CarbonArcError, carbonArcConfig, createCarbonArc } from "@/lib/agi/carbonarc";

export const dynamic = "force-dynamic";

/**
 * Read-only view of the strategy file plus an optional live Carbon Arc probe.
 * Deliberately GET-only: it changes nothing, so it cannot move a verdict, a hold
 * or a session. Signed-in only, because the watchlist and tier pricing are
 * operator data.
 *
 *   GET /api/agi/watch          strategy, lint issues, Carbon Arc configuration
 *   GET /api/agi/watch?live=1   also makes one real ontology call
 */
export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to read the strategy." }, 401);

  let strategy;
  try {
    strategy = loadStrategy();
  } catch (e) {
    return json(
      {
        ok: false,
        error: "strategy configuration is invalid",
        path: strategyPath(),
        detail: e instanceof Error ? e.message : String(e),
      },
      500,
    );
  }

  const issues = lintStrategy(strategy);
  const warnings = strategyWarnings(strategy);
  const config = carbonArcConfig();
  const live = new URL(req.url).searchParams.get("live") === "1";

  let probe: Record<string, unknown> | null = null;
  if (live) {
    if (!config.configured) {
      probe = { ok: false, reason: "not_configured", tokenEnv: config.tokenEnv };
    } else {
      const target = strategy.monitoring.watchlist.find((t) => t.enabled) ?? strategy.monitoring.watchlist[0];
      if (!target) {
        probe = { ok: false, reason: "watchlist is empty" };
      } else {
        const client = createCarbonArc();
        try {
          if (target.carcId) {
            const insights = await client.insightsForEntity(target.carcId, target.representation, { limit: 5 });
            const rows = insights.insights ?? insights.items ?? [];
            probe = { ok: true, target: target.id, matchedBy: "entity_id", insightCount: rows.length };
          } else {
            const found = await client.searchEntities(target.label, { size: 3 });
            const rows = found.entities ?? found.items ?? [];
            probe = { ok: true, target: target.id, matchedBy: "search", entityCount: rows.length };
          }
        } catch (e) {
          const arc = e instanceof CarbonArcError ? e : null;
          probe = {
            ok: false,
            target: target.id,
            status: arc?.status ?? 0,
            reason: arc?.message ?? "Carbon Arc request failed",
          };
        }
      }
    }
  }

  return json({
    ok: true,
    strategy: strategySummary(strategy),
    issues,
    warnings,
    carbonArc: { configured: config.configured, host: config.host, tokenEnv: config.tokenEnv },
    ...(live ? { probe } : {}),
  });
}
