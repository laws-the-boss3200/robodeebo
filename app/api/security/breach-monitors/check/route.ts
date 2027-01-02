import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { publicMonitor } from "@/lib/security/breach-monitor";
import { runMonitorCheck } from "@/lib/security/breach-monitor-service";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({ id: z.string().trim().min(1).max(120) });

// A manual breach check is limited: 10 a minute per account.
const CHECK_LIMIT = { capacity: 10, refillPerSec: 10 / 60 };

/** Check one verified monitored email now. Without HIBP_API_KEY it reports not configured. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to check a monitored email." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/breach-monitors/check", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "Invalid request." }, 400);
  const decision = limit(`breach-check:${session.account.id}`, CHECK_LIMIT);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  const apiKey = (process.env.HIBP_API_KEY ?? "").trim();
  if (!apiKey) {
    return json(
      { ok: false, code: "hibp_not_configured", error: "Breach monitoring isn't configured yet. The owner needs to add HIBP_API_KEY." },
      503,
    );
  }

  try {
    const store = getStore();
    const userId = session.account.id;
    const monitor = (await store.breachMonitorsForUser(userId)).find((m) => m.id === input.data.id);
    if (!monitor) return json({ ok: false, error: "That monitored email was not found." }, 404);
    if (!monitor.verified) return json({ ok: false, error: "Verify that email before checking it." }, 400);

    const result = await runMonitorCheck({ store, userId, monitor, apiKey });
    if (result.report.verdict === "unchecked") {
      return json({ ok: false, error: result.report.reason }, 502);
    }
    const fresh = (await store.breachMonitorsForUser(userId)).find((m) => m.id === monitor.id) ?? monitor;
    return json({ ok: true, monitor: publicMonitor(fresh), report: result.report, newBreaches: result.newBreaches });
  } catch {
    return json({ ok: false, error: "The breach check could not run. Try again in a moment." }, 503);
  }
}
