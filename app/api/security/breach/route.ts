import type { NextRequest } from "next/server";
import { parseState } from "@/lib/copilot/state";
import { guardBody, json, readJson } from "@/lib/http";
import { dueForCheck } from "@/lib/security/breach";
import { runBreachCheck } from "@/lib/security/breach-service";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

/** Latest breach answer for this account, refreshed when it is stale. */
export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to check your account for breaches." }, 401);

  const store = getStore();
  const now = Date.now();
  const state = parseState(await store.getCopilotState(session.account.id));
  let report = state.security.breach;
  if (dueForCheck(report, now)) {
    report = (await runBreachCheck({ store, userId: session.account.id, email: session.account.email, now })) ?? report;
  }
  return json({ ok: true, report, due: dueForCheck(report, Date.now()), history: state.security.breachHistory.slice(-5) });
}

/** Check now, on request. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to check your account for breaches." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/breach", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const report = await runBreachCheck({ store: getStore(), userId: session.account.id, email: session.account.email, force: true });
  if (!report) return json({ ok: false, error: "The breach check could not run, so nothing was verified." }, 502);
  return json({ ok: true, report });
}
