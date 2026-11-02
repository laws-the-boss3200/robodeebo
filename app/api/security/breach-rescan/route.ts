import type { NextRequest } from "next/server";
import { parseState } from "@/lib/copilot/state";
import { getEnv } from "@/lib/env";
import { json } from "@/lib/http";
import { dueForCheck } from "@/lib/security/breach";
import { runBreachCheck } from "@/lib/security/breach-service";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

/**
 * Scheduled breach rescan, called by the Vercel cron in vercel.json (or any
 * scheduler) with `Authorization: Bearer $CRON_SECRET`. Refuses to run without
 * a configured secret rather than exposing an open endpoint.
 */
export async function GET(req: NextRequest) {
  const secret = getEnv().CRON_SECRET;
  if (!secret) {
    return json({ ok: false, error: "No CRON_SECRET is configured, so scheduled rescans are refused." }, 503);
  }
  if ((req.headers.get("authorization") ?? "") !== `Bearer ${secret}`) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }

  const store = getStore();
  const now = Date.now();
  const accounts = (await store.listAccounts()).slice(0, 50);
  let checked = 0;
  let skipped = 0;
  for (const account of accounts) {
    const state = parseState(await store.getCopilotState(account.id));
    if (!dueForCheck(state.security.breach, now)) {
      skipped++;
      continue;
    }
    const report = await runBreachCheck({ store, userId: account.id, email: account.email, now, force: true });
    if (report && report.verdict !== "unchecked") checked++;
  }
  return json({ ok: true, accounts: accounts.length, checked, skipped });
}
