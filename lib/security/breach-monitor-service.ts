import "server-only";
import type { BreachMonitorRow, WorkspaceStore } from "../workspace/store";
import { checkBreaches, type BreachHit, type BreachReport } from "./breach";
import { newBreaches } from "./breach-monitor";
import { recordSecurityEvent } from "./events";
import { sendPushToUser } from "./push";
import { breachPushPayload } from "./push-payload";
import { sendSmsAlertToUser } from "./sms-send";

export interface MonitorCheckResult {
  report: BreachReport;
  newBreaches: BreachHit[];
  updated: boolean;
}

/**
 * Ask HIBP about one verified monitor, store the answer, record an event when
 * anything new appeared, and push an alert. "unchecked" (no key, failed call)
 * never overwrites a real result and never fakes one.
 */
export async function runMonitorCheck(input: {
  store: WorkspaceStore;
  userId: string;
  monitor: BreachMonitorRow;
  apiKey?: string;
  fetcher?: typeof fetch;
  now?: number;
  push?: boolean;
}): Promise<MonitorCheckResult> {
  const now = input.now ?? Date.now();
  const report = await checkBreaches({ email: input.monitor.email, apiKey: input.apiKey, fetcher: input.fetcher, now });
  if (report.verdict === "unchecked") {
    return { report, newBreaches: [], updated: false };
  }

  const added = newBreaches(input.monitor.breaches, report.breaches);
  const patch: Partial<Omit<BreachMonitorRow, "id" | "userId" | "email">> = {
    lastCheckedAt: now,
    verdict: report.verdict,
    breaches: report.breaches,
  };
  if (added.length > 0) patch.lastAlertAt = now;
  await input.store.updateBreachMonitor(input.userId, input.monitor.id, patch);

  if (added.length > 0) {
    const listed = added.slice(0, 3).map((b) => `${b.name} (${b.date})`).join(", ");
    await recordSecurityEvent(input.store, {
      userId: input.userId,
      at: now,
      kind: "breach.found",
      severity: "danger",
      title: added.length === 1 ? "New breach found" : `${added.length} new breaches found`,
      detail: `${listed}${added.length > 3 ? " and more" : ""}. Change that password anywhere you reused it.`,
    });
    if (input.push !== false) {
      await sendPushToUser({
        store: input.store,
        userId: input.userId,
        payload: breachPushPayload({ breaches: added }),
      });
      await sendSmsAlertToUser({ store: input.store, userId: input.userId, kind: "breach", count: added.length, now });
    }
  }

  return { report, newBreaches: added, updated: true };
}
