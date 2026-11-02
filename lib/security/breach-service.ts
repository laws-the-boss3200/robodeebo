import "server-only";
import { parseState, serializeState } from "../copilot/state";
import { getEnv } from "../env";
import type { WorkspaceStore } from "../workspace/store";
import { checkBreaches, dueForCheck, type BreachReport } from "./breach";

/**
 * Run (or reuse) a breach check for one account and persist it in the copilot
 * state document. Never throws: a failed check must not break signup.
 */
export async function runBreachCheck(input: {
  store: WorkspaceStore;
  userId: string;
  email: string;
  now?: number;
  force?: boolean;
}): Promise<BreachReport | null> {
  const now = input.now ?? Date.now();
  try {
    const state = parseState(await input.store.getCopilotState(input.userId));
    if (!input.force && !dueForCheck(state.security.breach, now)) return state.security.breach;

    const report = await checkBreaches({ email: input.email, apiKey: getEnv().HIBP_API_KEY, now });
    if (report.verdict === "unchecked") return report; // nothing worth persisting

    state.security.breach = report;
    state.security.breachHistory = [...state.security.breachHistory, report].slice(-10);
    await input.store.setCopilotState(input.userId, serializeState(state), now);
    await input.store.logActivity({
      id: crypto.randomUUID(),
      userId: input.userId,
      at: now,
      actor: "system",
      action: "security.breach_check",
      detail: report.verdict === "flagged" ? `Breach check: ${report.breaches.length} breach(es) found` : "Breach check: nothing found",
    });
    return report;
  } catch {
    return null;
  }
}
