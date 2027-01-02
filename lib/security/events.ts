// Append-only security events. Shared by the dashboard overview, the alerts
// feed, the history timeline and the score. Never store secrets, passwords,
// file contents or full URLs here: only a short title and a plain detail.

import "server-only";
import type { SecurityEventRow, WorkspaceStore } from "../workspace/store";

export interface SecurityEventInput {
  userId: string;
  kind: string;
  severity: SecurityEventRow["severity"];
  title: string;
  detail: string;
  at?: number;
}

/** Record one event. A store failure never breaks the caller's action. */
export async function recordSecurityEvent(store: WorkspaceStore, input: SecurityEventInput): Promise<void> {
  try {
    await store.logSecurityEvent({
      userId: input.userId,
      at: input.at ?? Date.now(),
      kind: input.kind.slice(0, 60),
      severity: input.severity,
      title: input.title.slice(0, 140),
      detail: input.detail.slice(0, 300),
    });
  } catch {
    /* history is best effort: never fail a check because history failed */
  }
}
