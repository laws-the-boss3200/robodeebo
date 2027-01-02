import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { recordSecurityEvent } from "@/lib/security/events";
import { sendPushToUser } from "@/lib/security/push";
import { blockedPushPayload } from "@/lib/security/push-payload";
import { sendSmsAlertToUser } from "@/lib/security/sms-send";
import { isPublicHostname } from "@/lib/security/ssrf";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore, type SecurityEventRow } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

// Extension events arrive in small batches. Only a hostname is accepted, never a full URL or page text.
const schema = z.object({
  events: z
    .array(
      z.object({
        type: z.enum(["scan", "block", "warning"]),
        verdict: z.enum(["safe", "caution", "avoid", "unknown"]).optional(),
        host: z.string().trim().min(1).max(253),
      }),
    )
    .min(1)
    .max(20),
});

const EVENT_LIMIT = { capacity: 60, refillPerSec: 30 / 60 };

/**
 * The signed-in browser extension reports its scans and blocked threats here,
 * so they appear in the user's history, alerts and score. Signed out: 401 and
 * the extension silently ignores it.
 */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to record extension activity." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/extension/events", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const decision = limit(`extension-events:${session.account.id}`, EVENT_LIMIT);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "Invalid extension event." }, 400);

  const store = getStore();
  const userId = session.account.id;
  const now = Date.now();
  const blockedHosts = new Set<string>();
  let recorded = 0;

  for (const event of input.data.events) {
    const host = event.host.toLowerCase();
    if (!isPublicHostname(host)) continue;
    let row: Omit<SecurityEventRow, "userId"> | null = null;
    if (event.type === "block" || event.type === "warning") {
      const isBlock = event.type === "block";
      row = {
        at: now,
        kind: "extension.block",
        severity: "danger",
        title: isBlock ? `Blocked ${host}` : `Warned about ${host}`,
        detail: isBlock ? "The browser extension blocked a dangerous site." : "The browser extension showed a warning before this site opened.",
      };
      if (isBlock) blockedHosts.add(host);
    } else if (event.verdict === "safe" || event.verdict === "caution" || event.verdict === "avoid") {
      const avoid = event.verdict === "avoid";
      const caution = event.verdict === "caution";
      row = {
        at: now,
        kind: `extension.scan.${event.verdict}`,
        severity: avoid ? "warn" : caution ? "warn" : "info",
        title: avoid ? `Extension flagged ${host}` : caution ? `Extension cautioned about ${host}` : `Extension scan cleared ${host}`,
        detail: avoid ? "The browser extension rated a link Avoid." : caution ? "The browser extension rated a link Caution." : "The browser extension rated a link Safe.",
      };
      if (avoid) blockedHosts.add(host);
    }
    if (row) {
      await recordSecurityEvent(store, { userId, ...row });
      recorded++;
    }
  }

  if (blockedHosts.size > 0) {
    await sendPushToUser({ store, userId, payload: blockedPushPayload({ hosts: [...blockedHosts].slice(0, 5) }) });
    await sendSmsAlertToUser({ store, userId, kind: "blocked", count: blockedHosts.size, now });
  }
  return json({ ok: true, recorded });
}
