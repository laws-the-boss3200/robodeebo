import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { recordSecurityEvent } from "@/lib/security/events";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({ id: z.string().trim().min(1).max(120) });

/** Stop monitoring one email and delete its stored breach results. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to manage breach alerts." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/breach-monitors/remove", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "Invalid request." }, 400);

  try {
    const store = getStore();
    const userId = session.account.id;
    const removed = await store.removeBreachMonitor(userId, input.data.id);
    if (!removed) return json({ ok: false, error: "That monitored email was not found." }, 404);
    await recordSecurityEvent(store, {
      userId,
      kind: "breach.removed",
      severity: "info",
      title: "Breach monitor removed",
      detail: "A monitored email was removed and its stored breach results were deleted.",
    });
    return json({ ok: true });
  } catch {
    return json({ ok: false, error: "That monitored email could not be removed. Try again." }, 503);
  }
}
