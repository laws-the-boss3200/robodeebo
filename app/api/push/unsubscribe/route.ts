import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({ endpoint: z.string().trim().url().max(1200) });

/** Remove a Web Push subscription owned by the signed-in user. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to manage phone alerts." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/push/unsubscribe", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "Invalid push subscription." }, 400);

  try {
    await getStore().removePushSubscription(session.account.id, input.data.endpoint);
    return json({ ok: true });
  } catch {
    return json({ ok: false, error: "Alerts could not be switched off. Try again." }, 503);
  }
}
