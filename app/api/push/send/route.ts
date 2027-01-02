import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { sendPushToUser } from "@/lib/security/push";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({
  userId: z.string().trim().min(1).max(120),
  payload: z.object({
    title: z.string().trim().min(1).max(80),
    body: z.string().trim().min(1).max(200),
    url: z.string().trim().max(200).optional(),
    tag: z.string().trim().max(64).optional(),
    kind: z.enum(["breach", "gmail", "blocked", "test"]).optional(),
  }),
});

/**
 * Internal push sender, called by the Convex breach cron with
 * `Authorization: Bearer $CRON_SECRET`. Refuses to run without the secret.
 */
export async function POST(req: NextRequest) {
  const secret = (process.env.CRON_SECRET ?? "").trim();
  if (!secret) return json({ ok: false, error: "No CRON_SECRET is configured, so push sending is refused." }, 503);
  if ((req.headers.get("authorization") ?? "") !== `Bearer ${secret}`) return json({ ok: false, error: "unauthorized" }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/push/send", parsed.data, RATE_LIMITS.api);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Invalid push request." }, 400);

  const result = await sendPushToUser({ store: getStore(), userId: input.data.userId, payload: input.data.payload });
  return json({ ok: true, ...result });
}
