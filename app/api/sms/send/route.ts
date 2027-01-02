import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { sendSmsAlertToUser } from "@/lib/security/sms-send";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({
  userId: z.string().trim().min(1).max(120),
  kind: z.enum(["breach", "gmail", "blocked"]),
  count: z.number().int().min(1).max(99).optional(),
});

/**
 * Internal text alert sender, called by the Convex breach cron with
 * `Authorization: Bearer $CRON_SECRET`. Refuses to run without the secret.
 */
export async function POST(req: NextRequest) {
  const secret = (process.env.CRON_SECRET ?? "").trim();
  if (!secret) return json({ ok: false, error: "No CRON_SECRET is configured, so text sending is refused." }, 503);
  if ((req.headers.get("authorization") ?? "") !== `Bearer ${secret}`) return json({ ok: false, error: "unauthorized" }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/sms/send", parsed.data, RATE_LIMITS.api);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Invalid text alert request." }, 400);

  const result = await sendSmsAlertToUser({
    store: getStore(),
    userId: input.data.userId,
    kind: input.data.kind,
    count: input.data.count,
  });
  return json({ ok: true, ...result });
}
