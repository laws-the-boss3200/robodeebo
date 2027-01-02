import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { pushConfigured } from "@/lib/security/push";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({
  endpoint: z.string().trim().url().max(1200).refine((v) => v.startsWith("https://"), "Push endpoints must use HTTPS."),
  keys: z.object({
    p256dh: z.string().trim().min(20, "Invalid push subscription key.").max(300),
    auth: z.string().trim().min(8, "Invalid push subscription key.").max(200),
  }),
});

/** Store a Web Push subscription for the signed-in user. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to turn on phone alerts." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/push/subscribe", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const decision = limit(`push-sub:${session.account.id}`, RATE_LIMITS.workspace);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  if (!pushConfigured(process.env)) {
    return json({ ok: false, code: "push_not_configured", error: "Push alerts aren't configured yet. The owner needs to add VAPID keys." }, 503);
  }

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Invalid push subscription." }, 400);

  try {
    await getStore().savePushSubscription({
      userId: session.account.id,
      endpoint: input.data.endpoint,
      p256dh: input.data.keys.p256dh,
      auth: input.data.keys.auth,
      createdAt: Date.now(),
      userAgent: (req.headers.get("user-agent") ?? "").slice(0, 200),
    });
    return json({ ok: true });
  } catch {
    return json({ ok: false, error: "Alerts could not be switched on. Try again in a moment." }, 503);
  }
}
