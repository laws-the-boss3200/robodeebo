import type { NextRequest } from "next/server";
import { z } from "zod";
import { fetchWithTimeout, guardBody, json, readJson } from "@/lib/http";
import { getEnv } from "@/lib/env";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { CANONICAL_HOST } from "@/lib/site";

export const dynamic = "force-dynamic";

const schema = z.object({
  name: z.string().trim().min(1, "Please provide a name.").max(100, "Name must be 100 characters max."),
  email: z.string().trim().toLowerCase().max(254).email("Please provide a valid email address."),
});

const seen = new Set<string>();

export async function POST(req: NextRequest) {
  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/invite", parsed.data, RATE_LIMITS.invite, true);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Invalid request." }, 400);
  const { name, email } = input.data;

  if (seen.has(email)) {
    return json({ ok: true, queued: true, duplicate: true, message: "You are already on the invite list. Watch your inbox." });
  }
  seen.add(email);

  const record = { id: crypto.randomUUID(), name, email, source: req.headers.get("host") ?? CANONICAL_HOST, createdAt: new Date().toISOString() };
  let forwarded = false;
  const hook = getEnv().INVITE_WEBHOOK_URL;
  if (hook) {
    try {
      const r = await fetchWithTimeout(hook, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ event: "robodeebo.invite", ...record }) });
      forwarded = r.ok;
    } catch (e) {
      console.warn("invite webhook failed:", e instanceof Error ? e.message : e);
    }
  }
  console.log("invite_request " + JSON.stringify({ id: record.id, forwarded }));
  return json({ ok: true, queued: true, duplicate: false, stored: false, forwarded, message: "You are on the list. Watch your inbox for your invite." }, 202);
}
