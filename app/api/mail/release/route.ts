import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { RELEASE_PHRASE, releaseAuthorized } from "@/lib/workspace/copilot";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({ id: z.string().trim().min(1).max(200), phrase: z.string().max(100).optional() });

/**
 * Release one held message from the dashboard. The typed sign-off is still
 * required: the button only reveals the confirmation step, and the server
 * refuses anything that is not the exact phrase.
 */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to release a message." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/mail/release", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "A message id is required." }, 400);

  const phrase = input.data.phrase ?? "";
  const auth = releaseAuthorized(phrase);
  if (!auth.ok) {
    return json({ ok: false, error: auth.error ?? `Sign-off required: ${RELEASE_PHRASE}.`, signOffRequired: true, phrase: RELEASE_PHRASE }, 403);
  }

  const store = getStore();
  const userId = session.account.id;
  const now = Date.now();
  const target = (await store.messagesForUser(userId)).find((m) => m.id === input.data.id);
  if (!target) return json({ ok: false, error: "That message is no longer stored." }, 404);
  if (!target.quarantined) return json({ ok: false, error: "That message has already been released." }, 409);

  const released = await store.releaseMessage(userId, input.data.id, auth.method, phrase, now);
  if (!released) return json({ ok: false, error: "Release failed: the message is no longer stored." }, 409);

  await store.logActivity({
    id: crypto.randomUUID(),
    userId,
    at: now,
    actor: "user",
    action: "quarantine.released",
    detail: `${target.subject.slice(0, 120)} · ${auth.method} sign-off from the dashboard`,
  });
  return json({ ok: true, released: input.data.id, method: auth.method });
}
