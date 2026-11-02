import type { NextRequest } from "next/server";
import { z } from "zod";
import { parseState, serializeState } from "@/lib/copilot/state";
import { guardBody, json, readJson } from "@/lib/http";
import { checkScam } from "@/lib/security/scam";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({ text: z.string().trim().min(3, "Paste the message you want checked.").max(5000) });

/** Paste a suspicious message, get safe or flagged with one line of reasoning. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to check a message." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/scam", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Invalid request." }, 400);

  const now = Date.now();
  const verdict = checkScam(input.data.text, now);
  const store = getStore();
  const userId = session.account.id;
  const state = parseState(await store.getCopilotState(userId));
  state.security.scams = [...state.security.scams, { at: now, verdict: verdict.verdict, reason: verdict.reason.slice(0, 200) }].slice(-20);
  await store.setCopilotState(userId, serializeState(state), now);
  // The pasted message is not logged; only that a check happened and what it said.
  await store.logActivity({
    id: crypto.randomUUID(),
    userId,
    at: now,
    actor: "user",
    action: "security.scam_check",
    detail: `${verdict.verdict} · ${verdict.signals.length} signal(s)`,
  });

  return json({ ok: true, ...verdict });
}
