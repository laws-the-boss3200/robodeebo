import type { NextRequest } from "next/server";
import { guardBody, json, readJson } from "@/lib/http";
import { sessionFrom } from "@/lib/workspace/http";
import { disconnectMailbox } from "@/lib/workspace/mail";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

/** Disconnect at any time: revoke the grant and delete stored mail metadata. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in first." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/mail/disconnect", parsed.data);
  if (blocked) return blocked;

  const result = await disconnectMailbox({ store: getStore(), userId: session.account.id });
  return json({ ok: true, ...result });
}
