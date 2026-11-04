import type { NextRequest } from "next/server";
import { json, readJson } from "@/lib/http";
import { SESSION_COOKIE } from "@/lib/auth/sessions";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore, safeStoreDetail } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

/**
 * Delete the signed-in account and everything stored for it: sessions, devices,
 * sign-in history, mail metadata, the activity log and the copilot state.
 */
export async function DELETE(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in before deleting an account." }, 401);

  try {
    await getStore().deleteAccount(session.account.id);
  } catch (e) {
    console.error("account delete: store failed:", e instanceof Error ? e.message : e);
    return json({ ok: false, error: "The account could not be deleted right now. Try again in a moment.", detail: safeStoreDetail(e) }, 503);
  }

  const res = json({ ok: true, deleted: true });
  res.headers.append("set-cookie", `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
  return res;
}
