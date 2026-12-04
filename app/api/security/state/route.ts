import type { NextRequest } from "next/server";
import { json, keyOf } from "@/lib/http";
import { securityState } from "@/lib/mesh";
import { sessionFrom } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const state = await securityState();

    // The request feed is private. Signed out, the dashboard only gets the
    // overall state and counts; signed in, only the caller's own inspections.
    const session = await sessionFrom(req).catch(() => null);
    if (!session) return json({ ...state, recent: [] });

    const mine = await keyOf(req);
    return json({ ...state, recent: state.recent.filter((r) => r.clientKey === mine) });
  } catch (e) {
    return json({ ok: false, error: "security state unavailable", detail: e instanceof Error ? e.message : String(e) }, 503);
  }
}
