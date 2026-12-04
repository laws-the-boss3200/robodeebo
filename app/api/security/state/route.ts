import type { NextRequest } from "next/server";
import { json, keyOf } from "@/lib/http";
import { securityState } from "@/lib/mesh";
import { sessionFrom } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    // The request feed is private. Signed out, the dashboard only gets the
    // overall state and counts; signed in, only the caller's own inspections.
    const session = await sessionFrom(req).catch(() => null);
    if (!session) return json(await securityState(null));

    // Scoping happens inside the state query (indexed by client, before the
    // 25-row cut), not by filtering an already-truncated global list here.
    return json(await securityState(await keyOf(req)));
  } catch (e) {
    return json({ ok: false, error: "security state unavailable", detail: e instanceof Error ? e.message : String(e) }, 503);
  }
}
