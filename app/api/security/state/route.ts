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
    if (!session) {
      // Signed out, the monitor gets the audit verdict and its age and nothing
      // else: no commit, no check names, no detection, false-positive or p95 rates.
      const state = await securityState(null);
      const audit = state.audit
        ? { ...state.audit, commit: "", environment: "", detectionRate: 0, falsePositiveRate: 0, p95Ms: 0, checks: [] }
        : null;
      return json({ ...state, audit, recent: [] });
    }

    // Scoping happens inside the state query (indexed by client, before the
    // 25-row cut), not by filtering an already-truncated global list here.
    return json(await securityState(await keyOf(req)));
  } catch (e) {
    return json({ ok: false, error: "security state unavailable", detail: e instanceof Error ? e.message : String(e) }, 503);
  }
}
