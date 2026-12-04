import type { NextRequest } from "next/server";
import { z } from "zod";
import { json, keyOf, rateLimited, readJson } from "@/lib/http";
import { inspect, limit } from "@/lib/mesh";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

// POST /api/inspect - scan an arbitrary web payload and record the verdict.
// The body *is* the suspect payload, so it is not blocked here; it is analyzed.
const schema = z.object({
  method: z.string().max(10).optional(),
  path: z.string().max(2048).optional(),
  query: z.record(z.string(), z.unknown()).optional(),
  headers: z.record(z.string(), z.string().max(8192)).optional(),
  body: z.unknown().optional(),
});

export async function POST(req: NextRequest) {
  // The probe is an operator tool: no session, no inspection.
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to use the payload probe." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "invalid request", issues: input.error.issues.map((i) => i.message) }, 400);

  // Signed-in limit, per account, before any work is done.
  const decision = limit(`inspect:${session.account.id}`, RATE_LIMITS.inspect);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  const headers = input.data.headers ? Object.fromEntries(Object.entries(input.data.headers).map(([k, v]) => [k.toLowerCase(), v])) : undefined;
  const result = await inspect({ ...input.data, headers }, await keyOf(req), "probe");
  if (result.rateLimited) return rateLimited(result.retryAfterMs);
  return json({ ok: true, ...result });
}
