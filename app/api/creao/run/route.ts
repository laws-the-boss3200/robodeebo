import type { NextRequest } from "next/server";
import { fetchWithTimeout, guardBody, json, proxyBody, readJson } from "@/lib/http";
import { getEnv } from "@/lib/env";

export const dynamic = "force-dynamic";

// CREAO run proxy. Unlike the old Express version, this forwards the method,
// body and Authorization header, and inspects the body before forwarding.
export async function POST(req: NextRequest) {
  const env = getEnv();
  if (!env.CREAO_RUN_URL) return json({ ok: false, error: "CREAO_RUN_URL not configured" }, 501);
  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/creao/run", parsed.data);
  if (blocked) return blocked;
  try {
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (env.CREAO_API_KEY) headers.authorization = `Bearer ${env.CREAO_API_KEY}`;
    const r = await fetchWithTimeout(env.CREAO_RUN_URL, { method: "POST", headers, body: JSON.stringify(parsed.data ?? {}) });
    return json({ ok: r.ok, status: r.status, body: await proxyBody(r) }, r.status);
  } catch (e) {
    return json({ ok: false, error: e instanceof Error ? e.message : String(e) }, 502);
  }
}
