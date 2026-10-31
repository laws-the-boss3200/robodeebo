import type { NextRequest } from "next/server";
import { fetchWithTimeout, guardBody, json, proxyBody, readJson } from "@/lib/http";
import { getEnv } from "@/lib/env";

export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ path?: string[] }> };

async function handle(req: NextRequest, ctx: Ctx) {
  const env = getEnv();
  const base = env.ALPHASIGNAL_BASE_URL?.replace(/\/$/, "");
  if (!base) return json({ ok: false, configured: false, error: "ALPHASIGNAL_BASE_URL not configured" }, 501);
  const segments = (await ctx.params).path ?? [];
  // Only allow simple path segments; prevents "../" or absolute-URL tricks against the upstream.
  if (segments.some((s) => !/^[\w.-]+$/.test(s) || s === "..")) return json({ ok: false, error: "invalid path" }, 400);
  const sub = segments.join("/");
  const target = `${base}/${sub || "health"}${req.nextUrl.search}`;
  const headers: Record<string, string> = {};
  if (env.ALPHASIGNAL_API_KEY) headers.authorization = `Bearer ${env.ALPHASIGNAL_API_KEY}`;
  const init: RequestInit = { method: req.method, headers };
  if (!["GET", "HEAD"].includes(req.method)) {
    const parsed = await readJson(req);
    if (!parsed.ok) return parsed.res;
    const blocked = await guardBody(req, `/api/alphasignal/${sub}`, parsed.data);
    if (blocked) return blocked;
    headers["content-type"] = "application/json";
    init.body = JSON.stringify(parsed.data ?? {});
  }
  try {
    const r = await fetchWithTimeout(target, init);
    return json({ ok: r.ok, configured: true, status: r.status, body: await proxyBody(r) }, r.status);
  } catch (e) {
    return json({ ok: false, configured: true, error: e instanceof Error ? e.message : String(e) }, 502);
  }
}

export { handle as GET, handle as POST, handle as PUT, handle as PATCH, handle as DELETE };
