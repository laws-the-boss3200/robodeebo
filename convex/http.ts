import { httpRouter } from "convex/server";
import { httpAction } from "./_generated/server";
import { internal } from "./_generated/api";
import { clientKey, resolveClientSalt } from "../lib/security/traffic";

const http = httpRouter();

const json = (body: unknown, status = 200, extra: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff", ...extra },
  });

/**
 * POST /inspect - inspection endpoint for other mesh sites.
 * Auth: `Authorization: Bearer <MESH_SHARED_SECRET>`.
 * Body: { method, path, query, headers, body, clientIp? }
 */
http.route({
  path: "/inspect",
  method: "POST",
  handler: httpAction(async (ctx, req) => {
    const secret = process.env.MESH_SHARED_SECRET;
    const auth = req.headers.get("authorization") ?? "";
    if (!secret || auth !== `Bearer ${secret}`) return json({ ok: false, error: "unauthorized" }, 401);

    const raw = await req.text();
    if (raw.length > 256 * 1024) return json({ ok: false, error: "payload too large" }, 413);
    let payload: Record<string, unknown>;
    try { payload = JSON.parse(raw); } catch { return json({ ok: false, error: "invalid JSON" }, 400); }

    const ip = String(payload.clientIp ?? req.headers.get("x-forwarded-for")?.split(",")[0] ?? "unknown");
    const key = await clientKey(ip, await resolveClientSalt(process.env.CLIENT_KEY_SALT, process.env.MESH_SHARED_SECRET));
    const headers = typeof payload.headers === "object" && payload.headers ? Object.fromEntries(Object.entries(payload.headers as Record<string, unknown>).map(([k, v]) => [k.toLowerCase(), String(v)])) : undefined;

    const result = await ctx.runMutation(internal.inspections.ingestInternal, {
      clientKey: key,
      source: payload.source === "edge" ? "edge" : "http-action",
      request: {
        method: typeof payload.method === "string" ? payload.method : undefined,
        path: typeof payload.path === "string" ? payload.path : undefined,
        query: payload.query,
        headers,
        body: payload.body,
      },
    });
    if (result.rateLimited) return json({ ok: false, error: "rate limited", retryAfterMs: result.retryAfterMs }, 429, { "retry-after": String(Math.ceil(result.retryAfterMs / 1000)) });
    return json({ ok: true, ...result });
  }),
});

http.route({
  path: "/health",
  method: "GET",
  handler: httpAction(async () => json({ ok: true, service: "robodeebo-convex", now: Date.now() })),
});

export default http;
