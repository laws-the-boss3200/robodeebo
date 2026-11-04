import { NextResponse, type NextFetchEvent, type NextRequest } from "next/server";
import { inspectPayload } from "@/lib/security/engine";
import { consumeToken, RATE_LIMITS, type BucketState } from "@/lib/security/traffic";
import { securityHeaders } from "@/lib/security/headers";
import { canonicalRedirect } from "@/lib/site";

// Edge security layer: rate limiting, URL/header payload inspection, and
// security headers on every request. Request bodies are inspected in the
// route handlers (middleware cannot read them without consuming the stream).

const buckets = new Map<string, BucketState>();

function clientIp(req: NextRequest): string {
  return req.headers.get("x-real-ip") ?? req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
}

function withHeaders(res: NextResponse): NextResponse {
  for (const [k, v] of Object.entries(securityHeaders())) res.headers.set(k, v);
  return res;
}

function convexSiteUrl(): string | null {
  const url = process.env.NEXT_PUBLIC_CONVEX_SITE_URL || process.env.NEXT_PUBLIC_CONVEX_URL?.replace(".convex.cloud", ".convex.site");
  return url && /^https?:\/\//.test(url) ? url.replace(/\/$/, "") : null;
}

export function middleware(req: NextRequest, event: NextFetchEvent) {
  const { pathname, searchParams } = req.nextUrl;
  const ip = clientIp(req);
  const enforce = (process.env.SECURITY_MODE ?? "enforce") === "enforce";

  // 0. Canonical domain: www.robodeebo.online (the apex redirects to it; www never redirects).
  const target = canonicalRedirect(req.headers.get("host"), { redirectVercel: process.env.CANONICAL_REDIRECT === "on", vercelEnv: process.env.VERCEL_ENV });
  if (target) return withHeaders(NextResponse.redirect(`${target}${pathname}${req.nextUrl.search}`, 308));

  // 1. Rate limit API traffic per IP.
  if (pathname.startsWith("/api/")) {
    if (buckets.size > 10_000) buckets.clear(); // bound isolate memory
    const decision = consumeToken(buckets.get(ip), RATE_LIMITS.api, Date.now());
    buckets.set(ip, decision.state);
    if (!decision.allowed) {
      const res = NextResponse.json({ ok: false, error: "rate limited", retryAfterMs: decision.retryAfterMs }, { status: 429 });
      res.headers.set("Retry-After", String(Math.ceil(decision.retryAfterMs / 1000)));
      return withHeaders(res);
    }
  }

  // 2. Inspect path, query and selected headers.
  const headers: Record<string, string> = {};
  req.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
  const result = inspectPayload({
    method: req.method,
    path: decodeURI(pathname).slice(0, 2048),
    query: Object.fromEntries(searchParams.entries()),
    headers,
  });

  if (result.verdict !== "allow") {
    console.warn("deebo_edge " + JSON.stringify({ verdict: result.verdict, score: result.score, path: pathname, rules: result.findings.map((f) => f.ruleId) }));
    // Record on the Convex dashboard without delaying the response.
    const site = convexSiteUrl();
    const secret = process.env.MESH_SHARED_SECRET;
    if (site && secret) {
      event.waitUntil(
        fetch(`${site}/inspect`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${secret}` },
          body: JSON.stringify({ source: "edge", method: req.method, path: pathname, query: Object.fromEntries(searchParams.entries()), headers: Object.fromEntries(["user-agent", "referer", "origin", "x-forwarded-host", "x-original-url", "x-rewrite-url", "content-type"].filter((h) => headers[h]).map((h) => [h, headers[h]])), clientIp: ip }),
        }).catch(() => undefined),
      );
    }
    if (enforce && result.verdict === "block") {
      return withHeaders(
        NextResponse.json({ ok: false, error: "Request blocked by Robo Deebo", verdict: result.verdict, rules: result.findings.map((f) => f.ruleId) }, { status: 403 }),
      );
    }
  }

  // The verdict is recorded on the dashboard; it is not echoed to clients.
  const res = NextResponse.next();
  return withHeaders(res);
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.svg).*)"],
};
