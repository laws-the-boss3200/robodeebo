import "server-only";
import { NextResponse, type NextRequest } from "next/server";
import { clientKey, resolveClientSalt } from "./security/traffic";
import { getEnv } from "./env";
import { inspect, limit } from "./mesh";
import type { RateLimitConfig } from "./security/traffic";

export const MAX_BODY_BYTES = 64 * 1024;

export function json(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return NextResponse.json(body, { status, headers: { "cache-control": "no-store", ...headers } });
}

export function ipOf(req: NextRequest): string {
  return req.headers.get("x-real-ip") ?? req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
}

export async function keyOf(req: NextRequest): Promise<string> {
  return clientKey(ipOf(req), await resolveClientSalt(getEnv().CLIENT_KEY_SALT));
}

/** Read a JSON body with a hard size cap. Returns a Response on failure. */
export async function readJson(req: NextRequest): Promise<{ ok: true; raw: string; data: unknown } | { ok: false; res: NextResponse }> {
  const declared = Number(req.headers.get("content-length") ?? 0);
  if (declared > MAX_BODY_BYTES) return { ok: false, res: json({ ok: false, error: "payload too large" }, 413) };
  const raw = await req.text();
  if (raw.length > MAX_BODY_BYTES) return { ok: false, res: json({ ok: false, error: "payload too large" }, 413) };
  if (!raw) return { ok: true, raw, data: {} };
  try {
    return { ok: true, raw, data: JSON.parse(raw) };
  } catch {
    return { ok: false, res: json({ ok: false, error: "invalid JSON" }, 400) };
  }
}

/** Enough detail to diagnose a store failure without leaking configuration values. */
function describeFailure(e: unknown): string {
  if (!(e instanceof Error)) return String(e);
  const code = (e as { code?: unknown }).code;
  const parts = [e.name, e.message || "(empty message)"];
  if (code !== undefined) parts.push(`code=${String(code)}`);
  return parts.join(": ");
}

function storeHint(): string {
  try {
    const url = getEnv().NEXT_PUBLIC_CONVEX_URL;
    return url ? `backend=convex host=${new URL(url).host}` : "backend=memory";
  } catch {
    return "backend=unknown";
  }
}

export function rateLimited(retryAfterMs: number) {
  return json({ ok: false, error: "rate limited", retryAfterMs }, 429, { "retry-after": String(Math.ceil(retryAfterMs / 1000)) });
}

/**
 * Guard for routes that accept a body: per-route rate limit, then inspect the
 * body through the mesh (recorded on the dashboard). Blocks in enforce mode.
 * `strict` also rejects flagged payloads (for plain form fields like invites).
 */
export async function guardBody(req: NextRequest, route: string, body: unknown, config?: RateLimitConfig, strict = false): Promise<NextResponse | null> {
  const key = await keyOf(req);
  if (config) {
    const d = limit(`${route}:${key}`, config);
    if (!d.allowed) return rateLimited(d.retryAfterMs);
  }
  let result: Awaited<ReturnType<typeof inspect>>;
  try {
    result = await inspect({ method: req.method, path: route, body, headers: { "user-agent": req.headers.get("user-agent") ?? "" } }, key, "api");
  } catch (e) {
    // Never wave a request through because the inspection store is down, and never
    // let it become an empty 500 the client cannot explain. Fail closed, in JSON.
    console.error("guardBody: inspection store unavailable:", route, describeFailure(e), storeHint());
    return json({ ok: false, error: "Security checks are temporarily unavailable on this deployment. Try again in a moment." }, 503);
  }
  if (result.rateLimited) return rateLimited(result.retryAfterMs);
  const reject = result.verdict === "block" || (strict && result.verdict === "flag");
  if (reject && getEnv().SECURITY_MODE === "enforce") {
    return json({ ok: false, error: "Request blocked by Robo Deebo", rules: result.findings.map((f) => f.ruleId) }, 403);
  }
  return null;
}

export async function fetchWithTimeout(url: string, init: RequestInit = {}, ms = getEnv().REQUEST_TIMEOUT_MS) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal, redirect: "follow", cache: "no-store" });
  } finally {
    clearTimeout(t);
  }
}

export async function proxyBody(r: Response) {
  const text = await r.text();
  try { return JSON.parse(text); } catch { return { raw: text.slice(0, 4000) }; }
}
