import { v } from "convex/values";
import { internalMutation, mutation, query, type MutationCtx, type QueryCtx } from "./_generated/server";
import { inspectPayload } from "../lib/security/engine";
import { analyzeTraffic, RATE_LIMITS } from "../lib/security/traffic";
import { summarizeState, type InspectionRecord } from "../lib/security/state";
import { assertMeshSecret, rateLimit } from "./lib";

export const requestShape = v.object({
  method: v.optional(v.string()),
  path: v.optional(v.string()),
  query: v.optional(v.any()),
  headers: v.optional(v.record(v.string(), v.string())),
  body: v.optional(v.any()),
});

type RequestShape = {
  method?: string;
  path?: string;
  query?: Record<string, unknown>;
  headers?: Record<string, string>;
  body?: unknown;
};

export async function runInspection(ctx: MutationCtx, request: RequestShape, clientKey: string, source: string) {
  const now = Date.now();
  const limit = await rateLimit(ctx, `inspect:${clientKey}`, RATE_LIMITS.inspect, now);
  if (!limit.allowed) {
    return { rateLimited: true as const, retryAfterMs: limit.retryAfterMs };
  }

  const result = inspectPayload(request);

  const history = await ctx.db
    .query("inspections")
    .withIndex("by_client_createdAt", (q) => q.eq("clientKey", clientKey).gte("createdAt", now - 60_000))
    .take(200);
  const traffic = analyzeTraffic(
    [...history.map((h) => ({ at: h.createdAt, path: h.path, verdict: h.verdict })), { at: now, path: request.path ?? "/", verdict: result.verdict }],
    now,
  );

  // Hostile traffic escalates an otherwise-flagged request to a block.
  const verdict = result.verdict === "flag" && traffic.signals.some((s) => s.severity === "high") ? "block" : result.verdict;

  const id = await ctx.db.insert("inspections", {
    clientKey,
    source,
    method: (request.method ?? "POST").toUpperCase().slice(0, 10),
    path: (request.path ?? "/").slice(0, 300),
    verdict,
    score: result.score,
    categories: result.categories,
    findings: result.findings.slice(0, 25),
    trafficSignals: traffic.signals.map((s) => s.id),
    bytes: result.bytes,
    durationMs: result.durationMs,
    engineVersion: result.engineVersion,
    createdAt: now,
  });

  return { rateLimited: false as const, id, ...result, verdict, traffic, remaining: limit.remaining };
}

/** Called by the Next.js server with the shared mesh secret. */
export const ingest = mutation({
  args: { secret: v.string(), clientKey: v.string(), source: v.string(), request: requestShape },
  handler: async (ctx, { secret, clientKey, source, request }) => {
    assertMeshSecret(secret);
    return runInspection(ctx, request as RequestShape, clientKey.slice(0, 64), source.slice(0, 32));
  },
});

/** Used by the HTTP action, which authenticates the caller itself. */
export const ingestInternal = internalMutation({
  args: { clientKey: v.string(), source: v.string(), request: requestShape },
  handler: async (ctx, { clientKey, source, request }) => runInspection(ctx, request as RequestShape, clientKey, source),
});

type InspectionDoc = {
  _id: string;
  createdAt: number;
  clientKey: string;
  method: string;
  path: string;
  verdict: "allow" | "flag" | "block";
  score: number;
  categories: string[];
  findings: InspectionRecord["findings"];
  trafficSignals: string[];
  source: string;
};

function toRecord(r: InspectionDoc): InspectionRecord {
  return {
    id: r._id,
    at: r.createdAt,
    clientKey: r.clientKey,
    method: r.method,
    path: r.path,
    verdict: r.verdict,
    score: r.score,
    categories: r.categories,
    findings: r.findings,
    trafficSignals: r.trafficSignals,
    source: r.source,
  };
}

/**
 * Live security posture for the dashboard. The deployment URL is public, so this
 * is server-to-server only: the Next.js layer holds the shared secret and decides
 * which slice a caller may see. Without a client key it returns aggregate counts
 * with no request feed at all; with one it returns only that client's own rows.
 */
export async function readSecurityState(ctx: QueryCtx, { secret, clientKey }: { secret: string; clientKey?: string }) {
  assertMeshSecret(secret);

  const now = Date.now();
  const hour = await ctx.db
    .query("inspections")
    .withIndex("by_createdAt", (q) => q.gte("createdAt", now - 60 * 60_000))
    .order("desc")
    .take(1000);
  const audit = await ctx.db.query("buildAudits").withIndex("by_createdAt").order("desc").first();

  const state = summarizeState(hour.map(toRecord), audit ? { ...audit, id: audit._id } : null, now, "convex");
  if (!clientKey) return { ...state, recent: [] };

  // Scope in the index before truncating. Filtering a global top 25 after the
  // fact drops the caller's own requests whenever other clients are busier.
  const mine = await ctx.db
    .query("inspections")
    .withIndex("by_client_createdAt", (q) => q.eq("clientKey", clientKey).gte("createdAt", now - 60 * 60_000))
    .order("desc")
    .take(25);
  return { ...state, recent: mine.map(toRecord) };
}

export const securityState = query({
  args: { secret: v.string(), clientKey: v.optional(v.string()) },
  handler: readSecurityState,
});

/** Remove inspection rows older than 7 days and idle rate buckets. */
export const prune = internalMutation({
  args: {},
  handler: async (ctx) => {
    const cutoff = Date.now() - 7 * 24 * 60 * 60_000;
    const old = await ctx.db.query("inspections").withIndex("by_createdAt", (q) => q.lt("createdAt", cutoff)).take(500);
    for (const row of old) await ctx.db.delete(row._id);
    const idle = await ctx.db.query("rateBuckets").filter((q) => q.lt(q.field("updatedAt"), Date.now() - 6 * 60 * 60_000)).take(500);
    for (const row of idle) await ctx.db.delete(row._id);
    return { inspections: old.length, buckets: idle.length };
  },
});
