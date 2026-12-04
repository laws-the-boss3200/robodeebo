import "server-only";
import { ConvexHttpClient } from "convex/browser";
import { api } from "../convex/_generated/api";
import { inspectPayload, type InspectionInput, type InspectionResult } from "./security/engine";
import { analyzeTraffic, consumeToken, RATE_LIMITS, type BucketState, type TrafficAnalysis } from "./security/traffic";
import { summarizeState, type InspectionRecord, type SecurityState } from "./security/state";
import { getEnv } from "./env";

// Mesh adapter: routes inspections to Convex when configured, otherwise to an
// in-process store so local dev, tests and previews without Convex still work.

export type MeshInspection =
  | { rateLimited: true; retryAfterMs: number }
  | (InspectionResult & { rateLimited: false; traffic: TrafficAnalysis; remaining: number; id?: string });

const memory = {
  records: [] as InspectionRecord[],
  buckets: new Map<string, BucketState>(),
};

let client: ConvexHttpClient | null = null;
function convex(): ConvexHttpClient | null {
  const env = getEnv();
  if (!env.NEXT_PUBLIC_CONVEX_URL || !env.MESH_SHARED_SECRET) return null;
  client ??= new ConvexHttpClient(env.NEXT_PUBLIC_CONVEX_URL);
  return client;
}

export function backendName(): "convex" | "memory" {
  return convex() ? "convex" : "memory";
}

function inspectInMemory(request: InspectionInput, clientKey: string, source: string): MeshInspection {
  const now = Date.now();
  const bucketKey = `inspect:${clientKey}`;
  const decision = consumeToken(memory.buckets.get(bucketKey), RATE_LIMITS.inspect, now);
  memory.buckets.set(bucketKey, decision.state);
  if (!decision.allowed) return { rateLimited: true, retryAfterMs: decision.retryAfterMs };

  const result = inspectPayload(request);
  const history = memory.records.filter((r) => r.clientKey === clientKey && now - r.at <= 60_000);
  const traffic = analyzeTraffic([...history.map((h) => ({ at: h.at, path: h.path, verdict: h.verdict })), { at: now, path: request.path ?? "/", verdict: result.verdict }], now);
  const verdict = result.verdict === "flag" && traffic.signals.some((s) => s.severity === "high") ? "block" : result.verdict;

  const id = `mem_${now.toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  memory.records.push({
    id, at: now, clientKey, source,
    method: (request.method ?? "POST").toUpperCase(), path: (request.path ?? "/").slice(0, 300),
    verdict, score: result.score, categories: result.categories, findings: result.findings.slice(0, 25),
    trafficSignals: traffic.signals.map((s) => s.id),
  });
  // Bound memory: keep the last hour, max 5000 rows.
  memory.records = memory.records.filter((r) => now - r.at <= 60 * 60_000).slice(-5000);
  return { ...result, verdict, rateLimited: false, traffic, remaining: decision.remaining, id };
}

export async function inspect(request: InspectionInput, clientKey: string, source: string): Promise<MeshInspection> {
  const c = convex();
  if (!c) return inspectInMemory(request, clientKey, source);
  const env = getEnv();
  const headers = request.headers ? Object.fromEntries(Object.entries(request.headers).filter(([, v]) => typeof v === "string")) as Record<string, string> : undefined;
  return (await c.mutation(api.inspections.ingest, {
    secret: env.MESH_SHARED_SECRET!,
    clientKey,
    source,
    request: { method: request.method, path: request.path, query: request.query, headers, body: request.body },
  })) as MeshInspection;
}

export async function securityState(clientKey?: string | null): Promise<SecurityState> {
  const c = convex();
  if (c) {
    const env = getEnv();
    return (await c.query(api.inspections.securityState, {
      secret: env.MESH_SHARED_SECRET!,
      ...(clientKey ? { clientKey } : {}),
    })) as SecurityState;
  }
  const state = summarizeState(memory.records, null, Date.now(), "memory");
  if (!clientKey) return { ...state, recent: [] };
  return {
    ...state,
    recent: memory.records.filter((r) => r.clientKey === clientKey).sort((a, b) => b.at - a.at).slice(0, 25),
  };
}

/** Generic in-process limiter for API routes (first line; Convex enforces the durable limit). */
export function limit(key: string, config: { capacity: number; refillPerSec: number }) {
  const decision = consumeToken(memory.buckets.get(key), config, Date.now());
  memory.buckets.set(key, decision.state);
  return decision;
}

export function __resetMemoryForTests() {
  memory.records = [];
  memory.buckets.clear();
}
