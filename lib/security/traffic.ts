// Traffic pattern analysis and rate limiting. Pure state-transition functions:
// callers own persistence (in-memory Map locally, Convex tables in production).

export interface RateLimitConfig {
  capacity: number; // max burst
  refillPerSec: number; // sustained rate
}

export interface BucketState {
  tokens: number;
  updatedAt: number;
}

export interface RateDecision {
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
  state: BucketState;
}

export const RATE_LIMITS = {
  inspect: { capacity: 30, refillPerSec: 0.5 }, // 30 burst, 30/min sustained
  api: { capacity: 120, refillPerSec: 2 }, // 120 burst, 120/min sustained
  invite: { capacity: 5, refillPerSec: 5 / 3600 }, // 5 per hour
  auth: { capacity: 10, refillPerSec: 0.2 }, // 10 burst, 12/min sustained
  workspace: { capacity: 60, refillPerSec: 1 }, // dashboard reads and copilot commands
} satisfies Record<string, RateLimitConfig>;

/** Token-bucket step. Deterministic for a given `now`, which keeps it testable. */
export function consumeToken(prev: BucketState | null | undefined, config: RateLimitConfig, now: number, cost = 1): RateDecision {
  const base = prev ?? { tokens: config.capacity, updatedAt: now };
  const elapsed = Math.max(0, now - base.updatedAt) / 1000;
  const tokens = Math.min(config.capacity, base.tokens + elapsed * config.refillPerSec);
  if (tokens >= cost) {
    const state = { tokens: tokens - cost, updatedAt: now };
    return { allowed: true, remaining: Math.floor(state.tokens), retryAfterMs: 0, state };
  }
  const deficit = cost - tokens;
  return {
    allowed: false,
    remaining: 0,
    retryAfterMs: Math.ceil((deficit / config.refillPerSec) * 1000),
    state: { tokens, updatedAt: now },
  };
}

// ---------- traffic anomaly detection ----------

export interface TrafficEvent {
  at: number;
  path: string;
  verdict: "allow" | "flag" | "block";
  status?: number;
}

export interface TrafficSignal {
  id: string;
  description: string;
  severity: "low" | "medium" | "high";
  value: number;
  threshold: number;
}

export interface TrafficAnalysis {
  anomalous: boolean;
  signals: TrafficSignal[];
  requestsPerMinute: number;
}

export const TRAFFIC_THRESHOLDS = {
  windowMs: 60_000,
  burstPerMinute: 90,
  uniquePathsPerMinute: 25, // enumeration / forced browsing
  hostileRatio: 0.3, // share of flagged+blocked requests
  minSampleForRatio: 5,
  errorRatio: 0.5,
};

/** Inspect a client's recent events (any order) for suspicious traffic patterns. */
export function analyzeTraffic(events: TrafficEvent[], now: number, t = TRAFFIC_THRESHOLDS): TrafficAnalysis {
  const recent = events.filter((e) => now - e.at <= t.windowMs);
  const signals: TrafficSignal[] = [];
  const n = recent.length;

  if (n > t.burstPerMinute) {
    signals.push({ id: "TRAFFIC-BURST", description: "Request burst above per-minute threshold", severity: "high", value: n, threshold: t.burstPerMinute });
  }
  const uniquePaths = new Set(recent.map((e) => e.path)).size;
  if (uniquePaths > t.uniquePathsPerMinute) {
    signals.push({ id: "TRAFFIC-ENUM", description: "Path enumeration (many distinct paths)", severity: "medium", value: uniquePaths, threshold: t.uniquePathsPerMinute });
  }
  if (n >= t.minSampleForRatio) {
    const hostile = recent.filter((e) => e.verdict !== "allow").length / n;
    if (hostile >= t.hostileRatio) {
      signals.push({ id: "TRAFFIC-HOSTILE", description: "High share of malicious payloads from client", severity: "high", value: Number(hostile.toFixed(2)), threshold: t.hostileRatio });
    }
    const withStatus = recent.filter((e) => typeof e.status === "number");
    if (withStatus.length >= t.minSampleForRatio) {
      const errors = withStatus.filter((e) => (e.status as number) >= 400).length / withStatus.length;
      if (errors >= t.errorRatio) {
        signals.push({ id: "TRAFFIC-ERRORS", description: "Elevated client error ratio (probing)", severity: "medium", value: Number(errors.toFixed(2)), threshold: t.errorRatio });
      }
    }
  }
  return { anomalous: signals.length > 0, signals, requestsPerMinute: n };
}

/** Stable, non-reversible client key. Avoids persisting raw IP addresses. */
export async function clientKey(ip: string, salt: string): Promise<string> {
  const data = new TextEncoder().encode(`${salt}:${ip}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest)).slice(0, 12).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export const DEV_CLIENT_KEY_SALT = "robodeebo-dev-salt";

/**
 * The salt used to hash client IPs. An explicit CLIENT_KEY_SALT always wins. Otherwise
 * derive one from MESH_SHARED_SECRET, which is unique per Convex deployment, so a hosted
 * deployment never hashes with the public development salt even when nobody set the salt.
 */
export async function resolveClientSalt(configured: string | undefined, meshSecret: string | undefined = process.env.MESH_SHARED_SECRET): Promise<string> {
  if (configured && configured !== DEV_CLIENT_KEY_SALT) return configured;
  if (meshSecret) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`robodeebo/client-key-salt:v1:${meshSecret}`));
    return Array.from(new Uint8Array(digest)).slice(0, 16).map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  return configured ?? DEV_CLIENT_KEY_SALT;
}
