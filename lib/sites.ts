import "server-only";
import { fetchWithTimeout } from "./http";
import { SITE_URL, VERCEL_ORIGIN } from "./site";

// Registry of mesh surfaces monitored by /api/status.
//
// The copilot is part of this app (app/api/copilot + components/CopilotPanel),
// so it is monitored on its own permanent health route on the canonical domain.
// It used to point at a temporary preview host that slept and reported 503; no
// such host is referenced anywhere any more.
/**
 * The copilot is part of this app, so its health is probed on the canonical
 * domain by default. The optional override exists so an operator (or a failure
 * drill) can point the probe elsewhere without editing code; it is not required.
 */
export const COPILOT_HEALTH_URL = process.env.COPILOT_HEALTH_URL || `${SITE_URL}/api/copilot/health`;

export const SITES = [
  { key: "robodeebo-front", name: "Robo Deebo · Front Door", url: SITE_URL, healthUrl: SITE_URL, critical: true },
  { key: "robodeebo-vercel", name: "Robo Deebo · Vercel Origin", url: VERCEL_ORIGIN, healthUrl: VERCEL_ORIGIN, critical: false },
  { key: "robodeebo-copilot", name: "Robo Deebo · Copilot Beta (CTO)", url: `${SITE_URL}/dashboard`, healthUrl: COPILOT_HEALTH_URL, critical: true },
] as const;

/** The only service words the public status page may show. */
export type PublicStatus = { website: "up" | "down"; server: "up" | "down"; assistant: "up" | "down" };

const PUBLIC_PARTS = {
  "robodeebo-front": "website",
  "robodeebo-vercel": "server",
  "robodeebo-copilot": "assistant",
} as const;

/**
 * Collapse the surface registry to website/server/assistant. Names, hosts,
 * health URLs, latency and backends never leave the operator view.
 */
export function publicStatusView(sites: readonly { key: string; ok: boolean }[]): PublicStatus {
  const view: PublicStatus = { website: "down", server: "down", assistant: "down" };
  for (const site of sites) {
    const part = PUBLIC_PARTS[site.key as keyof typeof PUBLIC_PARTS];
    if (part) view[part] = site.ok ? "up" : "down";
  }
  return view;
}

/** Full surface detail plus the public words, for a signed-in operator. */
export function operatorStatusView<T extends { sites: readonly { key: string; ok: boolean }[] }>(status: T) {
  return { ...status, ...publicStatusView(status.sites) };
}

type Breaker = { state: "closed" | "open" | "half-open"; failures: number; openedAt: number };
const THRESHOLD = 3;
const COOLDOWN_MS = 30_000;
const breakers = new Map<string, Breaker>();
/** Last time each surface answered healthy. Kept per process; safe to lose. */
const lastUp = new Map<string, number>();

export interface SiteStatus {
  key: string; name: string; url: string; healthUrl: string;
  status: "up" | "down" | "circuit-open";
  ok: boolean; httpStatus?: number; latencyMs?: number; error?: string; checkedAt: number;
  /** Last time this surface was seen healthy, or null if it has not been seen up yet. */
  lastUpAt: number | null;
}

async function check(site: (typeof SITES)[number], retries = 1): Promise<SiteStatus> {
  const base = { key: site.key, name: site.name, url: site.url, healthUrl: site.healthUrl, lastUpAt: lastUp.get(site.key) ?? null };
  const b = breakers.get(site.key) ?? { state: "closed", failures: 0, openedAt: 0 };
  breakers.set(site.key, b);
  if (b.state === "open") {
    if (Date.now() - b.openedAt < COOLDOWN_MS) return { ...base, status: "circuit-open", ok: false, checkedAt: Date.now() };
    b.state = "half-open";
  }
  let lastErr = "";
  for (let i = 0; i <= retries; i++) {
    const start = Date.now();
    try {
      const res = await fetchWithTimeout(site.healthUrl, { method: "GET" });
      if (res.status < 500) {
        b.failures = 0; b.state = "closed";
        lastUp.set(site.key, Date.now());
        return { ...base, lastUpAt: lastUp.get(site.key)!, status: "up", ok: true, httpStatus: res.status, latencyMs: Date.now() - start, checkedAt: Date.now() };
      }
      lastErr = `HTTP ${res.status}`;
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e);
    }
    if (i < retries) await new Promise((r) => setTimeout(r, 300 * (i + 1)));
  }
  b.failures++;
  if (b.failures >= THRESHOLD) { b.state = "open"; b.openedAt = Date.now(); }
  return { ...base, status: "down", ok: false, error: lastErr, checkedAt: Date.now() };
}

let cache: { sites: SiteStatus[]; aggregateOk: boolean; updatedAt: number } = { sites: [], aggregateOk: false, updatedAt: 0 };

/**
 * Current mesh status. `refresh` is the hub's manual retry: it drops the cache
 * and the breakers so a deliberate probe is not answered from a stale failure.
 */
export async function getStatus(opts: { refresh?: boolean } = {}) {
  if (opts.refresh) {
    // A manual retry must not throw away when the surface was last healthy.
    breakers.clear();
    cache = { sites: [], aggregateOk: false, updatedAt: 0 };
  }
  if (Date.now() - cache.updatedAt > 15_000) {
    const sites = await Promise.all(SITES.map((s) => check(s)));
    cache = { sites, aggregateOk: sites.every((s, i) => !SITES[i].critical || s.ok), updatedAt: Date.now() };
  }
  return cache;
}
