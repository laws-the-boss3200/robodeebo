import "server-only";
import { fetchWithTimeout } from "./http";
import { SITE_URL, VERCEL_ORIGIN } from "./site";

// Registry of mesh surfaces monitored by /api/status (ported from backend/server.js).
export const SITES = [
  { key: "robodeebo-front", name: "Robo Deebo · Front Door", url: SITE_URL, critical: true },
  { key: "robodeebo-vercel", name: "Robo Deebo · Vercel Origin", url: VERCEL_ORIGIN, critical: false },
  { key: "robodeebo-app", name: "Robo Deebo · Copilot Beta (CTO)", url: "https://2e261744069a5fb8a8dfc9ddadaaf8b1.ctonew.app", critical: true },
] as const;

type Breaker = { state: "closed" | "open" | "half-open"; failures: number; openedAt: number };
const THRESHOLD = 3;
const COOLDOWN_MS = 30_000;
const breakers = new Map<string, Breaker>();

export interface SiteStatus {
  key: string; name: string; url: string;
  status: "up" | "down" | "circuit-open";
  ok: boolean; httpStatus?: number; latencyMs?: number; error?: string; checkedAt: number;
}

async function check(site: (typeof SITES)[number], retries = 1): Promise<SiteStatus> {
  const b = breakers.get(site.key) ?? { state: "closed", failures: 0, openedAt: 0 };
  breakers.set(site.key, b);
  if (b.state === "open") {
    if (Date.now() - b.openedAt < COOLDOWN_MS) return { key: site.key, name: site.name, url: site.url, status: "circuit-open", ok: false, checkedAt: Date.now() };
    b.state = "half-open";
  }
  let lastErr = "";
  for (let i = 0; i <= retries; i++) {
    const start = Date.now();
    try {
      const res = await fetchWithTimeout(site.url, { method: "GET" });
      if (res.status < 500) {
        b.failures = 0; b.state = "closed";
        return { key: site.key, name: site.name, url: site.url, status: "up", ok: true, httpStatus: res.status, latencyMs: Date.now() - start, checkedAt: Date.now() };
      }
      lastErr = `HTTP ${res.status}`;
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e);
    }
    if (i < retries) await new Promise((r) => setTimeout(r, 300 * (i + 1)));
  }
  b.failures++;
  if (b.failures >= THRESHOLD) { b.state = "open"; b.openedAt = Date.now(); }
  return { key: site.key, name: site.name, url: site.url, status: "down", ok: false, error: lastErr, checkedAt: Date.now() };
}

let cache: { sites: SiteStatus[]; aggregateOk: boolean; updatedAt: number } = { sites: [], aggregateOk: false, updatedAt: 0 };

export async function getStatus() {
  if (Date.now() - cache.updatedAt > 15_000) {
    const sites = await Promise.all(SITES.map((s) => check(s)));
    cache = { sites, aggregateOk: sites.every((s, i) => !SITES[i].critical || s.ok), updatedAt: Date.now() };
  }
  return cache;
}
