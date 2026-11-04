// Canonical public domain for Robo Deebo. Edge-safe (no Node APIs).
// www is the single public address. NEXT_PUBLIC_SITE_HOST may name either the apex
// or the www host; the canonical host always carries the www prefix, so the two
// hosts can never disagree about which one is canonical and bounce requests.
const configuredHost = (process.env.NEXT_PUBLIC_SITE_HOST || "robodeebo.online").toLowerCase();
export const CANONICAL_HOST = configuredHost.startsWith("www.") ? configuredHost : `www.${configuredHost}`;
export const APEX_HOST = CANONICAL_HOST.replace(/^www\./, "");
export const SITE_URL = `https://${CANONICAL_HOST}`;
export const VERCEL_ORIGIN = "https://robodeebo.vercel.app";

/**
 * Where a request should be permanently redirected to reach the canonical domain, or null.
 * - The apex always redirects to www, the one main address.
 * - www is never redirected anywhere: redirecting it would fight Vercel's own
 *   apex -> www domain redirect and produce an infinite loop.
 * - The production *.vercel.app alias redirects only when CANONICAL_REDIRECT=on, so the
 *   site keeps working until www.robodeebo.online resolves to Vercel.
 * Preview deployments are never redirected.
 */
function trustedHost(host: string): boolean {
  return host === CANONICAL_HOST || host === `www.${CANONICAL_HOST}` || host === "localhost" || host === "127.0.0.1" || host.endsWith(".vercel.app");
}

/**
 * Origin to send the browser back to after an OAuth round trip. Staying on the
 * host the flow started on keeps the session cookie valid; an unrecognised host
 * falls back to the canonical site, so this can never become an open redirect.
 */
export function requestOrigin(headers: Headers): string {
  const raw = (headers.get("x-forwarded-host") ?? headers.get("host") ?? "").split(",")[0]!.trim().toLowerCase();
  const host = raw.split(":")[0] ?? "";
  if (!host || !trustedHost(host)) return SITE_URL;
  if (host === "localhost" || host === "127.0.0.1") return `http://${raw}`;
  const proto = (headers.get("x-forwarded-proto") ?? "https").split(",")[0]!.trim().toLowerCase();
  return `${proto === "http" ? "http" : "https"}://${raw}`;
}

export function canonicalRedirect(host: string | null, opts: { redirectVercel: boolean; vercelEnv?: string }): string | null {
  if (!host) return null;
  const h = host.toLowerCase().split(":")[0];
  if (h === APEX_HOST && h !== CANONICAL_HOST) return SITE_URL;
  if (h === CANONICAL_HOST) return null;
  if (opts.redirectVercel && opts.vercelEnv === "production" && h.endsWith(".vercel.app")) return SITE_URL;
  return null;
}
