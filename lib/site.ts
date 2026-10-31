// Canonical public domain for Robo Deebo. Edge-safe (no Node APIs).
export const CANONICAL_HOST = (process.env.NEXT_PUBLIC_SITE_HOST || "robodeebo.online").toLowerCase();
export const SITE_URL = `https://${CANONICAL_HOST}`;
export const VERCEL_ORIGIN = "https://robodeebo.vercel.app";

/**
 * Where a request should be permanently redirected to reach the canonical domain, or null.
 * - www.<canonical> always redirects to the apex.
 * - The production *.vercel.app alias redirects only when CANONICAL_REDIRECT=on, so the
 *   site keeps working until robodeebo.online resolves to Vercel.
 * Preview deployments are never redirected.
 */
export function canonicalRedirect(host: string | null, opts: { redirectVercel: boolean; vercelEnv?: string }): string | null {
  if (!host) return null;
  const h = host.toLowerCase().split(":")[0];
  if (h === `www.${CANONICAL_HOST}`) return SITE_URL;
  if (opts.redirectVercel && opts.vercelEnv === "production" && h.endsWith(".vercel.app")) return SITE_URL;
  return null;
}
