// Session tokens and cookies. The raw token only ever exists in the user's
// browser: storage holds a SHA-256 hash, so a database leak cannot be replayed.

export const SESSION_COOKIE = "deebo_session";
export const SESSION_TTL_MS = 7 * 24 * 60 * 60_000;
export const DEVICE_COOKIE = "deebo_device";

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function createToken(bytes = 32): string {
  return base64Url(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function hashToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function parseCookies(header: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(value);
  }
  return out;
}

export interface CookieOptions {
  name: string;
  value: string;
  maxAgeSeconds: number;
  secure?: boolean;
}

export function serializeCookie({ name, value, maxAgeSeconds, secure = true }: CookieOptions): string {
  const attrs = [`${name}=${encodeURIComponent(value)}`, "Path=/", "HttpOnly", "SameSite=Lax", `Max-Age=${maxAgeSeconds}`];
  if (secure) attrs.push("Secure");
  return attrs.join("; ");
}

export function clearCookie(name: string, secure = true): string {
  return serializeCookie({ name, value: "", maxAgeSeconds: 0, secure });
}

/**
 * Device identity for "known hardware" checks: a random id stored in its own
 * cookie, plus a coarse fingerprint from the request headers. Neither is a
 * tracking identifier beyond this product.
 */
export function deviceFingerprint(userAgent: string | null, acceptLanguage: string | null): string {
  const material = `${(userAgent ?? "").slice(0, 400)}|${(acceptLanguage ?? "").slice(0, 80)}`;
  let hash = 0x811c9dc5;
  for (let i = 0; i < material.length; i++) {
    hash ^= material.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, "0");
}

export function deviceLabel(userAgent: string | null): string {
  const ua = userAgent ?? "";
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "Unknown OS";
  return `${browser} on ${os}`;
}

export function sessionExpired(createdAt: number, now: number, ttlMs = SESSION_TTL_MS): boolean {
  return now - createdAt > ttlMs;
}
