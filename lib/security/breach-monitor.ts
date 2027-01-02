// Breach alert helpers: ownership codes and new-breach diffs. Pure and
// testable. Verification codes are stored hashed, never in plain text, and an
// email address is never logged.

import type { BreachHit } from "./breach";

export const CODE_TTL_MS = 15 * 60_000;
export const MAX_CODE_ATTEMPTS = 5;
export const MAX_MONITORS_PER_USER = 10;

/** Valid, normalized email address or null. */
export function normalizeMonitorEmail(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const email = input.trim().toLowerCase();
  if (email.length < 3 || email.length > 254) return null;
  if (!/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(email)) return null;
  return email;
}

/** A 6-digit numeric verification code. */
export function generateVerifyCode(): string {
  const bytes = crypto.getRandomValues(new Uint32Array(1));
  return String(bytes[0]! % 1_000_000).padStart(6, "0");
}

/** Hash a verification code bound to the email it was sent to. */
export async function hashCode(code: string, email: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`robodeebo/breach-code:v1:${email.toLowerCase()}:${code}`));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function codeMatches(code: string, email: string, storedHash: string | null | undefined): Promise<boolean> {
  if (!storedHash || !/^\d{6}$/.test(code)) return false;
  const actual = await hashCode(code, email);
  let diff = actual.length ^ storedHash.length;
  for (let i = 0; i < Math.max(actual.length, storedHash.length); i++) diff |= (actual.charCodeAt(i) || 0) ^ (storedHash.charCodeAt(i) || 0);
  return diff === 0;
}

export function codeExpired(expiresAt: number | null | undefined, now: number): boolean {
  return typeof expiresAt !== "number" || !Number.isFinite(expiresAt) || expiresAt <= now;
}

function breachKey(b: BreachHit): string {
  return `${b.name.toLowerCase()}|${b.date}`;
}

/** Breaches in `next` that were not in `previous` (matched by name + date). */
export function newBreaches(previous: BreachHit[] | null | undefined, next: BreachHit[] | null | undefined): BreachHit[] {
  const seen = new Set((previous ?? []).map(breachKey));
  return (next ?? []).filter((b) => !seen.has(breachKey(b)));
}

export interface PublicMonitor {
  id: string;
  email: string;
  verified: boolean;
  method: string;
  createdAt: number;
  verifiedAt: number | null;
  lastCheckedAt: number | null;
  verdict: "safe" | "flagged" | "unchecked" | null;
  breaches: BreachHit[];
  pending: boolean;
}

/** Strip secret fields (code hash, attempts) before sending a monitor to the browser. */
export function publicMonitor(row: {
  id?: string;
  email: string;
  verified: boolean;
  method: string;
  createdAt: number;
  verifiedAt?: number | null;
  lastCheckedAt?: number | null;
  verdict?: string | null;
  breaches?: BreachHit[];
}): PublicMonitor {
  const verdict = row.verdict === "safe" || row.verdict === "flagged" || row.verdict === "unchecked" ? row.verdict : null;
  return {
    id: String(row.id ?? ""),
    email: row.email,
    verified: Boolean(row.verified),
    method: row.method,
    createdAt: row.createdAt,
    verifiedAt: row.verifiedAt ?? null,
    lastCheckedAt: row.lastCheckedAt ?? null,
    verdict,
    breaches: Array.isArray(row.breaches) ? row.breaches.slice(0, 50) : [],
    pending: !row.verified,
  };
}
