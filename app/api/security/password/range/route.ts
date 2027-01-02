import type { NextRequest } from "next/server";
import { ipOf, json, rateLimited } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { normalizePwnedPrefix } from "@/lib/security/password";
import { fetchPwnedRange } from "@/lib/security/pwned";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Pwned Passwords lookup limit: 30 range requests a minute per address.
const RANGE_LIMIT = { capacity: 30, refillPerSec: 30 / 60 };

/**
 * GET /api/security/password/range?prefix=A94A3
 * Receives only the first 5 hex characters of a SHA-1 hash (k-anonymity). The
 * password and the rest of the hash never reach this server. Nothing is logged.
 */
export async function GET(req: NextRequest) {
  const ip = ipOf(req);
  const decision = limit(`pwned-range:${ip}`, RANGE_LIMIT);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  const prefix = normalizePwnedPrefix(req.nextUrl.searchParams.get("prefix"));
  if (!prefix) return json({ ok: false, error: "The prefix must be 5 hexadecimal characters." }, 400);

  const result = await fetchPwnedRange(prefix);
  if (!result.ok) return json({ ok: false, error: result.error }, result.status);
  return json({ ok: true, prefix: result.prefix, range: result.body });
}
