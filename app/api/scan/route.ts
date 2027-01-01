import type { NextRequest } from "next/server";
import { z } from "zod";
import { getEnv } from "@/lib/env";
import { guardBody, ipOf, json, readJson } from "@/lib/http";
import { consumeToken, type BucketState } from "@/lib/security/traffic";
import { scanFeed, scanUrl } from "@/lib/scan/engine";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Public scanner limit: 20 scans a minute per address. The edge limiter still
// runs first; this bucket is the scanner's own "slow down" limit.
const SCAN_LIMIT = { capacity: 20, refillPerSec: 20 / 60 };
const buckets = new Map<string, BucketState>();

const schema = z.object({
  url: z
    .string({ error: "Paste a link to scan." })
    .trim()
    .min(1, "Paste a link to scan.")
    .max(2048, "That link is too long. Keep it under 2048 characters."),
});

/** Anonymized ticker feed: verdict counts and the last 10 verdicts, never a URL. */
export async function GET() {
  return json({ ok: true, ...scanFeed() });
}

export async function POST(req: NextRequest) {
  const ip = ipOf(req);
  if (buckets.size > 10_000) buckets.clear();
  const decision = consumeToken(buckets.get(ip), SCAN_LIMIT, Date.now());
  buckets.set(ip, decision.state);
  if (!decision.allowed) {
    return json(
      { ok: false, error: "Slow down. You can scan 20 links a minute. Try again in a moment.", retryAfterMs: decision.retryAfterMs },
      429,
      { "retry-after": String(Math.ceil(decision.retryAfterMs / 1000)) },
    );
  }

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  // The pasted URL is never sent to the inspection store: only a placeholder
  // goes through the threat-inspection guard, so no link is stored with an IP.
  const blocked = await guardBody(req, "/api/scan", { url: "[link omitted]" });
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) {
    return json({ ok: false, error: input.error.issues[0]?.message ?? "Paste a link to scan." }, 400);
  }

  const result = await scanUrl(input.data.url, {
    safeBrowsingKey: getEnv().GOOGLE_SAFE_BROWSING_API_KEY ?? "",
    urlhausAuthKey: getEnv().URLHAUS_AUTH_KEY ?? "",
  });

  // The pasted URL is returned to the caller only. It is never logged with an address.
  return json({ ok: true, ...result });
}
