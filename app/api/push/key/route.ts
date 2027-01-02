import type { NextRequest } from "next/server";
import { ipOf, json, rateLimited } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { pushConfigFromEnv } from "@/lib/security/push";

export const dynamic = "force-dynamic";

/** Public VAPID key for the browser's push subscription. Never returns the private key. */
export async function GET(req: NextRequest) {
  const decision = limit(`push-key:${ipOf(req)}`, { capacity: 60, refillPerSec: 1 });
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);
  const config = pushConfigFromEnv(process.env);
  if (!config) return json({ ok: true, configured: false, publicKey: null });
  return json({ ok: true, configured: true, publicKey: config.publicKey });
}
