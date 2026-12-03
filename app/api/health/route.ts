import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { backendName } from "@/lib/mesh";
import { ENGINE_VERSION } from "@/lib/security/engine";
import { sessionFrom } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

/**
 * Internal health, also reachable at /health. Never public: it reports engine
 * version, backend and uptime, which is reconnaissance for anyone probing the
 * deployment.
 *
 * Allowed: a signed-in operator session, or an internal caller presenting the
 * cron secret as a bearer token (monitoring and scheduled jobs).
 */
function fromInternalCaller(req: NextRequest): boolean {
  const secret = process.env.CRON_SECRET;
  if (!secret) return false;
  const header = req.headers.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  if (token.length !== secret.length) return false;
  // Constant-time-ish comparison; secrets are short and this is behind rate limiting.
  let diff = 0;
  for (let i = 0; i < secret.length; i++) diff |= token.charCodeAt(i) ^ secret.charCodeAt(i);
  return diff === 0;
}

export async function GET(req: NextRequest) {
  const session = await sessionFrom(req).catch(() => null);
  if (!session && !fromInternalCaller(req)) {
    return json({ ok: false, error: "Health is available to signed-in operators and internal checks only." }, 401);
  }

  return json({
    ok: true,
    service: "robodeebo-orchestrator",
    engine: ENGINE_VERSION,
    backend: backendName(),
    uptime: process.uptime(),
    now: Date.now(),
  });
}
