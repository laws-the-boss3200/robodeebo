import { json } from "@/lib/http";

export const dynamic = "force-dynamic";

/**
 * Health probe for the copilot surface. Deliberately dependency-free: the
 * copilot is part of this app, so a store blip must not make it look offline.
 */
export function GET() {
  return json({ ok: true, service: "robodeebo-copilot", surface: "copilot-beta", status: "up", now: Date.now() });
}
