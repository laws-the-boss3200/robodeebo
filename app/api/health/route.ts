import { json } from "@/lib/http";
import { backendName } from "@/lib/mesh";
import { ENGINE_VERSION } from "@/lib/security/engine";

export const dynamic = "force-dynamic";

export function GET() {
  return json({ ok: true, service: "robodeebo-orchestrator", engine: ENGINE_VERSION, backend: backendName(), uptime: process.uptime(), now: Date.now() });
}
