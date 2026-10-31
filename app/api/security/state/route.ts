import { json } from "@/lib/http";
import { securityState } from "@/lib/mesh";

export const dynamic = "force-dynamic";

export async function GET() {
  try {
    return json(await securityState());
  } catch (e) {
    return json({ ok: false, error: "security state unavailable", detail: e instanceof Error ? e.message : String(e) }, 503);
  }
}
