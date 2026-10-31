import { fetchWithTimeout, json, proxyBody } from "@/lib/http";
import { getEnv } from "@/lib/env";

export const dynamic = "force-dynamic";

export async function GET() {
  const url = getEnv().OPENCODE_URL.replace(/\/$/, "");
  try {
    const r = await fetchWithTimeout(`${url}/global/health`);
    return json({ ok: r.ok, status: r.status, body: await proxyBody(r) }, r.status);
  } catch (e) {
    return json({ ok: false, error: e instanceof Error ? e.message : String(e) }, 502);
  }
}
