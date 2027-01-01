import type { NextRequest } from "next/server";
import { json, rateLimited } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { publicSmsSettings, smsConfigured } from "@/lib/security/sms";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

/**
 * Text alert status for the install/settings page. Works signed out so the page
 * can show the "coming soon" state without an account; settings are only
 * returned for the signed-in user and only when Sent.dm is configured.
 */
export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  const configured = smsConfigured(process.env);
  if (!session) return json({ ok: true, configured, settings: null });
  if (!configured) return json({ ok: true, configured: false, settings: null });

  const decision = limit(`sms-settings:${session.account.id}`, RATE_LIMITS.workspace);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  try {
    const row = await getStore().smsSettingsForUser(session.account.id);
    return json({ ok: true, configured: true, settings: publicSmsSettings(row) });
  } catch {
    return json({ ok: false, error: "Text alert settings could not load. Try again in a moment." }, 503);
  }
}
