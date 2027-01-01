import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { gmailConfiguration } from "@/lib/workspace/mail";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore, storeBackend } from "@/lib/workspace/store";
import { isProActive } from "@/lib/entitlement";
import { withRole } from "@/lib/owner";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, signedIn: false }, 401);
  // Pro status for the browser extension's auto-block. A store hiccup reads as
  // "not Pro" instead of failing the whole session check.
  let pro = false;
  try {
    pro = isProActive(await getStore().entitlementForUser(session.account.id));
  } catch {
    pro = false;
  }
  return json({
    ok: true,
    signedIn: true,
    account: withRole(session.account),
    device: { id: session.session.deviceId, since: session.session.createdAt },
    gmailReady: Boolean(gmailConfiguration()),
    backend: storeBackend(),
    pro,
  });
}
