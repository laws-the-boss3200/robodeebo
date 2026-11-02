import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { gmailConfiguration } from "@/lib/workspace/mail";
import { sessionFrom } from "@/lib/workspace/http";
import { storeBackend } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, signedIn: false }, 401);
  return json({
    ok: true,
    signedIn: true,
    account: session.account,
    device: { id: session.session.deviceId, since: session.session.createdAt },
    gmailReady: Boolean(gmailConfiguration()),
    backend: storeBackend(),
  });
}
