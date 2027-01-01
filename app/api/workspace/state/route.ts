import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { sortForInbox } from "@/lib/mail/retention";
import { velocitySummary } from "@/lib/auth/signin";
import { AUTH_COOKIES } from "@/lib/workspace/auth";
import { cookieValue, sessionFrom } from "@/lib/workspace/http";
import { withRole } from "@/lib/owner";
import { gmailConfiguration, syncMailbox } from "@/lib/workspace/mail";
import { getStore, storeBackend } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

/** Everything the workspace panes draw, for the signed-in account only. */
export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to open the workspace." }, 401);

  const store = getStore();
  const userId = session.account.id;
  const mail = await store.mailAccountForUser(userId);

  // Poll on each load, but no more than once a minute.
  if (mail && mail.lastSyncAt < Date.now() - 60_000) {
    try {
      await syncMailbox({ store, userId });
    } catch (e) {
      console.warn("mail sync failed:", e instanceof Error ? e.message : e);
    }
  }

  const [messages, activity, signIns, devices, sessions] = await Promise.all([
    store.messagesForUser(userId),
    store.activityForUser(userId, 100),
    store.signInsForUser(userId, Date.now() - 60 * 60_000),
    store.devicesForUser(userId),
    store.sessionsForUser(userId),
  ]);

  return json({
    ok: true,
    account: withRole(session.account),
    backend: storeBackend(),
    gmailReady: Boolean(gmailConfiguration()),
    mail: mail ? { email: mail.email, connectedAt: mail.connectedAt, lastSyncAt: mail.lastSyncAt } : null,
    messages: sortForInbox(messages),
    activity,
    signIn: velocitySummary(signIns.map((s) => ({ at: s.at, ipKey: s.ipKey, deviceId: s.deviceId, succeeded: s.succeeded })), Date.now()),
    devices: devices.map((d) => ({ id: d.deviceId, label: d.label, lastSeenAt: d.lastSeenAt })),
    sessions: sessions.filter((s) => !s.revokedAt).length,
    signedInOn: cookieValue(req, AUTH_COOKIES.device) === session.session.deviceId,
  });
}
