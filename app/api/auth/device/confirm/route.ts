import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { deviceLabel } from "@/lib/auth/sessions";
import { createToken, deviceFingerprint, hashToken } from "@/lib/auth/sessions";
import { openDeviceConfirm } from "@/lib/auth/deviceconfirm";
import { requestOrigin } from "@/lib/site";
import { attachSession, ipKeyOf } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

/**
 * The emailed link lands here. Possession of the sealed token is the proof that
 * the account's mailbox owner approved this device, so this is what registers
 * the device and opens the session — never the password alone.
 */
export async function GET(req: NextRequest) {
  const origin = requestOrigin(req.headers);
  const token = new URL(req.url).searchParams.get("token") ?? "";
  const pending = await openDeviceConfirm(token);
  if (!pending) return NextResponse.redirect(`${origin}/login?device=expired`, 303);

  const store = getStore();
  const account = await store.accountByEmail(pending.email).catch(() => null);
  if (!account || account.id !== pending.userId) {
    return NextResponse.redirect(`${origin}/login?device=expired`, 303);
  }

  const now = Date.now();
  const label = pending.deviceLabel || deviceLabel(req.headers.get("user-agent"));
  try {
    await store.upsertDevice({
      id: crypto.randomUUID(),
      userId: account.id,
      deviceId: pending.deviceId,
      label,
      fingerprint: deviceFingerprint(label, null),
      firstSeenAt: now,
      lastSeenAt: now,
    });

    const sessionToken = createToken();
    await store.createSession({
      id: crypto.randomUUID(),
      userId: account.id,
      tokenHash: await hashToken(sessionToken),
      deviceId: pending.deviceId,
      deviceLabel: label,
      createdAt: now,
      lastSeenAt: now,
    });
    await store.recordSignIn({
      id: crypto.randomUUID(),
      userId: account.id,
      at: now,
      ipKey: await ipKeyOf(req),
      deviceId: pending.deviceId,
      succeeded: true,
      reason: "device confirmed by email",
    });
    await store.logActivity({
      id: crypto.randomUUID(),
      userId: account.id,
      at: now,
      actor: "user",
      action: "signin.device_confirmed",
      detail: `New device confirmed by email (${label})`,
    });

    const res = NextResponse.redirect(`${origin}/dashboard?device=confirmed`, 303);
    return attachSession(res, sessionToken, pending.deviceId);
  } catch (e) {
    console.error("device confirm: could not open the session:", e instanceof Error ? e.message : e);
    return NextResponse.redirect(`${origin}/login?device=failed`, 303);
  }
}
