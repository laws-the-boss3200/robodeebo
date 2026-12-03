// A first-time device is not trusted on the password alone. The sign-in creates
// one sealed, short-lived confirmation token and mails a link that contains it;
// following the link is what registers the device and opens the session.
//
// The token is AES-GCM sealed with the mesh secret (lib/mail/tokens), so it
// cannot be forged or read client-side, and it expires even if the mail is
// forwarded. No database row is needed to hold it.

import { openToken, sealToken } from "../mail/tokens";

export const DEVICE_CONFIRM_TTL_MS = 30 * 60_000;

export interface DeviceConfirm {
  userId: string;
  email: string;
  deviceId: string;
  deviceLabel: string;
  expiresAt: number;
}

interface Stored extends DeviceConfirm {
  v: 1;
}

export async function sealDeviceConfirm(input: DeviceConfirm): Promise<string> {
  const payload: Stored = { v: 1, ...input };
  return sealToken(JSON.stringify(payload));
}

/** Returns null for a forged, truncated or expired token. */
export async function openDeviceConfirm(token: string, now = Date.now()): Promise<DeviceConfirm | null> {
  if (!token) return null;
  const plain = await openToken(token);
  if (!plain) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(plain);
  } catch {
    return null;
  }
  const doc = parsed as Partial<Stored> | null;
  if (!doc || doc.v !== 1) return null;
  if (typeof doc.userId !== "string" || typeof doc.email !== "string" || typeof doc.deviceId !== "string") return null;
  if (typeof doc.deviceLabel !== "string" || typeof doc.expiresAt !== "number") return null;
  if (doc.expiresAt <= now) return null;
  if (doc.deviceId.length < 8 || doc.deviceId.length > 100) return null;
  return {
    userId: doc.userId,
    email: doc.email,
    deviceId: doc.deviceId,
    deviceLabel: doc.deviceLabel.slice(0, 120),
    expiresAt: doc.expiresAt,
  };
}

/** Absolute confirmation link for the email. */
export function deviceConfirmUrl(origin: string, token: string): string {
  return `${origin.replace(/\/+$/, "")}/api/auth/device/confirm?token=${encodeURIComponent(token)}`;
}
