import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { deviceLabel } from "@/lib/auth/sessions";
import { DEVICE_CONFIRM_TTL_MS, deviceConfirmUrl, sealDeviceConfirm } from "@/lib/auth/deviceconfirm";
import { sendDeviceConfirmation } from "@/lib/mail/send";
import { requestOrigin } from "@/lib/site";
import { signIn, type AuthResult } from "@/lib/workspace/auth";
import { getStore } from "@/lib/workspace/store";
import { attachDevice, attachSession, deviceIdFrom, ipKeyOf } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

const schema = z.object({
  email: z.string().trim().toLowerCase().max(254).email("Enter a valid email address."),
  password: z.string().min(1, "Enter your password.").max(200),
});

export async function POST(req: NextRequest) {
  try {
    return await handle(req);
  } catch (e) {
    console.error("auth login: unhandled failure:", e instanceof Error ? e.message : e);
    return json({ ok: false, error: "Sign-in could not be completed because of a server problem. Try again in a moment." }, 503);
  }
}

async function handle(req: NextRequest) {
  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/auth/login", parsed.data, RATE_LIMITS.auth, false);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Invalid request." }, 400);

  const device = deviceIdFrom(req);
  const label = deviceLabel(req.headers.get("user-agent"));
  let result: AuthResult;
  try {
    result = await signIn(
      { store: getStore() },
      {
        email: input.data.email,
        password: input.data.password,
        deviceId: device.id,
        deviceLabel: label,
        ipKey: await ipKeyOf(req),
      },
    );
  } catch (e) {
    // A store that cannot answer is our fault, not the visitor's network.
    console.error("auth login: account store failed:", e instanceof Error ? e.message : e);
    return json({ ok: false, error: "Sign-in is temporarily unavailable: the account store did not answer. Try again in a moment." }, 503);
  }

  if (!result.ok) {
    // A correct password from a new device is confirmation, not a rejection: mail
    // a single-use link, and keep every existing session untouched.
    if (result.requiresDeviceApproval && result.accountId) {
      const token = await sealDeviceConfirm({
        userId: result.accountId,
        email: input.data.email,
        deviceId: device.id,
        deviceLabel: label,
        expiresAt: Date.now() + DEVICE_CONFIRM_TTL_MS,
      });
      const url = deviceConfirmUrl(requestOrigin(req.headers), token);
      const sent = await sendDeviceConfirmation({ to: input.data.email, url, label });
      if (!sent.delivered) {
        // Fail closed. The link and token stay on the server: handing either to
        // the browser would let the password alone approve a new device.
        console.error("auth login: device confirmation email not sent:", sent.transport, sent.error ?? "no transport");
        const res = json(
          { ok: false, requiresDeviceApproval: true, error: "We couldn't send your confirmation email. Try again shortly." },
          503,
        );
        return attachDevice(res, device.id);
      }
      const res = json(
        { ok: false, requiresDeviceApproval: true, error: "New device. Check your email for the confirmation link, then open the dashboard." },
        202,
      );
      return attachDevice(res, device.id);
    }
    const res = json({ ok: false, error: result.error, revoked: result.revoked ?? 0, requiresDeviceApproval: result.requiresDeviceApproval ?? false }, result.status);
    return device.isNew ? attachDevice(res, device.id) : res;
  }
  return attachSession(json({ ok: true, account: result.account }), result.token, result.deviceId);
}
