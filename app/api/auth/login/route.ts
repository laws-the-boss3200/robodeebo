import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { deviceLabel } from "@/lib/auth/sessions";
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
  let result: AuthResult;
  try {
    result = await signIn(
      { store: getStore() },
      {
        email: input.data.email,
        password: input.data.password,
        deviceId: device.id,
        deviceLabel: deviceLabel(req.headers.get("user-agent")),
        ipKey: await ipKeyOf(req),
      },
    );
  } catch (e) {
    // A store that cannot answer is our fault, not the visitor's network.
    console.error("auth login: account store failed:", e instanceof Error ? e.message : e);
    return json({ ok: false, error: "Sign-in is temporarily unavailable: the account store did not answer. Try again in a moment." }, 503);
  }

  if (!result.ok) {
    const res = json({ ok: false, error: result.error, revoked: result.revoked ?? 0, requiresDeviceApproval: result.requiresDeviceApproval ?? false }, result.status);
    return device.isNew ? attachDevice(res, device.id) : res;
  }
  return attachSession(json({ ok: true, account: result.account }), result.token, result.deviceId);
}
