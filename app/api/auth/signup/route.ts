import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { deviceLabel } from "@/lib/auth/sessions";
import { signUp, type AuthResult } from "@/lib/workspace/auth";
import { getStore, lastStoreFailure, safeStoreDetail } from "@/lib/workspace/store";
import { attachDevice, attachSession, deviceIdFrom, ipKeyOf } from "@/lib/workspace/http";
import { runBreachCheck } from "@/lib/security/breach-service";

export const dynamic = "force-dynamic";

const schema = z.object({
  name: z.string().trim().min(1, "Tell us what to call you.").max(120),
  email: z.string().trim().toLowerCase().max(254).email("Enter a valid email address."),
  password: z.string().min(10, "Use at least 10 characters for your password.").max(200),
});

export async function POST(req: NextRequest) {
  try {
    return await handle(req);
  } catch (e) {
    console.error("auth signup: unhandled failure:", e instanceof Error ? e.message : e);
    return json({ ok: false, error: "Account creation could not be completed because of a server problem. Try again in a moment." }, 503);
  }
}

async function handle(req: NextRequest) {
  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/auth/signup", parsed.data, RATE_LIMITS.auth, true);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Invalid request." }, 400);

  const device = deviceIdFrom(req);
  let result: AuthResult;
  try {
    result = await signUp(
      { store: getStore() },
      {
        name: input.data.name,
        email: input.data.email,
        password: input.data.password,
        deviceId: device.id,
        deviceLabel: deviceLabel(req.headers.get("user-agent")),
        ipKey: await ipKeyOf(req),
      },
    );
  } catch (e) {
    console.error("auth signup: account store failed:", e instanceof Error ? e.message : e);
    // Name the failing call and its sanitized reason, so a broken deployment can
    // be diagnosed from the response instead of the dashboard logs.
    const failure = lastStoreFailure();
    const detail = failure ? `${failure.kind} ${failure.op}: ${failure.detail}` : safeStoreDetail(e);
    console.error("auth signup: store failure detail:", detail);
    return json(
      {
        ok: false,
        code: "store_unavailable",
        error: "Account creation is temporarily unavailable: the account store did not answer. Try again in a moment.",
        detail,
      },
      503,
    );
  }

  if (!result.ok) {
    const res = json({ ok: false, error: result.error }, result.status);
    return device.isNew ? attachDevice(res, device.id) : res;
  }
  // Breach monitoring starts at signup. A failed check never blocks the account.
  await runBreachCheck({ store: getStore(), userId: result.account.id, email: result.account.email });

  return attachSession(json({ ok: true, account: result.account }, 201), result.token, result.deviceId);
}
