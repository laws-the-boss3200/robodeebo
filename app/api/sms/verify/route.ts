import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { recordSecurityEvent } from "@/lib/security/events";
import {
  SMS_MAX_CODE_ATTEMPTS,
  publicSmsSettings,
  smsCodeExpired,
  smsCodeMatches,
  smsConfigFromEnv,
} from "@/lib/security/sms";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({ code: z.string().trim().regex(/^\d{6}$/, "Enter the 6-digit code from the text.") });

const VERIFY_LIMIT = { capacity: 10, refillPerSec: 10 / 60 };

/** Confirm the 6-digit code sent to the pending phone number. Consent is still required after this. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to verify a phone number." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/sms/verify", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  if (!smsConfigFromEnv(process.env)) {
    return json({ ok: false, code: "sms_not_configured", error: "Text alerts aren't configured yet. The owner needs to add Sent.dm keys." }, 503);
  }

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Enter the 6-digit code from the text." }, 400);

  const userId = session.account.id;
  const decision = limit(`sms-verify:${userId}`, VERIFY_LIMIT);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  const store = getStore();
  const now = Date.now();
  let row;
  try {
    row = await store.smsSettingsForUser(userId);
  } catch {
    return json({ ok: false, error: "Phone verification could not run. Try again in a moment." }, 503);
  }
  if (!row || !row.phone) return json({ ok: false, error: "Add a phone number first." }, 400);
  if (row.verified) return json({ ok: true, verified: true, alreadyVerified: true, settings: publicSmsSettings(row) });
  if (smsCodeExpired(row.codeExpiresAt, now)) return json({ ok: false, error: "That code expired. Send a new code." }, 400);
  if (row.codeAttempts >= SMS_MAX_CODE_ATTEMPTS) return json({ ok: false, error: "Too many wrong codes. Send a new code." }, 400);

  if (!(await smsCodeMatches(input.data.code, userId, row.phone, row.codeHash))) {
    try {
      await store.saveSmsSettings({ ...row, codeAttempts: row.codeAttempts + 1, updatedAt: now });
    } catch {
      /* the failure is still reported below */
    }
    return json({ ok: false, error: "That code is not correct. Check the text and try again." }, 400);
  }

  const next = { ...row, verified: true, verifiedAt: now, codeHash: "", codeExpiresAt: 0, codeAttempts: 0, updatedAt: now };
  try {
    await store.saveSmsSettings(next);
  } catch {
    return json({ ok: false, error: "Phone verification could not be saved. Try again in a moment." }, 503);
  }
  await recordSecurityEvent(store, {
    userId,
    at: now,
    kind: "sms.verified",
    severity: "good",
    title: "Phone verified for text alerts",
    detail: "Text alerts stay off until you check the consent box in settings.",
  });
  return json({ ok: true, verified: true, settings: publicSmsSettings(next) });
}
