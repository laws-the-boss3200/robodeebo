import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import {
  SMS_CODE_LIMIT,
  SMS_CODE_TTL_MS,
  generateSmsCode,
  hashSmsCode,
  normalizePhone,
  publicSmsSettings,
  smsCodeExpired,
  smsConfigFromEnv,
} from "@/lib/security/sms";
import { sendSmsVerifyCode } from "@/lib/security/sms-send";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore, type SmsSettingsRow } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({ phone: z.string().trim().min(1).max(40) });

/**
 * Add or change a phone number. Sends a 6-digit code with the verification
 * template. Any change resets verification and consent: texts stay off until
 * the new number is verified and the consent box is checked.
 */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to add a phone number for text alerts." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/sms/phone", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const config = smsConfigFromEnv(process.env);
  if (!config) {
    return json({ ok: false, code: "sms_not_configured", error: "Text alerts aren't configured yet. The owner needs to add Sent.dm keys." }, 503);
  }

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "Enter a phone number in international format, for example +14155551234." }, 400);
  const phone = normalizePhone(input.data.phone);
  if (!phone) return json({ ok: false, error: "Enter a phone number in international format, for example +14155551234." }, 400);

  const userId = session.account.id;
  const decision = limit(`sms-code:${userId}`, SMS_CODE_LIMIT);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  const now = Date.now();
  let existing: SmsSettingsRow | null = null;
  try {
    existing = await getStore().smsSettingsForUser(userId);
  } catch {
    return json({ ok: false, error: "Text alerts could not be updated. Try again in a moment." }, 503);
  }

  // Re-sending to the same unverified number does not need a fresh text if a live code exists.
  if (existing && existing.phone === phone && !existing.verified && existing.codeHash && !smsCodeExpired(existing.codeExpiresAt, now)) {
    return json({ ok: true, verification: "code_sent", expiresInMinutes: Math.round((existing.codeExpiresAt - now) / 60_000), settings: publicSmsSettings(existing) });
  }

  const code = generateSmsCode();
  const sent = await sendSmsVerifyCode({ phone, code, config });
  if (!sent.sent) {
    return json({ ok: false, code: "sms_send_failed", error: "The verification text could not be sent, so nothing was changed. Try again shortly." }, 502);
  }

  const codeHash = await hashSmsCode(code, userId, phone);
  const row: SmsSettingsRow = {
    userId,
    phone,
    verified: false,
    verifiedAt: 0,
    optIn: false,
    optInAt: 0,
    consentVersion: "",
    alertBreach: existing ? existing.alertBreach : true,
    alertGmail: existing ? existing.alertGmail : true,
    alertBlocked: existing ? existing.alertBlocked : true,
    codeHash,
    codeExpiresAt: now + SMS_CODE_TTL_MS,
    codeAttempts: 0,
    lastSentAt: existing?.lastSentAt ?? 0,
    lastMessageId: existing?.lastMessageId ?? "",
    lastDeliveryStatus: "",
    lastKeyword: "",
    lastKeywordAt: 0,
    updatedAt: now,
  };
  try {
    await getStore().saveSmsSettings(row);
  } catch {
    return json({ ok: false, error: "The phone number could not be saved. Try again in a moment." }, 503);
  }
  return json({ ok: true, verification: "code_sent", expiresInMinutes: Math.round(SMS_CODE_TTL_MS / 60_000), settings: publicSmsSettings(row) });
}
