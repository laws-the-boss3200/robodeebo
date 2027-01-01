import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { recordSecurityEvent } from "@/lib/security/events";
import { SMS_CONSENT_VERSION, publicSmsSettings, smsConfigFromEnv } from "@/lib/security/sms";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({
  optIn: z.boolean(),
  breach: z.boolean(),
  gmail: z.boolean(),
  blocked: z.boolean(),
  consent: z.boolean(),
});

const CONSENT_LIMIT = { capacity: 20, refillPerSec: 20 / 60 };

/**
 * Save explicit text-alert consent and the per-alert-type toggles. Turning
 * texts on needs a verified phone, the consent checkbox and at least one
 * alert type. Turning them off always works.
 */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to manage text alerts." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/sms/consent", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  if (!smsConfigFromEnv(process.env)) {
    return json({ ok: false, code: "sms_not_configured", error: "Text alerts aren't configured yet. The owner needs to add Sent.dm keys." }, 503);
  }

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "Invalid text alert settings." }, 400);
  const { optIn, breach, gmail, blocked: blockedSites, consent } = input.data;

  const userId = session.account.id;
  const decision = limit(`sms-consent:${userId}`, CONSENT_LIMIT);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  const store = getStore();
  const now = Date.now();
  let row;
  try {
    row = await store.smsSettingsForUser(userId);
  } catch {
    return json({ ok: false, error: "Text alert settings could not be saved. Try again in a moment." }, 503);
  }
  if (!row || !row.phone) return json({ ok: false, error: "Add and verify a phone number first." }, 400);
  if (optIn && !row.verified) return json({ ok: false, error: "Verify your phone number before turning on text alerts." }, 400);
  if (optIn && !consent) return json({ ok: false, error: "Check the consent box to turn on text alerts." }, 400);
  if (optIn && !breach && !gmail && !blockedSites) return json({ ok: false, error: "Choose at least one alert type." }, 400);

  const next = {
    ...row,
    optIn,
    optInAt: optIn ? now : 0,
    consentVersion: optIn ? SMS_CONSENT_VERSION : "",
    alertBreach: breach,
    alertGmail: gmail,
    alertBlocked: blockedSites,
    // A fresh consent on the site clears an earlier STOP keyword note.
    lastKeyword: optIn ? "" : row.lastKeyword,
    updatedAt: now,
  };
  try {
    await store.saveSmsSettings(next);
  } catch {
    return json({ ok: false, error: "Text alert settings could not be saved. Try again in a moment." }, 503);
  }
  await recordSecurityEvent(store, {
    userId,
    at: now,
    kind: optIn ? "sms.consent.on" : "sms.consent.off",
    severity: optIn ? "good" : "info",
    title: optIn ? "Text alerts turned on" : "Text alerts turned off",
    detail: optIn
      ? `Consent saved for text alerts. Alert types: ${[breach ? "breaches" : "", gmail ? "dangerous Gmail" : "", blockedSites ? "blocked threats" : ""].filter(Boolean).join(", ")}.`
      : "Text alerts are off. No more alert texts will be sent until consent is given again.",
  });
  return json({ ok: true, settings: publicSmsSettings(next) });
}
