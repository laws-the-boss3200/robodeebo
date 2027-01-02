import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { recordSecurityEvent } from "@/lib/security/events";
import { normalizePhone, smsConfigFromEnv } from "@/lib/security/sms";
import { isWebhookSeen, markWebhookSeen, verifySentWebhookSignature } from "@/lib/security/sms-webhook";
import { getStore, type SmsSettingsRow } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const MAX_WEBHOOK_BYTES = 64 * 1024;

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function keywordRow(row: SmsSettingsRow, keyword: string, now: number): SmsSettingsRow {
  if (keyword === "STOP" || keyword === "CANCEL" || keyword === "UNSUBSCRIBE" || keyword === "QUIT" || keyword === "END") {
    return { ...row, optIn: false, optInAt: 0, consentVersion: "", lastKeyword: keyword, lastKeywordAt: now, updatedAt: now };
  }
  // START, UNSTOP, SUBSCRIBE and HELP are recorded, but texts stay off until the consent box is checked again.
  return { ...row, lastKeyword: keyword, lastKeywordAt: now, updatedAt: now };
}

/**
 * Sent.dm delivery and inbound webhook. Every request is verified against the
 * Standard Webhooks signature and a 300-second timestamp window before the
 * body is trusted. Handles delivery status updates and STOP-style opt-outs.
 */
export async function POST(req: NextRequest) {
  // Reject a declared oversized payload before reading the body at all.
  const declared = Number(req.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_WEBHOOK_BYTES) {
    return json({ ok: false, error: "payload too large" }, 413);
  }
  const raw = await req.text();
  // Content-length can be absent or understated, so also check the real byte length.
  if (Buffer.byteLength(raw, "utf8") > MAX_WEBHOOK_BYTES) return json({ ok: false, error: "payload too large" }, 413);

  const config = smsConfigFromEnv(process.env);
  const secret = config?.webhookSecret ?? (process.env.SENT_DM_WEBHOOK_SECRET ?? "").trim();
  if (!secret) return json({ ok: false, error: "Sent.dm webhook secret is not configured." }, 503);

  const verification = verifySentWebhookSignature({
    rawBody: raw,
    headers: {
      id: req.headers.get("webhook-id"),
      timestamp: req.headers.get("webhook-timestamp"),
      signature: req.headers.get("webhook-signature"),
    },
    secret,
    now: Date.now(),
  });
  if (!verification.ok) {
    return json({ ok: false, error: "Invalid webhook signature." }, 401);
  }

  const eventId = (req.headers.get("webhook-id") ?? "").trim();
  if (isWebhookSeen(eventId)) return new Response(null, { status: 204 });

  let body: Record<string, unknown>;
  try {
    body = asRecord(JSON.parse(raw));
  } catch {
    return json({ ok: false, error: "invalid JSON" }, 400);
  }
  const event = typeof body.event === "string" ? body.event : "";
  const payload = asRecord(body.payload);
  const now = Date.now();
  const store = getStore();

  try {
    if (event === "message.received") {
      const phone = normalizePhone(payload.inbound_number) ?? normalizePhone(payload.from);
      const keyword = typeof payload.text === "string" ? payload.text.trim().toUpperCase() : "";
      if (phone && (keyword === "STOP" || keyword === "CANCEL" || keyword === "UNSUBSCRIBE" || keyword === "QUIT" || keyword === "END" || keyword === "START" || keyword === "UNSTOP" || keyword === "SUBSCRIBE" || keyword === "HELP")) {
        const rows = await store.smsSettingsByPhone(phone);
        for (const row of rows) {
          await store.saveSmsSettings(keywordRow(row, keyword, now));
          const stalled = ["STOP", "CANCEL", "UNSUBSCRIBE", "QUIT", "END"].includes(keyword);
          await recordSecurityEvent(store, {
            userId: row.userId,
            at: now,
            kind: stalled ? "sms.opted_out" : "sms.keyword",
            severity: stalled ? "info" : "good",
            title: stalled ? "Text alerts stopped by reply" : "Text reply received",
            detail: stalled
              ? `A ${keyword} reply turned text alerts off. They stay off until consent is given again in settings.`
              : `A ${keyword} reply was received. Text alerts stay off until consent is given in settings.`,
          });
        }
      }
    } else if (event.startsWith("message.")) {
      const phone = normalizePhone(payload.outbound_number);
      const status = String(payload.message_status ?? event.slice("message.".length) ?? "").trim().toUpperCase().slice(0, 40);
      if (phone && status) {
        const rows = await store.smsSettingsByPhone(phone);
        for (const row of rows) {
          await store.saveSmsSettings({ ...row, lastDeliveryStatus: status, updatedAt: now });
        }
      }
    }
  } catch {
    // Storage failure: return 503 so Sent retries this delivery later.
    return json({ ok: false, error: "Webhook could not be stored. Try again." }, 503);
  }

  markWebhookSeen(eventId, now);
  return new Response(null, { status: 204 });
}
