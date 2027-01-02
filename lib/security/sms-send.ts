// Server-side text alert sender. Sends only template messages through Sent.dm
// with a minimal count parameter, only to a verified phone that has explicit
// consent, only for the alert types the user left switched on, and at most at
// the per-user rate limit. Never throws: alerts must never break a caller.

import "server-only";
import { limit } from "../mesh";
import type { WorkspaceStore } from "../workspace/store";
import { createSentClient, firstMessageId, type SentClientLike } from "./sent";
import {
  SMS_SEND_LIMIT,
  smsAlertParameters,
  smsConfigFromEnv,
  smsTemplateId,
  smsToggleField,
  type SmsAlertKind,
  type SmsConfig,
} from "./sms";

export type SmsSendReason =
  | "sent"
  | "not_configured"
  | "no_phone"
  | "not_verified"
  | "not_opted_in"
  | "type_off"
  | "rate_limited"
  | "send_failed";

export interface SmsSendResult {
  configured: boolean;
  sent: boolean;
  reason: SmsSendReason;
}

/** Send one alert text to a user when every rule allows it. */
export async function sendSmsAlertToUser(input: {
  store: WorkspaceStore;
  userId: string;
  kind: SmsAlertKind;
  count?: number;
  config?: SmsConfig | null;
  client?: SentClientLike;
  now?: number;
}): Promise<SmsSendResult> {
  const config = input.config === undefined ? smsConfigFromEnv(process.env) : input.config;
  if (!config) return { configured: false, sent: false, reason: "not_configured" };
  const now = input.now ?? Date.now();

  try {
    let settings = await input.store.smsSettingsForUser(input.userId);
    if (!settings || !settings.phone) return { configured: true, sent: false, reason: "no_phone" };
    if (!settings.verified) return { configured: true, sent: false, reason: "not_verified" };
    if (!settings.optIn) return { configured: true, sent: false, reason: "not_opted_in" };
    if (!settings[smsToggleField(input.kind)]) return { configured: true, sent: false, reason: "type_off" };

    // Rate limit only real send attempts, so skipped alerts do not burn the user's quota.
    const decision = limit(`sms-send:${input.userId}`, SMS_SEND_LIMIT);
    if (!decision.allowed) return { configured: true, sent: false, reason: "rate_limited" };

    const client = input.client ?? createSentClient(config.apiKey);
    let messageId = "";
    try {
      const res = await client.messages.send(
        {
          to: [settings.phone],
          channel: config.channels,
          template: { id: smsTemplateId(input.kind, config), parameters: smsAlertParameters(input.count) },
        },
        { maxRetries: 0 },
      );
      messageId = firstMessageId(res);
    } catch {
      return { configured: true, sent: false, reason: "send_failed" };
    }

    settings = { ...settings, lastSentAt: now, lastMessageId: messageId.slice(0, 120), lastDeliveryStatus: "", updatedAt: now };
    try {
      await input.store.saveSmsSettings(settings);
    } catch {
      /* the text went out; a bookkeeping failure must not report a failed send */
    }
    return { configured: true, sent: true, reason: "sent" };
  } catch {
    return { configured: true, sent: false, reason: "send_failed" };
  }
}

/** Send the 6-digit verification code using the verification template. */
export async function sendSmsVerifyCode(input: {
  phone: string;
  code: string;
  config: SmsConfig;
  client?: SentClientLike;
}): Promise<{ sent: boolean; messageId: string }> {
  try {
    const client = input.client ?? createSentClient(input.config.apiKey);
    const res = await client.messages.send(
      {
        to: [input.phone],
        channel: input.config.channels,
        template: { id: input.config.templateVerify, parameters: { [input.config.verifyParam]: input.code } },
      },
      { maxRetries: 0 },
    );
    return { sent: true, messageId: firstMessageId(res) };
  } catch {
    return { sent: false, messageId: "" };
  }
}
