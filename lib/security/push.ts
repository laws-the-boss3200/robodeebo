// Server-side Web Push sender (VAPID). Keys come only from env
// VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY. Without them push is "not configured"
// and nothing is sent: no fake success.

import "server-only";
import * as webpushModule from "web-push";
import type { WorkspaceStore } from "../workspace/store";
import { buildPushPayload, type PushPayload, type PushPayloadInput } from "./push-payload";

export interface PushConfig {
  publicKey: string;
  privateKey: string;
  subject: string;
}

export function pushConfigFromEnv(source: Partial<Record<string, string | undefined>> = process.env): PushConfig | null {
  const publicKey = (source.VAPID_PUBLIC_KEY ?? "").trim();
  const privateKey = (source.VAPID_PRIVATE_KEY ?? "").trim();
  if (!publicKey || !privateKey) return null;
  const subject = (source.VAPID_SUBJECT ?? "").trim() || "mailto:hello@robodeebo.online";
  return { publicKey, privateKey, subject };
}

export function pushConfigured(source: Partial<Record<string, string | undefined>> = process.env): boolean {
  return pushConfigFromEnv(source) !== null;
}

// web-push 4 is an ES module with named exports only (no default export).
const webpush = webpushModule;

export interface PushSendResult {
  configured: boolean;
  sent: number;
  removed: number;
  failed: number;
}

/**
 * Send one payload to every push subscription stored for a user. Subscriptions
 * the push service says are gone (404/410) are removed. Never throws.
 */
export async function sendPushToUser(input: {
  store: WorkspaceStore;
  userId: string;
  payload: PushPayload | PushPayloadInput;
  config?: PushConfig | null;
  webpushImpl?: typeof webpush;
  now?: number;
}): Promise<PushSendResult> {
  const result: PushSendResult = { configured: false, sent: 0, removed: 0, failed: 0 };
  try {
    const config = input.config === undefined ? pushConfigFromEnv(process.env) : input.config;
    if (!config) return result;
    result.configured = true;

    const impl = input.webpushImpl ?? webpush;
    impl.setVapidDetails(config.subject, config.publicKey, config.privateKey);
    const payload = buildPushPayload({ ...input.payload, tag: input.payload.tag ?? "robodeebo" });
    const body = JSON.stringify(payload);

    let subscriptions: Awaited<ReturnType<WorkspaceStore["pushSubscriptionsForUser"]>> = [];
    try {
      subscriptions = await input.store.pushSubscriptionsForUser(input.userId);
    } catch {
      return result;
    }

    for (const sub of subscriptions.slice(0, 50)) {
      try {
        await impl.sendNotification({ endpoint: sub.endpoint, keys: { p256dh: sub.p256dh, auth: sub.auth } }, body);
        result.sent++;
      } catch (e) {
        const status = (e as { statusCode?: number }).statusCode;
        if (status === 404 || status === 410) {
          try {
            await input.store.removePushSubscription(input.userId, sub.endpoint);
            result.removed++;
          } catch {
            /* ignore removal errors */
          }
        } else {
          result.failed++;
        }
      }
    }
  } catch {
    /* push must never break the caller */
  }
  return result;
}
