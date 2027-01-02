// Sent.dm webhook signature verification (Standard Webhooks, Svix-compatible).
// The signature covers `${webhook-id}.${webhook-timestamp}.${rawBody}` with
// HMAC-SHA256 using the endpoint's whsec_ secret. Reject missing headers, bad
// signatures and stale timestamps (more than 300 seconds away).

import { createHmac, timingSafeEqual } from "node:crypto";

export const SENT_WEBHOOK_TOLERANCE_SEC = 300;

// Webhook ids already handled. Sent repeats the same id on every retry, so a
// repeat delivery changes nothing (in-process cache, bounded to 24 hours / 1000 ids).
const seenEvents = new Map<string, number>();
const SEEN_TTL_MS = 24 * 60 * 60_000;
const SEEN_MAX = 1000;

function pruneSeen(now: number): void {
  for (const [key, at] of [...seenEvents]) {
    if (now - at > SEEN_TTL_MS) seenEvents.delete(key);
  }
}

/** True when this webhook-id was already handled. */
export function isWebhookSeen(id: string, now = Date.now()): boolean {
  pruneSeen(now);
  return seenEvents.has(id);
}

/** Record a handled webhook-id. Returns false when it was already seen. */
export function markWebhookSeen(id: string, now = Date.now()): boolean {
  pruneSeen(now);
  if (seenEvents.has(id)) return false;
  seenEvents.set(id, now);
  if (seenEvents.size > SEEN_MAX) {
    const oldest = seenEvents.keys().next().value;
    if (typeof oldest === "string") seenEvents.delete(oldest);
  }
  return true;
}

/** Test-only reset for the dedupe cache. */
export function __resetWebhookDedupeForTests(): void {
  seenEvents.clear();
}

export interface SentWebhookHeaders {
  id: string | null | undefined;
  timestamp: string | null | undefined;
  signature: string | null | undefined;
}

export interface WebhookVerification {
  ok: boolean;
  reason?: "missing_secret" | "missing_headers" | "bad_timestamp" | "stale_timestamp" | "bad_signature";
}

function keyBytes(secret: string): Buffer | null {
  const trimmed = secret.trim();
  const raw = trimmed.startsWith("whsec_") ? trimmed.slice("whsec_".length) : trimmed;
  if (!raw) return null;
  try {
    const bytes = Buffer.from(raw, "base64");
    return bytes.length > 0 ? bytes : null;
  } catch {
    return null;
  }
}

/** True only when the request carries a valid signature and a fresh timestamp. */
export function verifySentWebhookSignature(input: {
  rawBody: string;
  headers: SentWebhookHeaders;
  secret: string;
  now?: number;
  toleranceSec?: number;
}): WebhookVerification {
  const key = keyBytes(input.secret ?? "");
  if (!key) return { ok: false, reason: "missing_secret" };

  const id = (input.headers.id ?? "").trim();
  const timestamp = (input.headers.timestamp ?? "").trim();
  const signature = (input.headers.signature ?? "").trim();
  if (!id || !timestamp || !signature) return { ok: false, reason: "missing_headers" };
  if (!/^\d+$/.test(timestamp)) return { ok: false, reason: "bad_timestamp" };

  const nowSec = Math.floor((input.now ?? Date.now()) / 1000);
  const tolerance = input.toleranceSec ?? SENT_WEBHOOK_TOLERANCE_SEC;
  if (Math.abs(nowSec - Number(timestamp)) > tolerance) return { ok: false, reason: "stale_timestamp" };

  const expected = createHmac("sha256", key).update(`${id}.${timestamp}.${input.rawBody}`).digest();
  // The header can hold several space-separated signatures (key rotation); any match is valid.
  for (const part of signature.split(" ")) {
    const [version, value] = part.split(",", 2);
    if (version !== "v1" || !value) continue;
    let provided: Buffer;
    try {
      provided = Buffer.from(value, "base64");
    } catch {
      continue;
    }
    if (provided.length === expected.length && timingSafeEqual(provided, expected)) return { ok: true };
  }
  return { ok: false, reason: "bad_signature" };
}

/** Sign a webhook body the same way Sent does. Used by tests and local webhook checks. */
export function signSentWebhook(input: { id: string; timestamp: string | number; rawBody: string; secret: string }): string {
  const key = keyBytes(input.secret);
  if (!key) throw new Error("invalid webhook secret");
  const mac = createHmac("sha256", key).update(`${input.id}.${input.timestamp}.${input.rawBody}`).digest("base64");
  return `v1,${mac}`;
}
