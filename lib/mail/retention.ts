// Mail retention. Only what the inbox needs to draw a row and its verdict is
// kept: envelope metadata, a short snippet, and the findings. Bodies,
// attachments and full HTML are never written to storage.

import type { IncomingMessage, ScanResult, StoredMessage } from "./types";
import { domainFromAddress } from "./sender";

export const RETENTION_DAYS = 30;
export const MAX_SUBJECT = 200;
export const MAX_SNIPPET = 280;

function clip(value: string, max: number): string {
  const compact = (value ?? "").replace(/\s+/g, " ").trim();
  return compact.length > max ? `${compact.slice(0, max - 1)}…` : compact;
}

/**
 * Strip a scanned message down to what is stored. The body is dropped here, so
 * callers cannot accidentally persist it by passing the raw message around.
 */
export function minimizeMessage(message: IncomingMessage, scan: ScanResult, now = Date.now()): StoredMessage {
  return {
    id: message.id,
    fromName: clip(message.from.name, 120),
    fromAddress: message.from.address.toLowerCase(),
    fromDomain: domainFromAddress(message.from.address),
    replyTo: message.replyTo ?? null,
    subject: clip(message.subject, MAX_SUBJECT),
    snippet: clip(message.text, MAX_SNIPPET),
    receivedAt: message.receivedAt,
    linkCount: message.links.length,
    verdict: scan.verdict,
    quarantined: scan.quarantined,
    tactics: scan.tactics,
    sender: scan.sender,
    links: scan.links,
    reasons: scan.reasons,
    scannedAt: now,
  };
}

/** Disconnect means disconnect: every stored message for the account goes. */
export function onDisconnect<T>(_messages: T[]): T[] {
  return [];
}

export function expired(scanAt: number, now: number, days = RETENTION_DAYS): boolean {
  return now - scanAt > days * 86_400_000;
}

/** Rows that should be pruned, newest retention window kept. */
export function prune(messages: StoredMessage[], now: number, days = RETENTION_DAYS): StoredMessage[] {
  return messages.filter((m) => !expired(m.scannedAt, now, days));
}

/** Newest first, quarantined first within the same timestamp. */
export function sortForInbox(messages: StoredMessage[]): StoredMessage[] {
  return [...messages].sort((a, b) => {
    if (a.receivedAt !== b.receivedAt) return b.receivedAt - a.receivedAt;
    return Number(b.quarantined) - Number(a.quarantined);
  });
}
