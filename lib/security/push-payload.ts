// Web push payload builders. Pure: no network, no keys. Push texts never
// include an email address, a password, a file name or mail content.

export type PushKind = "breach" | "gmail" | "blocked" | "test";

export interface PushPayload {
  title: string;
  body: string;
  /** Path on robodeebo.online to open when the notification is tapped. */
  url: string;
  tag: string;
  kind: PushKind;
}

export interface PushPayloadInput {
  title: string;
  body: string;
  url?: string;
  tag?: string;
  kind?: PushKind;
}

const MAX_TITLE = 80;
const MAX_BODY = 200;

function clip(value: unknown, max: number, fallback: string): string {
  const text = typeof value === "string" ? value.replace(/\s+/g, " ").trim() : "";
  return (text || fallback).slice(0, max);
}

function safePath(value: unknown): string {
  if (typeof value === "string" && value.startsWith("/") && !value.startsWith("//")) return value.slice(0, 200);
  return "/security";
}

/** Normalize any push payload into the fixed shape the service worker expects. */
export function buildPushPayload(input: PushPayloadInput): PushPayload {
  const kind: PushKind = input.kind === "breach" || input.kind === "gmail" || input.kind === "blocked" || input.kind === "test" ? input.kind : "test";
  return {
    title: clip(input.title, MAX_TITLE, "Robo Deebo"),
    body: clip(input.body, MAX_BODY, "Open Robo Deebo for details."),
    url: safePath(input.url),
    tag: clip(input.tag, 64, kind),
    kind,
  };
}

/** New breach(es) found for a monitored email. Uses a masked hint, never the address. */
export function breachPushPayload(input: { breaches: { name: string; date: string }[]; monitoredCount?: number }): PushPayload {
  const list = Array.isArray(input.breaches) ? input.breaches : [];
  const names = list.slice(0, 3).map((b) => clip(b.name, 40, "a breach")).join(", ");
  const more = list.length > 3 ? ` and ${list.length - 3} more` : "";
  return buildPushPayload({
    kind: "breach",
    title: list.length > 1 ? `${list.length} new breaches found` : "New breach found",
    body: list.length === 0 ? "A monitored email appeared in a new breach. Open Robo Deebo to review it." : `${names}${more}. Change that password anywhere you reused it.`,
    url: "/security/breach",
    tag: `breach-${list[0]?.name ?? "new"}`,
  });
}

/** A dangerous Gmail message was held at the door. */
export function gmailPushPayload(input: { count: number; senderDomain?: string }): PushPayload {
  const count = Math.max(1, Math.floor(Number(input.count) || 1));
  const domain = typeof input.senderDomain === "string" && /^[a-z0-9.-]{1,120}$/i.test(input.senderDomain) ? input.senderDomain.toLowerCase() : "";
  return buildPushPayload({
    kind: "gmail",
    title: count === 1 ? "Dangerous email held" : `${count} dangerous emails held`,
    body: domain ? `A message from ${domain} was held at the door. Do not open it.` : "A dangerous message was held before it reached your inbox.",
    url: "/dashboard",
    tag: "gmail-held",
  });
}

/** The browser extension blocked (or warned about) a dangerous site. */
export function blockedPushPayload(input: { hosts: string[] }): PushPayload {
  const hosts = (Array.isArray(input.hosts) ? input.hosts : [])
    .map((h) => clip(h, 80, ""))
    .filter((h) => /^[a-z0-9.-]+$/i.test(h));
  const first = hosts[0] ?? "a dangerous site";
  return buildPushPayload({
    kind: "blocked",
    title: hosts.length > 1 ? `${hosts.length} dangerous sites blocked` : "Dangerous site blocked",
    body: `${first} was blocked by Robo Deebo. You did not open it.`,
    url: "/security",
    tag: "extension-block",
  });
}

/** A test notification, used to confirm a phone can receive alerts. */
export function testPushPayload(): PushPayload {
  return buildPushPayload({
    kind: "test",
    title: "Alerts are on",
    body: "Robo Deebo will alert you about new breaches, dangerous email and blocked sites.",
    url: "/security/install",
    tag: "test",
  });
}

/** Parse and normalize a notification body received by the service worker. */
export function readPushPayload(data: unknown): PushPayload {
  if (typeof data === "string") {
    try {
      return readPushPayload(JSON.parse(data));
    } catch {
      return buildPushPayload({ title: "Robo Deebo", body: data, kind: "test" });
    }
  }
  if (!data || typeof data !== "object") return buildPushPayload({ title: "Robo Deebo", body: "Open Robo Deebo for details.", kind: "test" });
  const raw = data as Partial<PushPayloadInput>;
  return buildPushPayload({ title: raw.title ?? "", body: raw.body ?? "", url: raw.url, tag: raw.tag, kind: raw.kind });
}

export interface PushNotificationOptions {
  body: string;
  tag: string;
  icon: string;
  badge: string;
  data: { url: string; kind: PushKind };
  renotify?: boolean;
}

/** Options passed to ServiceWorkerRegistration.showNotification. */
export function notificationOptions(payload: PushPayload): PushNotificationOptions {
  const safe = buildPushPayload(payload);
  return {
    body: safe.body,
    tag: safe.tag,
    icon: "/icons/icon-192.png",
    badge: "/icons/badge-96.png",
    data: { url: safe.url, kind: safe.kind },
    renotify: true,
  };
}
