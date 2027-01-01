// Text alert rules: Sent.dm configuration, phone normalization, consent
// wording, verification codes and alert templates. Pure helpers only (no
// network, no keys), shared by server routes and the phone-alerts UI.
//
// Privacy: texts are template-only and carry only a small count (or the
// verification code). They never include an email address, hostname, secret
// or phone number.

export const SMS_CONSENT_VERSION = "sms-alerts-v1";

/** Exact consent wording shown next to the opt-in checkbox. */
export const SMS_CONSENT_TEXT =
  "I agree to receive automated security alert text messages from Robo Deebo at this number for new breaches, dangerous Gmail findings and blocked threats. Message frequency varies. Message and data rates may apply. Reply STOP to opt out.";

export const SMS_CODE_TTL_MS = 10 * 60_000;
export const SMS_MAX_CODE_ATTEMPTS = 5;

/** Per-user alert sends: 5 in a burst, refilling at 5 per hour. */
export const SMS_SEND_LIMIT = { capacity: 5, refillPerSec: 5 / 3600 };
/** Verification code requests per user: 3 in a burst, refilling at 3 per 15 minutes. */
export const SMS_CODE_LIMIT = { capacity: 3, refillPerSec: 3 / 900 };

/** Sent's documented opt-out keywords, matched exactly against the trimmed message, ignoring case. */
export const SMS_OPT_OUT_KEYWORDS = new Set(["STOP", "CANCEL", "UNSUBSCRIBE", "QUIT", "END"]);
/** Sent's opt-in keywords. This app never turns texts on from a keyword: consent needs the settings checkbox. */
export const SMS_OPT_IN_KEYWORDS = new Set(["START", "UNSTOP", "SUBSCRIBE"]);
export const SMS_HELP_KEYWORDS = new Set(["HELP"]);

export type SmsChannel = "sms" | "whatsapp" | "rcs";
export type SmsAlertKind = "breach" | "gmail" | "blocked";

export interface SmsConfig {
  apiKey: string;
  templateBreach: string;
  templateThreat: string;
  templateVerify: string;
  verifyParam: string;
  webhookSecret: string;
  channels: SmsChannel[];
}

const CHANNELS: SmsChannel[] = ["sms", "whatsapp", "rcs"];

function parseChannels(raw: string | undefined): SmsChannel[] {
  const list = (raw ?? "")
    .split(",")
    .map((c) => c.trim().toLowerCase())
    .filter((c): c is SmsChannel => (CHANNELS as string[]).includes(c));
  return list.length > 0 ? [...new Set(list)] : ["sms"];
}

const clean = (value: string | undefined): string => (value ?? "").trim();

/**
 * Read the Sent.dm settings. All five pieces are required before text alerts
 * are offered: API key, breach template, threat template, verification
 * template and the webhook signing secret (so STOP can be honoured).
 */
export function smsConfigFromEnv(source: Partial<Record<string, string | undefined>> = process.env): SmsConfig | null {
  const apiKey = clean(source.SENT_DM_API_KEY);
  const templateBreach = clean(source.SENT_DM_TEMPLATE_BREACH);
  const templateThreat = clean(source.SENT_DM_TEMPLATE_THREAT);
  const templateVerify = clean(source.SENT_DM_TEMPLATE_VERIFY);
  const webhookSecret = clean(source.SENT_DM_WEBHOOK_SECRET);
  if (!apiKey || !templateBreach || !templateThreat || !templateVerify || !webhookSecret) return null;
  const verifyParam = /^[a-zA-Z][a-zA-Z0-9_]{0,40}$/.test(clean(source.SENT_DM_VERIFY_PARAM)) ? clean(source.SENT_DM_VERIFY_PARAM) : "code";
  return {
    apiKey,
    templateBreach,
    templateThreat,
    templateVerify,
    verifyParam,
    webhookSecret,
    channels: parseChannels(source.SENT_DM_CHANNELS),
  };
}

export function smsConfigured(source: Partial<Record<string, string | undefined>> = process.env): boolean {
  return smsConfigFromEnv(source) !== null;
}

/** E.164 phone number, or null. Accepts spaces, dashes, dots, parentheses and a leading 00. */
export function normalizePhone(input: unknown): string | null {
  if (typeof input !== "string") return null;
  let value = input.trim().replace(/[\s().-]/g, "");
  if (value.startsWith("00")) value = `+${value.slice(2)}`;
  if (!/^\+[1-9]\d{6,14}$/.test(value)) return null;
  return value;
}

/** Show only the last 4 digits, e.g. +••••1234. Never returns the full number. */
export function maskPhone(phone: string): string {
  const digits = phone.replace(/\D/g, "");
  if (digits.length < 4) return "••••";
  return `+••••${digits.slice(-4)}`;
}

/** A 6-digit numeric verification code. */
export function generateSmsCode(): string {
  const bytes = crypto.getRandomValues(new Uint32Array(1));
  return String(bytes[0]! % 1_000_000).padStart(6, "0");
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Hash a verification code bound to the account and phone number. */
export function hashSmsCode(code: string, userId: string, phone: string): Promise<string> {
  return sha256Hex(`robodeebo/sms-code:v1:${userId}:${phone}:${code}`);
}

export async function smsCodeMatches(code: string, userId: string, phone: string, storedHash: string | null | undefined): Promise<boolean> {
  if (!storedHash || !/^\d{6}$/.test(code)) return false;
  const actual = await hashSmsCode(code, userId, phone);
  if (actual.length !== storedHash.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual.charCodeAt(i) ^ storedHash.charCodeAt(i);
  return diff === 0;
}

export function smsCodeExpired(expiresAt: number | null | undefined, now: number): boolean {
  return typeof expiresAt !== "number" || !Number.isFinite(expiresAt) || expiresAt <= now;
}

export type SmsKeyword = "opt_out" | "opt_in" | "help" | null;

/** Match an inbound text against Sent's keywords. The whole trimmed body must equal the keyword. */
export function parseSmsKeyword(text: unknown): { keyword: SmsKeyword; matched: string } {
  if (typeof text !== "string") return { keyword: null, matched: "" };
  const trimmed = text.trim().toUpperCase();
  if (!trimmed) return { keyword: null, matched: "" };
  if (SMS_OPT_OUT_KEYWORDS.has(trimmed)) return { keyword: "opt_out", matched: trimmed };
  if (SMS_OPT_IN_KEYWORDS.has(trimmed)) return { keyword: "opt_in", matched: trimmed };
  if (SMS_HELP_KEYWORDS.has(trimmed)) return { keyword: "help", matched: trimmed };
  return { keyword: null, matched: "" };
}

/** Breach alerts use the breach template; Gmail and blocked-site alerts share the threat template. */
export function smsTemplateId(kind: SmsAlertKind, config: SmsConfig): string {
  return kind === "breach" ? config.templateBreach : config.templateThreat;
}

/** Template variables for alert texts: only a bounded count. No names, emails, hosts or secrets. */
export function smsAlertParameters(count: unknown): { count: string } {
  const n = Math.min(99, Math.max(1, Math.trunc(Number(count) || 1)));
  return { count: String(n) };
}

export function smsToggleField(kind: SmsAlertKind): "alertBreach" | "alertGmail" | "alertBlocked" {
  return kind === "breach" ? "alertBreach" : kind === "gmail" ? "alertGmail" : "alertBlocked";
}

export interface PublicSmsSettings {
  phone: string;
  verified: boolean;
  pending: boolean;
  optIn: boolean;
  alertBreach: boolean;
  alertGmail: boolean;
  alertBlocked: boolean;
  lastKeyword: string;
  lastKeywordAt: number;
  lastDeliveryStatus: string;
}

/** Browser-safe view of the row: masked phone, no code hash, no attempts, no full number. */
export function publicSmsSettings(row: {
  phone: string;
  verified: boolean;
  optIn: boolean;
  alertBreach: boolean;
  alertGmail: boolean;
  alertBlocked: boolean;
  lastKeyword?: string;
  lastKeywordAt?: number;
  lastDeliveryStatus?: string;
} | null): PublicSmsSettings | null {
  if (!row || !row.phone) return null;
  return {
    phone: maskPhone(row.phone),
    verified: Boolean(row.verified),
    pending: !row.verified,
    optIn: Boolean(row.optIn),
    alertBreach: Boolean(row.alertBreach),
    alertGmail: Boolean(row.alertGmail),
    alertBlocked: Boolean(row.alertBlocked),
    lastKeyword: row.lastKeyword ?? "",
    lastKeywordAt: row.lastKeywordAt ?? 0,
    lastDeliveryStatus: row.lastDeliveryStatus ?? "",
  };
}
