// Copilot tools. Each one is deterministic: it works from stored mail metadata,
// the user's own documents, and public web pages, and it reports `verified`
// only when it confirmed the outcome itself.

import type { LinkFinding, StoredMessage } from "../mail/types";
import type { ToolCall, ToolResult } from "./core";

export interface CopilotProfile {
  fullName?: string;
  email?: string;
  phone?: string;
  address?: string;
  company?: string;
  title?: string;
  /** Sound like this. Only used when the user supplied examples. */
  tone?: string;
  updatedAt?: number;
}

export interface CalendarEvent {
  id: string;
  title: string;
  start: string; // ISO
  end: string; // ISO
  attendees: string[];
  createdAt: number;
  updatedAt: number;
}

export interface FormField {
  id: string;
  label: string;
  type: "text" | "email" | "date" | "number" | "signature" | "legal" | "choice";
  required: boolean;
  options?: string[];
}

export interface FormDoc {
  id: string;
  name: string;
  fields: FormField[];
  createdAt: number;
  /** Values the user has already confirmed for this form. */
  values?: Record<string, string>;
  filedAt?: number;
}

export interface FileDoc {
  id: string;
  name: string;
  size: number;
  mime: string;
  /** Text content for readable formats; never persisted raw beyond the analysis. */
  text?: string;
  createdAt: number;
  danger: "clean" | "caution" | "dangerous";
  reasons: string[];
  /** SHA-256 of the bytes, so the same file is recognised next time. */
  hash?: string;
}

export interface ResearchReport {
  id: string;
  url: string;
  title: string;
  summary: string;
  fetchedAt: number;
  status: number;
}

export interface ToolContext {
  userId: string;
  messages: StoredMessage[];
  profile: CopilotProfile;
  calendar: CalendarEvent[];
  forms: FormDoc[];
  files: FileDoc[];
  research: ResearchReport[];
  now: number;
  fetcher?: typeof fetch;
}

// ---------- inbox ----------

const DATE_RE = /\b(today|tomorrow|yesterday|next (?:mon|tues|wednes|thurs|fri|satur|sun)day|(?:mon|tues|wednes|thurs|fri|satur|sun)day|jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{1,2}(?:st|nd|rd|th)?(?:,?\s*\d{4})?|\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}(?:\/\d{2,4})?\b/gi;

const TASK_RE = /(?:^|\n)\s*(?:please\s+)?(review|send|sign|pay|submit|book|call|schedule|confirm|reply|approve|renew|file|complete|check|return|upload|follow up)\b[^\n]{0,120}/gi;

function attention(message: StoredMessage): string[] {
  const reasons: string[] = [];
  if (message.quarantined) reasons.push("held in quarantine");
  if (message.tactics.length) reasons.push(...message.tactics.map((t) => t.label));
  const flagged = (message.links ?? []).filter((l: LinkFinding) => l.verdict !== "safe");
  if (flagged.length) reasons.push(`${flagged.length} link(s) not cleared`);
  if (message.sender && message.sender.dmarc !== "pass") reasons.push(`DMARC ${message.sender.dmarc}`);
  return reasons;
}

export function summarizeInbox(ctx: ToolContext): ToolResult {
  const messages = ctx.messages;
  if (messages.length === 0) {
    return { ok: true, verified: true, message: "There is no mail stored yet, so there is nothing to summarise.", data: { count: 0 } };
  }
  const quarantined = messages.filter((m) => m.quarantined);
  const senders = new Map<string, number>();
  for (const m of messages) senders.set(m.fromAddress, (senders.get(m.fromAddress) ?? 0) + 1);
  const top = [...senders.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
  const attentionList = messages.filter((m) => attention(m).length > 0);
  const lines = [
    `${messages.length} message(s) stored, ${quarantined.length} held at the door.`,
    top.length ? `Most frequent senders: ${top.map(([a, n]) => `${a} (${n})`).join(", ")}.` : "",
    attentionList.length ? `${attentionList.length} need a look: ${attentionList.slice(0, 3).map((m) => m.subject.slice(0, 60)).join(" | ")}.` : "Nothing needs attention right now.",
  ].filter(Boolean);
  return { ok: true, verified: true, message: lines.join(" "), data: { count: messages.length, quarantined: quarantined.length, attention: attentionList.map((m) => m.id) } };
}

export function summarizeThread(ctx: ToolContext, messageId: string): ToolResult {
  const all = ctx.messages;
  const seed = all.find((m) => m.id === messageId);
  if (!seed) return { ok: false, verified: true, message: `I have no stored message with id ${messageId}, so I cannot summarise that thread.` };
  const base = seed.subject.replace(/^(re|fw|fwd):\s*/i, "").trim().toLowerCase();
  const thread = all.filter((m) => m.subject.replace(/^(re|fw|fwd):\s*/i, "").trim().toLowerCase() === base).sort((a, b) => a.receivedAt - b.receivedAt);
  const points = thread.map((m, i) => `${i + 1}. ${m.fromName || m.fromAddress}: ${m.subject} — ${m.snippet.slice(0, 140)}`);
  return {
    ok: true,
    verified: true,
    message: `Thread "${seed.subject}" has ${thread.length} message(s).\n${points.join("\n")}\nSummary is drawn from the stored snippets and headers; full bodies are not kept.`,
    data: { thread: thread.map((m) => m.id) },
  };
}

export function findMessages(ctx: ToolContext, query: string): ToolResult {
  const terms = query.toLowerCase().split(/\s+/).filter((t) => t.length > 1);
  if (!terms.length) return { ok: false, verified: true, message: "Tell me what to look for — a sender, a subject, or a phrase.", needs: ["a search description"] };
  const scored = ctx.messages
    .map((m) => {
      const haystack = `${m.fromName} ${m.fromAddress} ${m.subject} ${m.snippet}`.toLowerCase();
      const hits = terms.filter((t) => haystack.includes(t)).length;
      return { m, hits };
    })
    .filter((r) => r.hits > 0)
    .sort((a, b) => b.hits - a.hits || b.m.receivedAt - a.m.receivedAt);
  if (!scored.length) return { ok: true, verified: true, message: `I found nothing matching "${query}" in the stored mail.`, data: { results: [] } };
  return {
    ok: true,
    verified: true,
    message: scored.slice(0, 5).map(({ m }) => `${m.id} · ${m.fromName || m.fromAddress} · ${m.subject}`).join("\n"),
    data: { results: scored.slice(0, 5).map(({ m }) => m.id) },
  };
}

export function extractItems(ctx: ToolContext, messageId?: string): ToolResult {
  const scope = messageId ? ctx.messages.filter((m) => m.id === messageId) : ctx.messages;
  if (messageId && scope.length === 0) return { ok: false, verified: true, message: `I have no stored message with id ${messageId}.` };
  const dates = new Set<string>();
  const unresolved = new Set<string>();
  const tasks = new Set<string>();
  const links = new Set<string>();
  for (const m of scope) {
    for (const match of m.snippet.matchAll(DATE_RE)) {
      const raw = match[0].trim();
      const parsed = /\d{4}-\d{2}-\d{2}/.test(raw) ? raw : null;
      if (parsed) dates.add(parsed);
      else unresolved.add(raw);
    }
    for (const match of m.snippet.matchAll(TASK_RE)) tasks.add(match[0].replace(/\s+/g, " ").trim().slice(0, 140));
    for (const link of m.links ?? []) links.add(link.finalUrl || link.original);
  }
  const parts = [
    `Dates I could pin down: ${[...dates].join(", ") || "none"}.`,
    unresolved.size
      ? `Dates I could not resolve without a year or time zone: ${[...unresolved].join(", ")}. I will not guess them.`
      : "I will not guess at any date I cannot resolve from the message.",
    `Tasks: ${[...tasks].join(" | ") || "none found"}.`,
    `Attachments: not kept. I only store envelope metadata, so I cannot list attachments from mail — upload a file if you want me to inspect one.`,
    `Links: ${[...links].length} found, ${[...links].filter((l) => (scope.flatMap((m) => m.links ?? []).find((x) => (x.finalUrl || x.original) === l)?.verdict ?? "unverified") !== "safe").length} not cleared.`,
  ].filter(Boolean);
  return { ok: true, verified: true, message: parts.join("\n"), data: { dates: [...dates], unresolved: [...unresolved], tasks: [...tasks], links: [...links] } };
}

export function draftReply(ctx: ToolContext, messageId: string): ToolResult {
  const message = ctx.messages.find((m) => m.id === messageId);
  if (!message) return { ok: false, verified: true, message: `I have no stored message with id ${messageId}, so I cannot draft a reply to it.` };
  const name = ctx.profile.fullName?.trim();
  if (!name) {
    return {
      ok: false,
      verified: true,
      message: "I need your name before drafting in your voice. Add your profile in the copilot panel and I will use it.",
      needs: ["your name"],
    };
  }
  const body = [
    `Hi ${message.fromName || "there"},`,
    "",
    `Thanks for your message about "${message.subject}". I have read it and will come back to you shortly.`,
    "",
    name,
  ].join("\n");
  return {
    ok: true,
    verified: true,
    message: `Draft (not sent):\n\n${body}\n\nThis is a template using your name, not a model-written reply${ctx.profile.tone ? `; I have your tone note ("${ctx.profile.tone}") but no sent mail to learn from` : ""}. Sending is not available on a read-only connection, so nothing was sent.`,
    data: { subject: `Re: ${message.subject}`, body, sent: false },
  };
}

// ---------- files ----------

const DANGEROUS_EXT = new Set(["exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "msi", "lnk", "iso", "img", "apk", "dmg", "app", "reg"]);
const MACRO_EXT = new Set(["docm", "xlsm", "pptm", "dotm", "xlam"]);
const READABLE = new Set(["txt", "md", "csv", "json", "log", "tsv"]);

export interface FileInspection {
  danger: "clean" | "caution" | "dangerous";
  reasons: string[];
  openable: boolean;
  structure: { format: string; rows?: number; fields?: number; valid: boolean; detail: string } | null;
  pii: string[];
}

/** Check a file for danger before anything opens it. */
export function inspectFile(file: { name: string; size: number; mime?: string; text?: string }): FileInspection {
  const reasons: string[] = [];
  let danger: FileInspection["danger"] = "clean";
  const name = file.name.toLowerCase();
  const parts = name.split(".");
  const ext = parts.length > 1 ? parts[parts.length - 1]! : "";
  const hasDoubleExtension = parts.length > 2 && (DANGEROUS_EXT.has(parts[parts.length - 1]!) || MACRO_EXT.has(parts[parts.length - 1]!)) && /\.(pdf|docx?|xlsx?|jpg|png|txt|csv)$/.test(`.${parts[parts.length - 2]}`);
  if (hasDoubleExtension) {
    danger = "dangerous";
    reasons.push(`double extension: ${parts.slice(-2).join(".")}`);
  }
  if (DANGEROUS_EXT.has(ext)) {
    danger = "dangerous";
    reasons.push(`executable or script format (.${ext})`);
  }
  if (MACRO_EXT.has(ext)) {
    danger = "dangerous";
    reasons.push(`macro-enabled document (.${ext})`);
  }
  if (file.size > 25 * 1024 * 1024) {
    if (danger === "clean") danger = "caution";
    reasons.push("larger than 25 MB");
  }
  if (/\u0000/.test(file.text ?? "")) {
    if (danger === "clean") danger = "caution";
    reasons.push("binary content in a text file");
  }
  const pii: string[] = [];
  if (/\b\d{3}-\d{2}-\d{4}\b/.test(file.text ?? "")) pii.push("possible US social security number");
  if (/\b(?:\d[ -]*?){13,16}\b/.test(file.text ?? "")) pii.push("possible card number");
  if (pii.length && danger === "clean") danger = "caution";

  let structure: FileInspection["structure"] = null;
  if (READABLE.has(ext) && typeof file.text === "string") {
    if (ext === "json") {
      try {
        const parsed = JSON.parse(file.text);
        structure = { format: "json", fields: Object.keys(parsed ?? {}).length, valid: true, detail: "parses as JSON" };
      } catch {
        structure = { format: "json", valid: false, detail: "does not parse as JSON" };
        danger = "dangerous";
        reasons.push("declared JSON does not parse");
      }
    } else if (ext === "csv" || ext === "tsv") {
      const rows = file.text.trim().split(/\r?\n/);
      const fields = (rows[0] ?? "").split(ext === "tsv" ? "\t" : ",").length;
      const malformed = rows.some((r) => r.split(ext === "tsv" ? "\t" : ",").length !== fields);
      structure = { format: ext, rows: Math.max(0, rows.length - 1), fields, valid: !malformed, detail: malformed ? "rows have inconsistent column counts" : "consistent columns" };
    } else {
      structure = { format: ext, valid: true, detail: `${file.text.length} characters of readable text` };
    }
    if (/=\s*(cmd|msexcel|msword|hyperlink)\s*\|/i.test(file.text)) {
      danger = "dangerous";
      reasons.push("spreadsheet formula injection (=cmd|...)");
    }
  }

  return { danger, reasons, openable: danger === "clean", structure, pii };
}

export function inspectStoredFile(ctx: ToolContext, fileId: string): ToolResult {
  const file = ctx.files.find((f) => f.id === fileId);
  if (!file) return { ok: false, verified: true, message: `I have no uploaded file with id ${fileId}.`, needs: ["a file id"] };
  const inspection = inspectFile(file);
  const lines = [
    `${file.name}: ${inspection.danger.toUpperCase()}.`,
    inspection.reasons.length ? `Reasons: ${inspection.reasons.join("; ")}.` : "No dangerous pattern found.",
    inspection.structure ? `Structure test: ${inspection.structure.detail}.` : "No readable structure to test.",
    inspection.pii.length ? `Contains ${inspection.pii.join(", ")}. I have not printed the values.` : "",
    inspection.openable ? "Safe to open." : "I did not open it, and you should not either until it is verified from another source.",
  ].filter(Boolean);
  return { ok: true, verified: true, message: lines.join(" "), data: inspection };
}

export function readStoredFile(ctx: ToolContext, fileId: string): ToolResult {
  const file = ctx.files.find((f) => f.id === fileId);
  if (!file) return { ok: false, verified: true, message: `I have no uploaded file with id ${fileId}.` };
  const inspection = inspectFile(file);
  if (!inspection.openable) {
    return { ok: false, verified: true, message: `${file.name} was not opened: ${inspection.reasons.join("; ")}.`, data: inspection };
  }
  if (typeof file.text !== "string") return { ok: false, verified: true, message: `${file.name} has no readable text I can work with.` };
  return { ok: true, verified: true, message: file.text.slice(0, 1200), data: { length: file.text.length } };
}

// ---------- forms ----------

const NO_GUESS = new Set(["ssn", "social security", "tax id", "date of birth", "dob", "bank", "iban", "account number", "routing", "salary", "signature", "legal"]);

function labelKey(label: string): string {
  return label.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

/**
 * Fill a form from the user's own verified profile. Never guesses: a field with
 * no source is left blank and turned into a question.
 */
export function fillForm(form: FormDoc, profile: CopilotProfile): ToolResult {
  const sources: Record<string, string | undefined> = {
    "full name": profile.fullName,
    name: profile.fullName,
    email: profile.email,
    "email address": profile.email,
    phone: profile.phone,
    "phone number": profile.phone,
    address: profile.address,
    "mailing address": profile.address,
    company: profile.company,
    employer: profile.company,
    title: profile.title,
    "job title": profile.title,
  };
  const filled: Record<string, string> = {};
  const blanks: FormField[] = [];
  const questions: string[] = [];
  const warnings: string[] = [];

  for (const field of form.fields) {
    const key = labelKey(field.label);
    if (NO_GUESS.has(key) || field.type === "legal" || field.type === "signature") {
      blanks.push(field);
      questions.push(`${field.label} (${field.type}) — I will not guess this. Send me the exact value and I will use it.`);
      continue;
    }
    const value = field.id && form.values?.[field.id] ? form.values[field.id] : sources[key];
    if (!value) {
      blanks.push(field);
      questions.push(`${field.label} — I do not have this in your profile. What should it say?`);
      continue;
    }
    if (field.type === "email" && !/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(value)) warnings.push(`${field.label} does not look like an email address.`);
    if (field.type === "date" && !/^\d{4}-\d{2}-\d{2}$/.test(value)) warnings.push(`${field.label} is not in YYYY-MM-DD form.`);
    if (field.type === "number" && !/^-?\d+(\.\d+)?$/.test(value)) warnings.push(`${field.label} is not a number.`);
    if (field.type === "choice" && field.options?.length && !field.options.includes(value)) warnings.push(`${field.label} must be one of: ${field.options.join(", ")}.`);
    filled[field.id] = value;
  }

  const requiredBlanks = blanks.filter((f) => f.required);
  const ready = requiredBlanks.length === 0 && warnings.length === 0;
  return {
    ok: true,
    verified: true,
    message: [
      `${form.name}: ${Object.keys(filled).length} field(s) filled from your own profile.`,
      requiredBlanks.length ? `${requiredBlanks.length} required field(s) still need you: ${requiredBlanks.map((f) => f.label).join(", ")}.` : "Every required field has a value.",
      warnings.length ? `Check these: ${warnings.join(" ")}` : "",
      ready ? "The finished form is ready for you to review. Filing it will stop at an approval gate." : "I am not filing anything until every field is verified.",
    ].filter(Boolean).join(" "),
    data: { formId: form.id, filled, blanks: blanks.map((f) => f.label), warnings, ready },
    needs: questions,
  };
}

export function describeFiling(form: FormDoc, filled: Record<string, string>): { action: string; willTouch: string; details: string[] } {
  return {
    action: `File "${form.name}"`,
    willTouch: "the external form destination and your stored form record",
    details: form.fields.map((f) => `${f.label}: ${filled[f.id] ?? "(blank)"}`).slice(0, 20),
  };
}

// ---------- calendar ----------

function at(value: string): number | null {
  const t = Date.parse(value);
  return Number.isFinite(t) ? t : null;
}

export function findOpenSlots(ctx: ToolContext, day: string, durationMin = 30): ToolResult {
  const startOfDay = at(`${day}T09:00:00Z`);
  if (startOfDay === null) return { ok: false, verified: true, message: `I could not read "${day}" as a date. Use YYYY-MM-DD.`, needs: ["a date in YYYY-MM-DD form"] };
  if (durationMin < 5 || durationMin > 480) return { ok: false, verified: true, message: "Ask for a slot between 5 and 480 minutes." };
  const dayEnd = startOfDay + 9 * 60 * 60_000; // 09:00–18:00 UTC
  const busy = ctx.calendar
    .map((e) => ({ start: at(e.start), end: at(e.end) }))
    .filter((e): e is { start: number; end: number } => e.start !== null && e.end !== null && e.end > startOfDay && e.start < dayEnd)
    .sort((a, b) => a.start - b.start);
  const slots: { start: string; end: string }[] = [];
  let cursor = startOfDay;
  for (const block of busy) {
    if (block.start - cursor >= durationMin * 60_000) slots.push({ start: new Date(cursor).toISOString(), end: new Date(cursor + durationMin * 60_000).toISOString() });
    cursor = Math.max(cursor, block.end);
  }
  if (dayEnd - cursor >= durationMin * 60_000) slots.push({ start: new Date(cursor).toISOString(), end: new Date(cursor + durationMin * 60_000).toISOString() });
  return {
    ok: true,
    verified: true,
    message: slots.length ? `${slots.length} open ${durationMin}-minute slot(s) on ${day}: ${slots.map((s) => `${s.start.slice(11, 16)}–${s.end.slice(11, 16)} UTC`).join(", ")}.` : `No open ${durationMin}-minute slot on ${day} between 09:00 and 18:00 UTC.`,
    data: { slots },
  };
}

export function calendarConflict(ctx: ToolContext, start: string, end: string, ignoreId?: string) {
  const s = at(start);
  const e = at(end);
  if (s === null || e === null || e <= s) return { valid: false, conflict: null as CalendarEvent | null, reason: "start and end must be valid, with end after start" };
  const conflict = ctx.calendar.find((ev) => {
    if (ev.id === ignoreId) return false;
    const es = at(ev.start);
    const ee = at(ev.end);
    return es !== null && ee !== null && s < ee && e > es;
  }) ?? null;
  return { valid: true, conflict, reason: conflict ? `overlaps "${conflict.title}"` : null };
}

export function describeCalendarCreate(title: string, start: string, end: string, attendees: string[]) {
  return {
    action: `Create "${title}"`,
    willTouch: attendees.length ? `your calendar and invites to ${attendees.join(", ")}` : "your calendar",
    details: [`start: ${start}`, `end: ${end}`, ...(attendees.length ? [`invite: ${attendees.join(", ")}`] : [])],
  };
}

export function describeCalendarMove(event: CalendarEvent, start: string, end: string) {
  return {
    action: `Move "${event.title}"`,
    willTouch: "your calendar and everyone already invited",
    details: [`from: ${event.start}`, `to: ${start}`, `end: ${event.end} → ${end}`],
  };
}

export function describeReminder(title: string, atIso: string, holdUntil?: string) {
  return {
    action: `Set reminder "${title}"`,
    willTouch: "your reminder list",
    details: [`fires: ${atIso}`, ...(holdUntil ? [`held until: ${holdUntil}`] : [])],
  };
}

// ---------- web research ----------

const PRIVATE_HOST = /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.|\[::1\]|::1$)/i;

export function assertResearchUrl(raw: string): { ok: boolean; reason?: string } {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: "that is not a URL I can open" };
  }
  if (!/^https?:$/.test(url.protocol)) return { ok: false, reason: "only http and https pages can be read" };
  if (PRIVATE_HOST.test(url.hostname)) return { ok: false, reason: "internal addresses are off limits" };
  return { ok: true };
}

function textOf(html: string): { title: string; text: string } {
  const title = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html)?.[1]?.replace(/\s+/g, " ").trim() ?? "";
  const text = html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
  return { title, text };
}

/** Read public pages and report back with sources. Never submits anything. */
export async function research(ctx: ToolContext, url: string): Promise<ToolResult> {
  const safe = assertResearchUrl(url);
  if (!safe.ok) return { ok: false, verified: true, message: `I cannot open that: ${safe.reason}.` };
  const fetcher = ctx.fetcher ?? fetch;
  try {
    const res = await fetcher(url, { method: "GET", redirect: "follow", headers: { "user-agent": "RoboDeebo-Research/1.0" }, signal: AbortSignal.timeout(8000) });
    const body = (await res.text()).slice(0, 300_000);
    const { title, text } = textOf(body);
    if (!res.ok) return { ok: false, verified: true, message: `The page answered HTTP ${res.status}, so I have no findings from it.`, data: { url, status: res.status } };
    const sentences = text.split(/(?<=[.!?])\s+/).filter((s) => s.length > 40).slice(0, 4);
    return {
      ok: true,
      verified: true,
      message: `Source: ${url}\nTitle: ${title || "(none)"}\n${sentences.join(" ")}\nI only read this page; nothing was submitted and no account was touched.`,
      data: { url, title, readOnly: true, status: res.status },
    };
  } catch (e) {
    return { ok: false, verified: true, message: `I could not read ${url}: ${e instanceof Error ? e.message : String(e)}. I am not going to guess what it says.` };
  }
}

/** Dispatch for read-only tools. Gated tools are executed by the agent after approval. */
export async function runReadTool(call: ToolCall, ctx: ToolContext): Promise<ToolResult> {
  const arg = (key: string) => (typeof call.args[key] === "string" ? (call.args[key] as string) : "");
  switch (call.tool) {
    case "inbox.summary":
      return arg("messageId") ? summarizeThread(ctx, arg("messageId")) : summarizeInbox(ctx);
    case "inbox.find":
      return findMessages(ctx, arg("query"));
    case "inbox.extract":
      return extractItems(ctx, arg("messageId") || undefined);
    case "inbox.draft":
      return draftReply(ctx, arg("messageId"));
    case "files.inspect":
      return inspectStoredFile(ctx, arg("fileId"));
    case "files.read":
      return readStoredFile(ctx, arg("fileId"));
    case "forms.fill": {
      const form = ctx.forms.find((f) => f.id === arg("formId"));
      if (!form) return { ok: false, verified: true, message: `I have no form with id ${arg("formId")}.`, needs: ["a form id"] };
      return fillForm(form, ctx.profile);
    }
    case "calendar.find":
      return findOpenSlots(ctx, arg("date"), Number(call.args.durationMin ?? 30));
    case "web.research":
      return research(ctx, arg("url"));
    case "system.status":
      return {
        ok: true,
        verified: true,
        message: `${ctx.messages.length} message(s) stored · ${ctx.calendar.length} calendar event(s) · ${ctx.forms.length} form(s) · ${ctx.files.length} file(s). I do not claim anything I have not read from your own records.`,
      };
    default:
      return { ok: false, verified: true, message: `I cannot run ${call.tool} as a read-only tool.` };
  }
}
