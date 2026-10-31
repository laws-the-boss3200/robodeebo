// Payload inspection engine. Pure TypeScript with no Node or browser APIs, so the
// same code runs inside Convex functions, Next.js route handlers, and tests.

import { RULES, SEVERITY_WEIGHT, type Rule, type Severity, type ThreatCategory } from "./rules";

export type Verdict = "allow" | "flag" | "block";

export interface Finding {
  ruleId: string;
  category: ThreatCategory;
  severity: Severity;
  description: string;
  location: string; // e.g. "body.user.name", "query.q", "header:user-agent"
  evidence: string; // truncated, sanitized excerpt
}

export interface InspectionInput {
  method?: string;
  path?: string;
  query?: Record<string, unknown>;
  headers?: Record<string, string | undefined>;
  body?: unknown;
}

export interface InspectionResult {
  verdict: Verdict;
  score: number; // 0-100
  findings: Finding[];
  categories: ThreatCategory[];
  bytes: number;
  normalizedLayers: number; // how many decode passes changed the input
  durationMs: number;
  engineVersion: string;
}

export const ENGINE_VERSION = "deebo-engine/1.0.0";

export const LIMITS = {
  maxBytes: 64 * 1024,
  maxDepth: 12,
  maxFields: 2000,
  maxFieldLength: 16 * 1024,
};

export const THRESHOLDS = { flag: 25, block: 70 };

// Headers worth inspecting. Others (cookies, auth) are skipped to avoid storing secrets.
const INSPECTED_HEADERS = ["user-agent", "referer", "x-forwarded-host", "x-original-url", "x-rewrite-url", "content-type", "origin"];

const SCANNER_UA = /(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|wpscan|nuclei|acunetix|nessus|openvas|w3af|havij|hydra|feroxbuster|ffuf|wfuzz|burp\s*collaborator)/i;

// ---------- normalization ----------

const HTML_ENTITIES: Record<string, string> = { lt: "<", gt: ">", quot: '"', apos: "'", amp: "&", sol: "/", bsol: "\\", colon: ":", lpar: "(", rpar: ")", equals: "=" };

function decodeHtmlEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);?/gi, (m, ent: string) => {
    if (ent[0] === "#") {
      const code = ent[1].toLowerCase() === "x" ? parseInt(ent.slice(2), 16) : parseInt(ent.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code < 0x10ffff ? String.fromCodePoint(code) : m;
    }
    return HTML_ENTITIES[ent.toLowerCase()] ?? m;
  });
}

function safeUrlDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s.replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
  }
}

function decodeUnicodeEscapes(s: string): string {
  return s
    .replace(/\\u([0-9a-f]{4})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\x([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
}

/** Iteratively decode until stable (max 4 layers). Returns final string and layer count. */
export function normalize(input: string): { value: string; compact: string; layers: number } {
  let current = input;
  let layers = 0;
  for (let i = 0; i < 4; i++) {
    const next = decodeUnicodeEscapes(decodeHtmlEntities(safeUrlDecode(current)));
    if (next === current) break;
    current = next;
    layers++;
  }
  const base = current.normalize("NFKC").replace(/\u0000/g, "");
  // Inline SQL comments act as whitespace (UNION/**/SELECT) or keyword splitters (UN/**/ION).
  const value = base.replace(/\/\*.*?\*\//g, " ").replace(/\s+/g, " ");
  const compact = base.replace(/\/\*.*?\*\//g, "").replace(/\s+/g, " ");
  return { value, compact, layers };
}

// ---------- flattening ----------

interface Field { location: string; value: string }
interface FlattenState { overflow: boolean; rawBytes: number }

function flatten(value: unknown, location: string, out: Field[], depth: number, state: FlattenState): void {
  if (out.length >= LIMITS.maxFields) { state.overflow = true; return; }
  if (depth > LIMITS.maxDepth) { state.overflow = true; return; }
  if (value === null || value === undefined) return;
  if (typeof value === "string") { state.rawBytes += byteLength(value); out.push({ location, value: value.slice(0, LIMITS.maxFieldLength) }); return; }
  if (typeof value === "number" || typeof value === "boolean") { out.push({ location, value: String(value) }); return; }
  if (Array.isArray(value)) { value.forEach((v, i) => flatten(v, `${location}[${i}]`, out, depth + 1, state)); return; }
  if (typeof value === "object") {
    for (const key of Object.keys(value as object)) {
      // Keys are attack surface too (prototype pollution, NoSQL operators).
      out.push({ location: `${location}{key}`, value: key });
      flatten((value as Record<string, unknown>)[key], `${location}.${key}`, out, depth + 1, state);
    }
  }
}

function byteLength(s: string): number {
  let bytes = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : c >= 0xd800 && c <= 0xdbff ? (i++, 4) : 3;
  }
  return bytes;
}

function shannonEntropy(s: string): number {
  if (!s) return 0;
  const freq: Record<string, number> = {};
  for (const ch of s) freq[ch] = (freq[ch] ?? 0) + 1;
  let h = 0;
  for (const k in freq) { const p = freq[k] / s.length; h -= p * Math.log2(p); }
  return h;
}

function excerpt(s: string, m: RegExpExecArray | null): string {
  const idx = m ? m.index : 0;
  const start = Math.max(0, idx - 16);
  return s.slice(start, start + 96).replace(/[\u0000-\u001f]/g, " ");
}

// ---------- scoring ----------

/** Combine findings with diminishing returns so many low hits do not equal one critical. */
export function scoreFindings(findings: Pick<Finding, "severity">[]): number {
  const weights = findings.map((f) => SEVERITY_WEIGHT[f.severity]).sort((a, b) => b - a);
  let score = 0;
  weights.forEach((w, i) => { score += w / (i + 1); });
  return Math.min(100, Math.round(score));
}

export function verdictFor(score: number, findings: Pick<Finding, "severity">[]): Verdict {
  if (findings.some((f) => f.severity === "critical")) return "block";
  if (score >= THRESHOLDS.block) return "block";
  if (score >= THRESHOLDS.flag) return "flag";
  return "allow";
}

// ---------- main entry ----------

export function inspectPayload(input: InspectionInput, rules: Rule[] = RULES, now: () => number = Date.now): InspectionResult {
  const started = now();
  const fields: Field[] = [];
  const state: FlattenState = { overflow: false, rawBytes: 0 };

  if (input.path) fields.push({ location: "path", value: input.path });
  flatten(input.query, "query", fields, 0, state);
  const headers = input.headers ?? {};
  for (const h of INSPECTED_HEADERS) {
    const v = headers[h] ?? headers[h.toLowerCase()];
    if (v) { state.rawBytes += byteLength(v); fields.push({ location: `header:${h}`, value: v.slice(0, LIMITS.maxFieldLength) }); }
  }
  if (typeof input.body === "string") {
    let parsed: unknown = undefined;
    try { parsed = JSON.parse(input.body); } catch { /* raw body */ }
    if (parsed !== undefined && typeof parsed === "object") flatten(parsed, "body", fields, 0, state);
    else { state.rawBytes += byteLength(input.body); fields.push({ location: "body", value: input.body.slice(0, LIMITS.maxBytes) }); }
  } else {
    flatten(input.body, "body", fields, 0, state);
  }

  const bytes = Math.max(state.rawBytes, fields.reduce((n, f) => n + byteLength(f.value), 0));
  const findings: Finding[] = [];
  const seen = new Set<string>();
  let maxLayers = 0;

  const add = (f: Finding) => {
    const key = `${f.ruleId}@${f.location}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  };

  for (const field of fields) {
    const { value: normalized, compact, layers } = normalize(field.value);
    maxLayers = Math.max(maxLayers, layers);
    for (const rule of rules) {
      // Origin/Referer legitimately point at local or private hosts in dev and intranets.
      if (rule.category === "ssrf" && field.location.startsWith("header:")) continue;
      const m = rule.pattern.exec(normalized) ?? (compact !== normalized ? rule.pattern.exec(compact) : null) ?? rule.pattern.exec(field.value);
      if (m) {
        add({ ruleId: rule.id, category: rule.category, severity: rule.severity, description: rule.description, location: field.location, evidence: excerpt(normalized, m) });
      }
    }
    if (layers >= 2) {
      add({ ruleId: "OBF-001", category: "obfuscation", severity: "medium", description: `Multi-layer encoding (${layers} layers)`, location: field.location, evidence: excerpt(field.value, null) });
    }
    if (field.value.includes("\u0000") || /%00/.test(field.value)) {
      add({ ruleId: "OBF-002", category: "obfuscation", severity: "medium", description: "Null byte injection", location: field.location, evidence: excerpt(field.value.replace(/\u0000/g, "\\0"), null) });
    }
    if (field.value.length >= 512 && !/\s/.test(field.value) && shannonEntropy(field.value) > 5.2) {
      add({ ruleId: "OBF-003", category: "obfuscation", severity: "low", description: "High-entropy opaque blob", location: field.location, evidence: excerpt(field.value, null) });
    }
    if (field.location === "header:user-agent" && SCANNER_UA.test(field.value)) {
      add({ ruleId: "ANOM-001", category: "anomaly", severity: "high", description: "Known attack-tool user agent", location: field.location, evidence: excerpt(field.value, null) });
    }
  }

  if (bytes > LIMITS.maxBytes || state.overflow) {
    add({ ruleId: "SIZE-001", category: "oversize", severity: "high", description: state.overflow ? "Payload exceeds structural limits (depth/fields)" : `Payload exceeds ${LIMITS.maxBytes} bytes`, location: "payload", evidence: `${bytes} bytes` });
  }

  const score = scoreFindings(findings);
  const verdict = verdictFor(score, findings);
  return {
    verdict,
    score,
    findings,
    categories: Array.from(new Set(findings.map((f) => f.category))),
    bytes,
    normalizedLayers: maxLayers,
    durationMs: Math.max(0, now() - started),
    engineVersion: ENGINE_VERSION,
  };
}
