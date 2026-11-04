// Link unwinding. Shortened, encoded and malformed URLs are resolved to the
// place they actually send you before any verdict is issued.

export const MAX_UNWRAP_DEPTH = 4;
export const MAX_REDIRECT_HOPS = 10;
export const MAX_URL_LENGTH = 4096;

/** Parameters that are used to smuggle another URL through a redirector. */
const WRAPPER_PARAMS = [
  "url", "u", "uri", "target", "dest", "destination", "redirect", "redirect_uri",
  "redirect_url", "continue", "next", "return", "returnurl", "return_url", "link",
  "out", "to", "q", "r", "goto", "view",
];

/** Tracking noise, removed before reputation lookups so they stay stable. */
const TRACKING_PARAMS = /^(utm_[a-z_]+|fbclid|gclid|dclid|msclkid|mc_cid|mc_eid|_hsenc|_hsmi|igshid|vero_id|wickedid|oly_enc_id|oly_anon_id|rb_clickid|s_cid)$/i;

const BLOCKED_SCHEMES = /^(javascript|data|vbscript|file|blob|about|chrome|jar):/i;

export interface UnwoundUrl {
  /** URL after protocol repair, decoding and wrapper removal. */
  url: string;
  /** Every intermediate destination that was discovered. */
  chain: string[];
  /** True when the input had no protocol and https:// was assumed. */
  protocolAdded: boolean;
  /** True when a nested/encoded URL was found and unwrapped. */
  nested: boolean;
  /** Decided without any network call: the scheme itself is hostile. */
  blocked: boolean;
  reason: string | null;
  /** Internationalised (xn--) hostname: possible homograph. */
  punycode: boolean;
}

const HTML_ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", "#39": "'" };

function decodeEntities(s: string): string {
  return s.replace(/&(#x?[0-9a-f]+|[a-z]+);?/gi, (m, e: string) => {
    const key = e.toLowerCase();
    if (key.startsWith("#x")) {
      const code = parseInt(key.slice(2), 16);
      return Number.isFinite(code) && code > 0 && code < 0x10ffff ? String.fromCodePoint(code) : m;
    }
    if (key.startsWith("#")) {
      const code = parseInt(key.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code < 0x10ffff ? String.fromCodePoint(code) : m;
    }
    return HTML_ENTITIES[key] ?? m;
  });
}

function percentDecode(s: string): string {
  if (!/%[0-9a-f]{2}/i.test(s)) return s;
  try {
    return decodeURIComponent(s);
  } catch {
    return s.replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
  }
}

function decodeLayers(input: string, rounds = 3): string {
  let current = input;
  for (let i = 0; i < rounds; i++) {
    const next = percentDecode(decodeEntities(current))
      .replace(/\\u([0-9a-f]{4})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\x([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
    if (next === current) break;
    current = next;
  }
  return current;
}

/** base64url without padding, decoded only when it yields a plausible URL. */
function decodeBase64Url(value: string): string | null {
  if (!/^[A-Za-z0-9_\-+/=]{16,}$/.test(value)) return null;
  try {
    const normalised = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalised + "=".repeat((4 - (normalised.length % 4)) % 4);
    const decoded = typeof atob === "function" ? atob(padded) : "";
    return /^https?:\/\//i.test(decoded) ? decoded : null;
  } catch {
    return null;
  }
}

/** Add https:// when the link is missing its protocol, keeping any port/path. */
export function repairProtocol(raw: string): { url: string; added: boolean } {
  const trimmed = raw.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) return { url: trimmed, added: false };
  if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed)) return { url: trimmed, added: false }; // javascript:, data:, mailto:
  if (/^\/\//.test(trimmed)) return { url: `https:${trimmed}`, added: true };
  if (/^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?([/?#].*)?$/i.test(trimmed)) return { url: `https://${trimmed}`, added: true };
  return { url: trimmed, added: false };
}

/**
 * Doctype declarations, DTD/entity files and XML namespace identifiers are not
 * links a person can click. They arrive inside HTML mail bodies and must never
 * be scanned, judged or shown as a link verdict.
 */
const NON_CLICKABLE_URL = [
  /^<!?\s*doctype/i,
  /^https?:\/\/(?:www\.)?w3\.org\/1999\//i,
  /\.(?:dtd|ent)(?:[?#].*)?$/i,
];

export function isDoctypeUrl(raw: string): boolean {
  const value = raw.trim();
  if (!value) return false;
  return NON_CLICKABLE_URL.some((re) => re.test(value));
}

/** Remove tracking parameters and normalise the query order for stable lookups. */
export function stripTracking(url: string): string {
  try {
    const u = new URL(url);
    const keep = [...u.searchParams.entries()].filter(([k]) => !TRACKING_PARAMS.test(k));
    keep.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    u.search = "";
    for (const [k, v] of keep) u.searchParams.append(k, v);
    u.hash = "";
    return u.toString();
  } catch {
    return url;
  }
}

function nestedTargets(url: string): string[] {
  const out: string[] = [];
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return out;
  }
  for (const [key, value] of parsed.searchParams.entries()) {
    if (!WRAPPER_PARAMS.includes(key.toLowerCase())) continue;
    const decoded = decodeLayers(value);
    if (/^https?:\/\//i.test(decoded) || /^[a-z0-9.-]+\.[a-z]{2,}([/?#]|$)/i.test(decoded)) out.push(decoded);
    const b64 = decodeBase64Url(value);
    if (b64) out.push(b64);
  }
  return out;
}

/**
 * Resolve one link as far as it can be resolved without the network: repair the
 * protocol, decode layers, and unwrap nested redirect parameters.
 */
export function unwindUrl(raw: string, depth = 0): UnwoundUrl {
  const chain: string[] = [];
  const seen = new Set<string>();
  let current = raw.trim().slice(0, MAX_URL_LENGTH);
  let protocolAdded = false;
  let nested = false;
  let blocked = false;
  let reason: string | null = null;

  if (!current) {
    return { url: "", chain, protocolAdded, nested, blocked: true, reason: "empty link", punycode: false };
  }

  for (let i = 0; i <= depth; i++) {
    const repaired = repairProtocol(current);
    if (repaired.added) protocolAdded = true;
    current = repaired.url;
    if (BLOCKED_SCHEMES.test(current)) {
      blocked = true;
      reason = `blocked scheme (${current.split(":")[0]}:)`;
      chain.push(current);
      break;
    }
    const decoded = decodeLayers(current);
    if (decoded !== current) {
      current = decoded;
      chain.push(current);
    }
    const targets = nestedTargets(current);
    if (targets.length && !seen.has(targets[0]!)) {
      nested = true;
      seen.add(targets[0]!);
      current = targets[0]!;
      chain.push(current);
      continue;
    }
    break;
  }

  let punycode = false;
  let host = "";
  try {
    host = new URL(current).hostname;
    punycode = host.split(".").some((part) => part.toLowerCase().startsWith("xn--"));
  } catch {
    if (!blocked) {
      blocked = true;
      reason = "malformed URL";
    }
  }

  if (!blocked && !/^https?:\/\//i.test(current)) {
    blocked = true;
    reason = "unsupported scheme";
  }

  return { url: current, chain, protocolAdded, nested, blocked, reason, punycode };
}

export interface RedirectHop {
  url: string;
  status: number;
  location: string | null;
}

export interface FollowResult {
  finalUrl: string;
  hops: number;
  chain: string[];
  loop: boolean;
  error: string | null;
}

export type HeadFetcher = (url: string) => Promise<{ status: number; location: string | null }>;

/**
 * Follow a redirect chain to its end. The fetcher is injected so this stays pure
 * and testable; production passes a HEAD-request wrapper with a timeout.
 */
export async function followRedirects(startUrl: string, fetcher: HeadFetcher, maxHops = MAX_REDIRECT_HOPS): Promise<FollowResult> {
  const chain: string[] = [startUrl];
  const seen = new Set<string>([startUrl]);
  let current = startUrl;
  for (let hops = 1; hops <= maxHops; hops++) {
    let res: { status: number; location: string | null };
    try {
      res = await fetcher(current);
    } catch (e) {
      return { finalUrl: current, hops: hops - 1, chain, loop: false, error: e instanceof Error ? e.message : String(e) };
    }
    if (res.status < 300 || res.status >= 400 || !res.location) {
      return { finalUrl: current, hops: hops - 1, chain, loop: false, error: null };
    }
    let next: string;
    try {
      next = new URL(res.location, current).toString();
    } catch {
      return { finalUrl: current, hops: hops - 1, chain, loop: false, error: "malformed redirect target" };
    }
    if (seen.has(next)) return { finalUrl: next, hops: hops - 1, chain: [...chain, next], loop: true, error: "redirect loop" };
    seen.add(next);
    chain.push(next);
    current = next;
  }
  return { finalUrl: current, hops: maxHops, chain, loop: false, error: "redirect limit reached" };
}

/** Hostname only, lowercased, for reputation and sender-history lookups. */
export function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/** Registrable-ish domain: last two labels, or three for known two-part suffixes. */
export function domainOf(url: string): string | null {
  const host = hostOf(url);
  if (!host) return null;
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const twoPart = new Set(["co.uk", "com.au", "co.nz", "co.jp", "com.br", "co.za", "org.uk", "gov.uk", "com.mx"]);
  const tail = parts.slice(-2).join(".");
  return twoPart.has(tail) ? parts.slice(-3).join(".") : tail;
}
