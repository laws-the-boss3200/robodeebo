// Public link scanner. Reuses the inbox link engine (unwind, redirects,
// Safe Browsing, URLhaus) and adds RDAP domain age, WHOIS signals, a lookalike
// check and certificate sanity. Fail closed: a source that cannot answer makes
// the verdict Caution with the reason listed under "could not check", never Safe.
// A source that cannot answer is not treated as a red flag: it is reported
// plainly as an unchecked source (for example URLhaus without an Auth-Key).

import { checkSafeBrowsing, checkUrlhaus, type SourceResult } from "@/lib/mail/reputation";
import {
  MAX_REDIRECT_HOPS,
  domainOf,
  hostOf,
  stripTracking,
  unwindUrl,
  type FollowResult,
} from "@/lib/mail/urls";
import { checkTls, type TlsInfo } from "./tls";
import { lookupWhois, type WhoisInfo } from "./whois";

export const SCAN_TIMEOUT_MS = 2500;
/** Kept for compatibility: the old whole-chain budget. Redirects now use a per-hop timeout. */
export const REDIRECT_BUDGET_MS = 1500;
export const REDIRECT_HOP_TIMEOUT_MS = 2000;
export const CACHE_TTL_MS = 60 * 60 * 1000;
export const CACHE_MAX = 500;
export const NEW_DOMAIN_DAYS = 30;

export type ScanVerdict = "safe" | "caution" | "avoid";
export type CheckState = "pass" | "warn" | "fail" | "unknown";
export type CheckId = "destination" | "domain_age" | "whois" | "reputation" | "lookalike" | "connection";

export interface ScanCheck {
  id: CheckId;
  label: string;
  state: CheckState;
  detail: string;
}

export interface ScanResult {
  input: string;
  verdict: ScanVerdict;
  destination: string;
  checks: ScanCheck[];
  /** Real red flags only (failed and weak checks). Sources that could not answer are not red flags. */
  redFlags: string[];
  /** Sources or checks that could not answer, in plain words. Shown apart from red flags. */
  notes: string[];
  confidence: string;
  cached: boolean;
  elapsedMs: number;
}

export interface ScanDeps {
  fetchImpl?: typeof fetch;
  safeBrowsingKey?: string;
  /** Optional URLhaus Auth-Key. Without it URLhaus is skipped and not counted against the verdict. */
  urlhausAuthKey?: string;
  now?: number;
  timeoutMs?: number;
  whoisLookup?: typeof lookupWhois;
  tlsCheck?: typeof checkTls;
}

const CHECK_LABELS: Record<CheckId, string> = {
  destination: "Real destination",
  domain_age: "Domain age",
  whois: "WHOIS signals",
  reputation: "Reputation",
  lookalike: "Lookalike check",
  connection: "Connection",
};

// ---------- private / local address guard ----------

/** Hosts a public scanner must never fetch, follow or connect to. */
export function isPrivateHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!h) return true;
  if (h === "localhost" || h === "0.0.0.0" || h === "::1" || h === "::") return true;
  if (h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".home.arpa")) return true;
  if (h.includes(":")) {
    // IPv6: loopback, link-local (fe80::/10) and unique-local (fc00::/7).
    return h === "::1" || /^fe[89ab]/.test(h) || /^f[cd]/.test(h) || h.startsWith("::ffff:127.");
  }
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a >= 224) return true;
  }
  return false;
}

// ---------- lookalike check ----------

interface Brand {
  name: string;
  domains: string[];
  lureWords: string[];
}

const COMMON_LURES = [
  "secure", "verify", "login", "signin", "account", "support", "update", "gift", "claim",
  "billing", "service", "help", "official", "alert", "recovery", "wallet", "pay", "bank",
  "confirm", "security", "team", "online", "app", "id", "my", "uk", "us", "web", "site",
];

const BRANDS: Brand[] = [
  { name: "paypal", domains: ["paypal.com"], lureWords: COMMON_LURES },
  { name: "google", domains: ["google.com", "google.co.uk"], lureWords: COMMON_LURES },
  { name: "apple", domains: ["apple.com"], lureWords: COMMON_LURES },
  { name: "microsoft", domains: ["microsoft.com", "live.com", "outlook.com", "office.com"], lureWords: COMMON_LURES },
  { name: "amazon", domains: ["amazon.com", "amazon.co.uk"], lureWords: COMMON_LURES },
  { name: "netflix", domains: ["netflix.com"], lureWords: COMMON_LURES },
  { name: "facebook", domains: ["facebook.com", "fb.com"], lureWords: COMMON_LURES },
  { name: "instagram", domains: ["instagram.com"], lureWords: COMMON_LURES },
  { name: "whatsapp", domains: ["whatsapp.com"], lureWords: COMMON_LURES },
  { name: "binance", domains: ["binance.com"], lureWords: COMMON_LURES },
  { name: "coinbase", domains: ["coinbase.com"], lureWords: COMMON_LURES },
  { name: "chase", domains: ["chase.com"], lureWords: COMMON_LURES },
  { name: "dhl", domains: ["dhl.com"], lureWords: COMMON_LURES },
  { name: "fedex", domains: ["fedex.com"], lureWords: COMMON_LURES },
  { name: "usps", domains: ["usps.com"], lureWords: COMMON_LURES },
  { name: "steam", domains: ["steampowered.com", "steamcommunity.com"], lureWords: COMMON_LURES },
  { name: "discord", domains: ["discord.com", "discord.gg"], lureWords: COMMON_LURES },
  { name: "github", domains: ["github.com"], lureWords: COMMON_LURES },
  { name: "robodeebo", domains: ["robodeebo.online"], lureWords: COMMON_LURES },
];

/** Fold common digit swaps so "paypa1" reads as "paypal". */
export function foldLeet(value: string): string {
  return value.toLowerCase().replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t").replace(/@/g, "a");
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0]!;
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = prev[j]!;
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      prev[j] = Math.min(prev[j]! + 1, prev[j - 1]! + 1, diag + cost);
      diag = tmp;
    }
  }
  return prev[b.length]!;
}

function tokensOf(label: string): string[] {
  return label.split(/[^a-z0-9]+/).filter(Boolean);
}

function brandMatch(label: string, brand: Brand): boolean {
  const folded = foldLeet(label);
  const tokens = tokensOf(folded);
  if (tokens.includes(brand.name)) return true;
  // Brand glued to a lure word: paypal-secure, securepaypal, paypallogin.
  if (tokens.length === 1) {
    for (const lure of brand.lureWords) {
      if (folded === brand.name + lure || folded === lure + brand.name) return true;
    }
  }
  // Typosquat: one edit away (paypal -> paypa1 folds to paypal; paypall, paypol).
  if (brand.name.length >= 5 && label.length >= 4 && levenshtein(folded, brand.name) === 1) return true;
  return false;
}

/** Returns a brand name when the host imitates it on the wrong domain. */
export function lookalikeOf(host: string): string | null {
  const clean = host.trim().toLowerCase().replace(/\.$/, "");
  const registrable = domainOf(`https://${clean}`);
  if (!registrable) return null;
  const labels = clean.split(".");
  for (const brand of BRANDS) {
    if (brand.domains.includes(registrable)) continue;
    if (brand.domains.some((d) => registrable.endsWith(`.${d}`))) continue;
    for (const label of labels) {
      if (brandMatch(label, brand)) return brand.name;
    }
  }
  return null;
}

// ---------- verdict logic (pure) ----------

export interface VerdictOutcome {
  verdict: ScanVerdict;
  redFlags: string[];
  notes: string[];
  confidence: string;
}

export function verdictFromChecks(checks: ScanCheck[]): VerdictOutcome {
  const byId = new Map(checks.map((c) => [c.id, c]));
  const fails = checks.filter((c) => c.state === "fail");
  const warns = checks.filter((c) => c.state === "warn");
  const unknowns = checks.filter((c) => c.state === "unknown");
  const youngLookalike = byId.get("domain_age")?.state === "warn" && byId.get("lookalike")?.state === "warn";

  // Red flags: failed and weak checks only. A source that could not answer is
  // reported under notes, never dressed up as evidence of a threat.
  const redFlags: string[] = [];
  for (const c of fails) redFlags.push(c.detail || c.label);
  if (youngLookalike) redFlags.push("Domain registered under 30 days ago and looks like a known brand");
  for (const c of warns) {
    if (youngLookalike && c.id === "lookalike") continue;
    redFlags.push(c.detail || c.label);
  }

  const notes: string[] = [];
  for (const c of unknowns) {
    // Checks skipped because the destination itself was blocked are not evidence on their own.
    if (/^Not checked because/i.test(c.detail)) continue;
    notes.push(`${c.label}: ${c.detail || "no answer"}`);
  }

  const uniqueFlags = [...new Set(redFlags)];
  const uniqueNotes = [...new Set(notes)];

  if (fails.length > 0 || youngLookalike) {
    return {
      verdict: "avoid",
      redFlags: uniqueFlags,
      notes: uniqueNotes,
      confidence: "A hard red flag was found. Do not open this link or enter anything on it.",
    };
  }
  if (warns.length > 0 || unknowns.length > 0) {
    return {
      verdict: "caution",
      redFlags: uniqueFlags,
      notes: uniqueNotes,
      confidence:
        unknowns.length > 0
          ? "A source could not answer, so this link is not cleared. Deebo never calls a link Safe when a check could not run."
          : "Weak signals were found. Use it only if you trust the sender, and never enter card or login details.",
    };
  }
  return {
    verdict: "safe",
    redFlags: [],
    notes: [],
    confidence: "All six checks answered and none found a problem. Still look at what a site asks for before you type.",
  };
}

// ---------- helpers ----------

function check(id: CheckId, state: CheckState, detail: string): ScanCheck {
  return { id, label: CHECK_LABELS[id], state, detail };
}

function remainingChecks(state: CheckState, detail: string, skip: CheckId[] = []): ScanCheck[] {
  return (Object.keys(CHECK_LABELS) as CheckId[])
    .filter((id) => !skip.includes(id))
    .map((id) => check(id, state, detail));
}

/**
 * Plain words for a source that did not give a clean answer. A missing key or a
 * 401 (URLhaus without an Auth-Key) is "could not check", not a red flag.
 */
export function describeUnknownSource(source: SourceResult): string {
  if (/HTTP 401|unauthori[sz]ed|auth[- ]?key/i.test(source.detail)) {
    return `${source.source} could not check: needs an Auth-Key (HTTP 401)`;
  }
  if (/not configured/i.test(source.detail)) {
    return `${source.source} could not check: not configured`;
  }
  return `${source.source} could not check: ${source.detail || "no answer"}`;
}

/** Resolve a lookup after a hard deadline even if the source never answers. */
function withDeadline<T>(promise: Promise<T>, ms: number, fallback: () => T): Promise<T> {
  return new Promise<T>((resolve) => {
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      resolve(fallback());
    }, ms);
    promise.then(
      (value) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(value);
      },
      () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(fallback());
      },
    );
  });
}

const REDIRECT_UA = "RoboDeebo-Scanner/1.0";

interface HopResponse {
  status: number;
  location: string | null;
}

async function requestHop(fetchImpl: typeof fetch, url: string, method: "HEAD" | "GET", timeoutMs: number): Promise<HopResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method,
      redirect: "manual",
      signal: controller.signal,
      headers: { "user-agent": REDIRECT_UA, accept: "*/*" },
    });
    void res.body?.cancel().catch(() => undefined);
    return { status: res.status, location: res.headers.get("location") };
  } finally {
    clearTimeout(timer);
  }
}

function isRedirect(res: HopResponse): boolean {
  return res.status >= 300 && res.status < 400 && Boolean(res.location);
}

/**
 * One hop: HEAD first. Some hosts stall, reset or refuse HEAD (405/501) or answer
 * it differently, so fall back to GET with manual redirect handling. The body is
 * never read. Every hop has its own timeout.
 */
async function fetchHop(fetchImpl: typeof fetch, url: string, timeoutMs: number): Promise<HopResponse> {
  let head: HopResponse | null = null;
  let headError: unknown = null;
  try {
    head = await requestHop(fetchImpl, url, "HEAD", timeoutMs);
  } catch (e) {
    headError = e;
  }
  if (head && isRedirect(head)) return head;
  const headInconclusive = !head || head.status === 405 || head.status === 501 || head.status === 403 || head.status >= 500;
  if (!headInconclusive) return head!;
  try {
    const get = await requestHop(fetchImpl, url, "GET", timeoutMs);
    if (isRedirect(get) || !head) return get;
    return head;
  } catch (e) {
    if (head) return head;
    throw headError ?? e;
  }
}

/**
 * Follow redirects hop by hop with a per-hop timeout and a hop cap. Unlike a
 * single race over the whole chain, a slow or failing later hop keeps the
 * redirects already followed, so the furthest confirmed destination is reported.
 * Private and local addresses are refused before every request (SSRF guard).
 */
async function followScannerRedirects(
  start: string,
  fetchImpl: typeof fetch,
  hopTimeoutMs: number,
  maxHops = MAX_REDIRECT_HOPS,
): Promise<FollowResult> {
  const chain: string[] = [start];
  const seen = new Set<string>([start]);
  let current = start;
  for (let hops = 1; hops <= maxHops; hops++) {
    const host = hostOf(current);
    if (!/^https?:\/\//i.test(current) || !host || isPrivateHost(host)) {
      return { finalUrl: current, hops: hops - 1, chain, loop: false, error: "blocked redirect to a private or local address" };
    }
    let res: HopResponse;
    try {
      res = await fetchHop(fetchImpl, current, hopTimeoutMs);
    } catch (e) {
      const aborted = e instanceof Error && (e.name === "AbortError" || /abort/i.test(e.message));
      const detail = aborted ? "redirect check timed out" : e instanceof Error ? e.message : String(e);
      return { finalUrl: current, hops: hops - 1, chain, loop: false, error: detail };
    }
    if (!isRedirect(res)) return { finalUrl: current, hops: hops - 1, chain, loop: false, error: null };
    let next: string;
    try {
      next = new URL(res.location!, current).toString();
    } catch {
      return { finalUrl: current, hops: hops - 1, chain, loop: false, error: "malformed redirect target" };
    }
    const nextHost = hostOf(next);
    if (!/^https?:\/\//i.test(next) || !nextHost || isPrivateHost(nextHost)) {
      return { finalUrl: next, hops, chain: [...chain, next], loop: false, error: "blocked redirect to a private or local address" };
    }
    if (seen.has(next)) return { finalUrl: next, hops: hops - 1, chain: [...chain, next], loop: true, error: "redirect loop" };
    seen.add(next);
    chain.push(next);
    current = next;
  }
  return { finalUrl: current, hops: maxHops, chain, loop: false, error: "redirect limit reached" };
}

// ---------- cache and anonymized feed ----------

interface CacheEntry {
  at: number;
  result: ScanResult;
}

const cache = new Map<string, CacheEntry>();
const tally: Record<ScanVerdict, number> = { safe: 0, caution: 0, avoid: 0 };
const recentVerdicts: ScanVerdict[] = [];

export function clearScanCache(): void {
  cache.clear();
}

export function __resetScanState(): void {
  cache.clear();
  tally.safe = 0;
  tally.caution = 0;
  tally.avoid = 0;
  recentVerdicts.length = 0;
}

/** Record one fresh scan. Stores only the verdict: no URL, no address. */
export function noteVerdict(verdict: ScanVerdict): void {
  tally[verdict] += 1;
  recentVerdicts.push(verdict);
  if (recentVerdicts.length > 10) recentVerdicts.shift();
}

/** Anonymized feed for the ticker: verdict counts only, newest first. */
export function scanFeed(): { recent: ScanVerdict[]; counts: Record<ScanVerdict, number>; total: number } {
  return {
    recent: [...recentVerdicts].reverse(),
    counts: { ...tally },
    total: tally.safe + tally.caution + tally.avoid,
  };
}

// ---------- main scan ----------

export async function scanUrl(raw: string, deps: ScanDeps = {}): Promise<ScanResult> {
  const started = deps.now ?? Date.now();
  // Duration is always measured on the real clock; deps.now only fixes the cache age and WHOIS dates.
  const clockStart = Date.now();
  const timeoutMs = deps.timeoutMs ?? SCAN_TIMEOUT_MS;
  const hopTimeoutMs = Math.min(timeoutMs, REDIRECT_HOP_TIMEOUT_MS);
  const fetchImpl = deps.fetchImpl ?? fetch;
  const input = raw.trim().slice(0, 2048);
  const unwound = unwindUrl(input);

  const cacheKey = unwound.url.toLowerCase();
  if (cacheKey) {
    const hit = cache.get(cacheKey);
    if (hit && started - hit.at < CACHE_TTL_MS) {
      return { ...hit.result, cached: true, elapsedMs: hit.result.elapsedMs };
    }
  }

  const finish = (result: Omit<ScanResult, "cached" | "elapsedMs">): ScanResult => {
    const full: ScanResult = { ...result, cached: false, elapsedMs: Date.now() - clockStart };
    noteVerdict(full.verdict);
    if (cacheKey) {
      if (cache.size >= CACHE_MAX) {
        const oldest = cache.keys().next().value;
        if (oldest !== undefined) cache.delete(oldest);
      }
      cache.set(cacheKey, { at: started, result: full });
    }
    return full;
  };

  // 1. Local unwinding. Hostile schemes and unparseable input never reach the network.
  if (!input || !unwound.url || unwound.blocked) {
    const reason = unwound.reason ?? "empty link";
    const checks = [
      check("destination", "fail", `Blocked: ${reason}`),
      ...remainingChecks("unknown", "Not checked because the destination was blocked", ["destination"]),
    ];
    return finish({ input, destination: unwound.url || input, checks, ...verdictFromChecks(checks) });
  }

  const startHost = hostOf(unwound.url);
  if (!startHost || isPrivateHost(startHost)) {
    const checks = [
      check("destination", "fail", "Blocked: private or local address is not scanned"),
      ...remainingChecks("unknown", "Not checked because the destination was blocked", ["destination"]),
    ];
    return finish({ input, destination: unwound.url, checks, ...verdictFromChecks(checks) });
  }

  // 2. Follow redirects to the real destination.
  const start = stripTracking(unwound.url);
  const followed = await followScannerRedirects(start, fetchImpl, hopTimeoutMs);
  let finalUrl = followed.finalUrl;
  const hops = followed.hops;
  const redirectLoop = followed.loop;
  const redirectError = followed.error;
  const resolved = unwindUrl(finalUrl);
  if (resolved.url && !resolved.blocked) finalUrl = stripTracking(resolved.url);

  const finalHost = hostOf(finalUrl);
  if (!finalHost || isPrivateHost(finalHost) || resolved.blocked) {
    const detail = redirectError?.includes("private") || (finalHost && isPrivateHost(finalHost))
      ? "Blocked: redirects to a private or local address"
      : `Blocked: ${resolved.reason ?? "destination could not be resolved"}`;
    const checks = [
      check("destination", "fail", detail),
      ...remainingChecks("unknown", "Not checked because the destination was blocked", ["destination"]),
    ];
    return finish({ input, destination: finalUrl, checks, ...verdictFromChecks(checks) });
  }

  // 3. Destination check result.
  let destinationCheck: ScanCheck;
  if (redirectLoop) {
    destinationCheck = check("destination", "fail", "Redirect loop: the link never reaches a stable page");
  } else if (redirectError === "redirect limit reached") {
    destinationCheck = check("destination", "warn", `Redirect chain did not end within ${MAX_REDIRECT_HOPS} hops`);
  } else if (redirectError) {
    destinationCheck = check("destination", "unknown", `Redirects could not be followed: ${redirectError}`);
  } else if (hops >= 3) {
    destinationCheck = check("destination", "warn", `Redirect chain of ${hops} hops ends at ${finalHost}`);
  } else {
    destinationCheck = check("destination", "pass", hops > 0 ? `${hops} redirect${hops === 1 ? "" : "s"} to ${finalHost}` : `No redirects. Destination is ${finalHost}`);
  }

  // 4. Run reputation, WHOIS and certificate checks in parallel.
  const domain = domainOf(finalUrl);
  const isHttps = /^https:\/\//i.test(finalUrl);
  const whoisFn = deps.whoisLookup ?? lookupWhois;
  const tlsFn = deps.tlsCheck ?? checkTls;
  const key = deps.safeBrowsingKey ?? "";
  const urlhausKey = (deps.urlhausAuthKey ?? "").trim();

  const deadlineMs = timeoutMs + 50;
  const reputationPromise = Promise.all([
    withDeadline<SourceResult>(checkSafeBrowsing([finalUrl], key, { fetchImpl, timeoutMs }), deadlineMs, () => ({
      source: "Google Safe Browsing",
      verdict: "unknown",
      detail: "timed out",
    })),
    /^https?:\/\//i.test(finalUrl)
      ? withDeadline<SourceResult>(checkUrlhaus(finalUrl, { fetchImpl, timeoutMs, urlhausAuthKey: urlhausKey }), deadlineMs, () => ({
          source: "URLhaus",
          verdict: "unknown",
          detail: "timed out",
        }))
      : Promise.resolve<SourceResult>({ source: "URLhaus", verdict: "unknown", detail: "not checked for this link type" }),
  ]);
  const whoisPromise: Promise<WhoisInfo | null> = domain
    ? withDeadline<WhoisInfo | null>(whoisFn(domain, { fetchImpl, timeoutMs, now: started }), deadlineMs, () => null)
    : Promise.resolve(null);
  const tlsPromise: Promise<TlsInfo | null> = isHttps && finalHost
    ? withDeadline<TlsInfo | null>(tlsFn(finalHost, { timeoutMs, now: started }), deadlineMs, () => ({
        ok: null,
        issuer: null,
        validTo: null,
        daysLeft: null,
        detail: "TLS check timed out",
      }))
    : Promise.resolve(null);

  const [[gsb, urlhaus], whois, tls] = await Promise.all([reputationPromise, whoisPromise, tlsPromise]);

  // 5. Turn lookups into checks.
  const sources = [gsb, urlhaus];
  const flaggedSources = sources.filter((s) => s.verdict === "flagged");
  const unknownSources = sources.filter((s) => s.verdict === "unknown");
  let reputationCheck: ScanCheck;
  if (flaggedSources.length > 0) {
    reputationCheck = check("reputation", "fail", flaggedSources.map((s) => `${s.source}: ${s.detail}`).join("; "));
  } else if (unknownSources.length > 0) {
    reputationCheck = check("reputation", "unknown", [...new Set(unknownSources.map(describeUnknownSource))].join("; "));
  } else if (urlhaus.verdict === "skipped") {
    reputationCheck = check("reputation", "pass", "Not listed by Google Safe Browsing. URLhaus not configured, skipped");
  } else {
    reputationCheck = check("reputation", "pass", "Not listed by Google Safe Browsing or URLhaus");
  }

  let ageCheck: ScanCheck;
  if (!whois) {
    ageCheck = check("domain_age", "unknown", "No domain to look up");
  } else if (whois.ageDays === null) {
    ageCheck = check("domain_age", "unknown", "Registration date unavailable from WHOIS");
  } else if (whois.ageDays < NEW_DOMAIN_DAYS) {
    ageCheck = check("domain_age", "warn", `Domain registered ${whois.ageDays} day${whois.ageDays === 1 ? "" : "s"} ago`);
  } else {
    ageCheck = check("domain_age", "pass", `Domain registered ${whois.ageDays} days ago`);
  }

  let whoisCheck: ScanCheck;
  if (!whois) {
    whoisCheck = check("whois", "unknown", "No domain to look up");
  } else if (whois.source === "none") {
    whoisCheck = check("whois", "unknown", whois.detail);
  } else {
    const problems: string[] = [];
    if (whois.transferDaysAgo !== null && whois.transferDaysAgo < NEW_DOMAIN_DAYS) {
      problems.push(`Registrar transfer ${whois.transferDaysAgo} day${whois.transferDaysAgo === 1 ? "" : "s"} ago`);
    }
    if (whois.registrantRedacted && whois.ageDays !== null && whois.ageDays < NEW_DOMAIN_DAYS) {
      problems.push("Registrant details hidden on a new domain");
    }
    if (problems.length > 0) {
      whoisCheck = check("whois", "warn", problems.join("; "));
    } else if (!whois.registrar) {
      whoisCheck = check("whois", "unknown", "Registrar not shown in WHOIS");
    } else {
      whoisCheck = check("whois", "pass", whois.detail || `Registrar ${whois.registrar}`);
    }
  }

  let lookalikeCheck: ScanCheck;
  if (unwound.punycode || resolved.punycode) {
    lookalikeCheck = check("lookalike", "fail", "Internationalised domain may imitate another site");
  } else {
    const brand = lookalikeOf(finalHost);
    lookalikeCheck = brand
      ? check("lookalike", "warn", `Looks like ${brand} but runs on ${finalHost}`)
      : check("lookalike", "pass", "No brand lookalike found");
  }

  let connectionCheck: ScanCheck;
  if (!isHttps) {
    connectionCheck = check("connection", "warn", "Destination does not use HTTPS");
  } else if (!tls) {
    connectionCheck = check("connection", "unknown", "Certificate was not checked");
  } else if (tls.ok === true) {
    const issuer = tls.issuer ? ` from ${tls.issuer}` : "";
    const expiry = tls.daysLeft !== null ? `, expires in ${tls.daysLeft} days` : "";
    connectionCheck = check("connection", "pass", `Valid certificate${issuer}${expiry}`);
  } else if (tls.ok === false) {
    connectionCheck = check("connection", "warn", `Certificate problem: ${tls.detail}`);
  } else {
    connectionCheck = check("connection", "unknown", `Could not verify certificate: ${tls.detail}`);
  }

  const checks: ScanCheck[] = [
    destinationCheck,
    ageCheck,
    whoisCheck,
    reputationCheck,
    lookalikeCheck,
    connectionCheck,
  ];
  const outcome = verdictFromChecks(checks);
  // Report every source that could not answer, even when another source already
  // gave a hard red flag. The URLhaus state is shown plainly at the end.
  const sourceNotes =
    flaggedSources.length > 0
      ? [...new Set(unknownSources.map(describeUnknownSource))].map((text) => `Reputation: ${text}`)
      : [];

  return finish({
    input,
    destination: finalUrl,
    checks,
    verdict: outcome.verdict,
    redFlags: outcome.redFlags,
    notes: [...new Set([...outcome.notes, ...sourceNotes])],
    confidence: outcome.confidence,
  });
}
