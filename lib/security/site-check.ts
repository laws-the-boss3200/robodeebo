// Website security check. One domain in, a plain report out: HTTPS and the TLS
// certificate, security headers, domain age from RDAP and Google Safe Browsing.
// Every hop is checked by the SSRF guard (public hostnames only, re-resolved
// after DNS and on every redirect), with a timeout, a redirect cap and a
// redirect loop guard. A source that cannot answer is reported as such.

import { domainOf, hostOf } from "@/lib/mail/urls";
import { checkSafeBrowsing } from "@/lib/mail/reputation";
import { checkTls, type TlsInfo } from "@/lib/scan/tls";
import { lookupWhois, type WhoisInfo } from "@/lib/scan/whois";
import { resolvePublicHost, isPublicHostname, type DnsLookup } from "./ssrf";
import { gradeSecurityHeaders, headerFixes, type HeaderReport } from "./site-headers";

export const SITE_CHECK_TIMEOUT_MS = 6000;
export const MAX_SITE_REDIRECTS = 5;
export const SITE_CHECK_UA = "RoboDeebo-SiteCheck/1.0";
export const YOUNG_DOMAIN_DAYS = 30;

export type SiteCheckErrorCode = "invalid_domain" | "blocked_host" | "redirect_blocked" | "too_many_redirects" | "timeout" | "unreachable";

export class SiteCheckError extends Error {
  constructor(public code: SiteCheckErrorCode, message: string) {
    super(message);
    this.name = "SiteCheckError";
  }
}

export interface SiteCheckDeps {
  fetchImpl?: typeof fetch;
  lookup?: DnsLookup;
  tlsCheck?: typeof checkTls;
  whoisLookup?: typeof lookupWhois;
  safeBrowsingKey?: string;
  now?: number;
  timeoutMs?: number;
  maxRedirects?: number;
}

export interface SiteCheckReport {
  ok: true;
  domain: string;
  finalUrl: string;
  checkedAt: number;
  https: {
    usesHttps: boolean;
    certificate: { ok: boolean | null; issuer: string | null; validTo: string | null; daysLeft: number | null; detail: string } | null;
  };
  headers: HeaderReport & { raw: Record<string, string | null> };
  domainAge: {
    source: "rdap" | "none";
    ageDays: number | null;
    createdAt: string | null;
    registrar: string | null;
    detail: string;
    young: boolean;
  };
  safeBrowsing: { status: "clean" | "flagged" | "not_configured" | "unknown"; detail: string };
  redirects: { hops: number; chain: string[] };
  fixes: string[];
  summary: string;
}

/** Accept a bare domain or a URL and return a clean lowercase hostname. */
export function normalizeDomainInput(raw: string): { host: string; startUrl: string } | null {
  const text = String(raw ?? "").trim();
  if (!text || text.length > 2048) return null;
  if (/\s/.test(text)) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  if (url.username || url.password) return null;
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host.startsWith("[") || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return null;
  return { host, startUrl: url.toString() };
}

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
        resolve(fallback());
      },
    );
  });
}

interface HopResult {
  finalUrl: string;
  status: number;
  headers: Headers;
  chain: string[];
  hops: number;
}

async function fetchCheckedChain(
  startUrl: string,
  deps: Required<Pick<SiteCheckDeps, "fetchImpl" | "lookup" | "timeoutMs" | "maxRedirects">>,
): Promise<HopResult> {
  const chain: string[] = [startUrl];
  const seen = new Set<string>([startUrl]);
  let current = startUrl;

  for (let hop = 0; hop <= deps.maxRedirects; hop++) {
    const host = hostOf(current);
    if (!host || !isPublicHostname(host)) {
      throw new SiteCheckError(hop === 0 ? "blocked_host" : "redirect_blocked", hop === 0 ? "Only public hostnames can be checked." : "The site redirected to a private or local address, so it was not followed.");
    }
    const resolved = await resolvePublicHost(host, deps.lookup);
    if (!resolved.ok) {
      throw new SiteCheckError(hop === 0 ? "blocked_host" : "redirect_blocked", hop === 0 ? resolved.error : "The site redirected to a private or local address, so it was not followed.");
    }

    let res: Response;
    try {
      res = await deps.fetchImpl(current, {
        method: "GET",
        redirect: "manual",
        cache: "no-store",
        headers: { "user-agent": SITE_CHECK_UA, accept: "text/html,application/xhtml+xml,*/*;q=0.8" },
        signal: AbortSignal.timeout(deps.timeoutMs),
      });
    } catch (e) {
      const aborted = e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError" || /abort|timeout/i.test(e.message));
      throw new SiteCheckError(aborted ? "timeout" : "unreachable", aborted ? "The site did not answer in time." : "The site could not be reached.");
    }
    // Never download the page body: headers and status are all this check needs.
    void res.body?.cancel().catch(() => undefined);

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      if (!location) {
        return { finalUrl: current, status: res.status, headers: res.headers, chain, hops: hop };
      }
      let next: string;
      try {
        next = new URL(location, current).toString();
      } catch {
        throw new SiteCheckError("unreachable", "The site sent a redirect to an invalid address.");
      }
      if (!/^https?:\/\//i.test(next)) throw new SiteCheckError("redirect_blocked", "The site redirected to an unsupported address, so it was not followed.");
      const nextHost = hostOf(next);
      if (!nextHost || !isPublicHostname(nextHost)) {
        throw new SiteCheckError("redirect_blocked", "The site redirected to a private or local address, so it was not followed.");
      }
      if (seen.has(next)) throw new SiteCheckError("too_many_redirects", "The site redirects in a loop.");
      seen.add(next);
      chain.push(next);
      current = next;
      continue;
    }
    return { finalUrl: current, status: res.status, headers: res.headers, chain, hops: hop };
  }
  throw new SiteCheckError("too_many_redirects", `The site did not stop redirecting within ${deps.maxRedirects} hops.`);
}

const WANTED_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
] as const;

export async function checkWebsite(
  rawDomain: string,
  deps: SiteCheckDeps = {},
): Promise<SiteCheckReport> {
  const normalized = normalizeDomainInput(rawDomain);
  if (!normalized) throw new SiteCheckError("invalid_domain", "Enter a domain name like example.com.");
  if (!isPublicHostname(normalized.host)) {
    throw new SiteCheckError("blocked_host", "Only public hostnames can be checked. Private, local and metadata addresses are blocked.");
  }

  const now = deps.now ?? Date.now();
  const timeoutMs = deps.timeoutMs ?? SITE_CHECK_TIMEOUT_MS;
  const fetchImpl = deps.fetchImpl ?? fetch;
  const lookup = deps.lookup ?? ((host: string) => import("node:dns").then((dns) => dns.promises.lookup(host, { all: true, verbatim: true })));
  const tlsFn = deps.tlsCheck ?? checkTls;
  const whoisFn = deps.whoisLookup ?? lookupWhois;

  const hop = await fetchCheckedChain(normalized.startUrl, {
    fetchImpl,
    lookup,
    timeoutMs,
    maxRedirects: Math.min(MAX_SITE_REDIRECTS, Math.max(0, deps.maxRedirects ?? MAX_SITE_REDIRECTS)),
  });

  const finalUrl = hop.finalUrl;
  const finalHost = hostOf(finalUrl);
  const isHttps = /^https:\/\//i.test(finalUrl);

  const rawHeaders: Record<string, string | null> = {};
  const headerInput: Record<string, string | undefined> = {};
  for (const name of WANTED_HEADERS) {
    const value = hop.headers.get(name);
    rawHeaders[name] = value;
    if (value) headerInput[name] = value;
  }
  const headerReport = gradeSecurityHeaders(headerInput);

  // Certificate check (HTTPS only).
  let certificate: SiteCheckReport["https"]["certificate"] = null;
  if (isHttps && finalHost) {
    const tls: TlsInfo | null = await withDeadline<TlsInfo | null>(tlsFn(finalHost, { timeoutMs, now }), timeoutMs + 100, () => ({
      ok: null,
      issuer: null,
      validTo: null,
      daysLeft: null,
      detail: "TLS check timed out",
    }));
    certificate = tls
      ? { ok: tls.ok, issuer: tls.issuer, validTo: tls.validTo, daysLeft: tls.daysLeft, detail: tls.detail }
      : { ok: null, issuer: null, validTo: null, daysLeft: null, detail: "TLS check was not completed." };
  }

  // Domain age through RDAP (same source as the link scanner).
  const registrable = domainOf(finalUrl) || domainOf(`https://${normalized.host}`) || normalized.host;
  const whois: WhoisInfo | null = await withDeadline<WhoisInfo | null>(whoisFn(registrable, { timeoutMs, now }), timeoutMs + 100, () => null);
  const ageDays = whois?.ageDays ?? null;
  const domainAge: SiteCheckReport["domainAge"] = {
    source: whois?.source === "rdap" ? "rdap" : "none",
    ageDays,
    createdAt: whois?.createdAt ?? null,
    registrar: whois?.registrar ?? null,
    detail: whois?.detail ?? "Registration data was not available from RDAP.",
    young: ageDays !== null && ageDays < YOUNG_DOMAIN_DAYS,
  };

  // Google Safe Browsing status.
  const key = deps.safeBrowsingKey ?? "";
  let safeBrowsing: SiteCheckReport["safeBrowsing"];
  if (!key) {
    safeBrowsing = { status: "not_configured", detail: "Google Safe Browsing is not configured on this deployment, so the site was not checked against its list." };
  } else {
    const gsb = await withDeadline(checkSafeBrowsing([finalUrl], key, { fetchImpl, timeoutMs: Math.min(timeoutMs, 4000) }), timeoutMs + 100, () => ({
      source: "Google Safe Browsing",
      verdict: "unknown" as const,
      detail: "timed out",
    }));
    safeBrowsing =
      gsb.verdict === "flagged"
        ? { status: "flagged", detail: `Google Safe Browsing lists this site: ${gsb.detail}.` }
        : gsb.verdict === "safe"
          ? { status: "clean", detail: "Google Safe Browsing has no threat match for this site." }
          : { status: "unknown", detail: `Google Safe Browsing could not answer (${gsb.detail}), so this check did not run.` };
  }

  // Plain-English fixes.
  const fixes: string[] = [];
  if (!isHttps) fixes.push("HTTPS: This site loads over plain HTTP. Install a TLS certificate (for example with Let's Encrypt) and redirect all HTTP traffic to HTTPS.");
  if (isHttps && certificate) {
    if (certificate.ok === false) fixes.push(`HTTPS certificate: ${certificate.detail}. Replace the certificate with a valid one for ${finalHost}.`);
    else if (certificate.ok === null) fixes.push("HTTPS certificate: the certificate could not be verified. Check that port 443 serves a valid certificate chain.");
    else if (certificate.daysLeft !== null && certificate.daysLeft < 15) fixes.push(`HTTPS certificate: it expires in ${certificate.daysLeft} day(s). Renew it now and set up automatic renewal.`);
  }
  fixes.push(...headerFixes(headerReport));
  if (safeBrowsing.status === "flagged") fixes.push("Google Safe Browsing: this site is listed as dangerous. Do not enter personal details here. If you own the site, fix the problem and request a review in Google Search Console.");
  if (domainAge.young) fixes.push(`Domain age: this domain was registered ${ageDays} day(s) ago. Be careful with new sites that ask for money or passwords.`);

  const problems: string[] = [];
  if (!isHttps) problems.push("no HTTPS");
  if (certificate && certificate.ok === false) problems.push("certificate problem");
  if (headerReport.grade !== "A") problems.push(`${headerReport.total - headerReport.passed} header issue(s)`);
  if (safeBrowsing.status === "flagged") problems.push("listed by Google Safe Browsing");
  const summary =
    problems.length === 0
      ? `${normalized.host} uses HTTPS with a valid certificate and ${headerReport.grade === "B" ? "mostly complete" : "complete"} security headers.`
      : `${normalized.host} has ${problems.join(", ")}. Fixes are listed below.`;

  return {
    ok: true,
    domain: normalized.host,
    finalUrl,
    checkedAt: now,
    https: { usesHttps: isHttps, certificate },
    headers: { ...headerReport, raw: rawHeaders },
    domainAge,
    safeBrowsing,
    redirects: { hops: hop.hops, chain: hop.chain },
    fixes,
    summary,
  };
}
