// Link reputation. Two independent sources: Google Safe Browsing plus URLhaus
// (abuse.ch). URLhaus now requires an Auth-Key; without URLHAUS_AUTH_KEY it is
// skipped (not counted as a failed check) instead of answering 401. A link is only "safe" when every configured
// source answered and none flagged it; anything else is unverified, and
// unverified never gets delivered.

export type ReputationVerdict = "safe" | "flagged" | "unverified";

export interface SourceResult {
  source: string;
  /** "skipped": the source is not configured, so it was not consulted and does not count against the link. */
  verdict: "safe" | "flagged" | "unknown" | "skipped";
  detail: string;
}

export interface ReputationReport {
  verdict: ReputationVerdict;
  sources: SourceResult[];
  reason: string;
}

export interface ReputationDeps {
  /** Google Safe Browsing API key. When absent, GSB is not claimed as a source. */
  safeBrowsingKey?: string;
  /** URLhaus Auth-Key. When absent, URLhaus is skipped rather than called (it answers 401 without a key). */
  urlhausAuthKey?: string;
  /** Injected for tests; production uses global fetch. */
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

const GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find";
const URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/";
const THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"];

function withTimeout(fetchImpl: typeof fetch, ms: number) {
  return async (url: string, init: RequestInit): Promise<Response> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), ms);
    try {
      return await fetchImpl(url, { ...init, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  };
}

/** Google Safe Browsing threatMatches:find for a batch of URLs. */
export async function checkSafeBrowsing(urls: string[], key: string, deps: ReputationDeps = {}): Promise<SourceResult> {
  if (!key) return { source: "Google Safe Browsing", verdict: "unknown", detail: "not configured" };
  if (urls.length === 0) return { source: "Google Safe Browsing", verdict: "safe", detail: "no links to check" };
  const fetchImpl = withTimeout(deps.fetchImpl ?? fetch, deps.timeoutMs ?? 4000);
  try {
    const res = await fetchImpl(`${GSB_ENDPOINT}?key=${encodeURIComponent(key)}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client: { clientId: "robodeebo", clientVersion: "1.0.0" },
        threatInfo: {
          threatTypes: THREAT_TYPES,
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: urls.map((u) => ({ url: u })),
        },
      }),
    });
    if (!res.ok) return { source: "Google Safe Browsing", verdict: "unknown", detail: `HTTP ${res.status}` };
    const body = (await res.json()) as { matches?: { threatType?: string; url?: string }[] };
    const matches = body.matches ?? [];
    if (matches.length > 0) {
      return { source: "Google Safe Browsing", verdict: "flagged", detail: matches.map((m) => m.threatType ?? "threat match").join(", ") };
    }
    return { source: "Google Safe Browsing", verdict: "safe", detail: "no threat match" };
  } catch (e) {
    return { source: "Google Safe Browsing", verdict: "unknown", detail: e instanceof Error ? e.message : String(e) };
  }
}

export const URLHAUS_SKIPPED_DETAIL = "not configured, skipped";

/** URLhaus lookup: malware distribution URLs. Requires an Auth-Key; skipped when none is configured. */
export async function checkUrlhaus(url: string, deps: ReputationDeps = {}): Promise<SourceResult> {
  const authKey = (deps.urlhausAuthKey ?? "").trim();
  if (!authKey) return { source: "URLhaus", verdict: "skipped", detail: URLHAUS_SKIPPED_DETAIL };
  if (!url) return { source: "URLhaus", verdict: "unknown", detail: "no URL" };
  const fetchImpl = withTimeout(deps.fetchImpl ?? fetch, deps.timeoutMs ?? 4000);
  try {
    const res = await fetchImpl(URLHAUS_ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", "Auth-Key": authKey },
      body: new URLSearchParams({ url }).toString(),
    });
    if (!res.ok) return { source: "URLhaus", verdict: "unknown", detail: `HTTP ${res.status}` };
    const body = (await res.json()) as { query_status?: string; threat?: string; url_status?: string };
    if (body.query_status === "ok") {
      return { source: "URLhaus", verdict: "flagged", detail: `${body.threat ?? "malware"} (${body.url_status ?? "listed"})` };
    }
    if (body.query_status === "no_results") return { source: "URLhaus", verdict: "safe", detail: "not listed" };
    // "is_blacklisted" / anything unexpected: we could not clear it.
    return { source: "URLhaus", verdict: "unknown", detail: body.query_status ?? "no answer" };
  } catch (e) {
    return { source: "URLhaus", verdict: "unknown", detail: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Combine every source into exactly one of safe / flagged / unverified.
 * Fail closed: a single unknown source prevents a "safe" verdict.
 */
export function combineReport(sources: SourceResult[], requireGsb: boolean): ReputationReport {
  const flagged = sources.filter((s) => s.verdict === "flagged");
  if (flagged.length > 0) {
    return {
      verdict: "flagged",
      sources,
      reason: flagged.map((s) => `${s.source}: ${s.detail}`).join("; "),
    };
  }
  const unknown = sources.filter((s) => s.verdict === "unknown");
  if (unknown.length > 0) {
    return {
      verdict: "unverified",
      sources,
      reason: `not verifiable: ${unknown.map((s) => s.source).join(", ")}`,
    };
  }
  if (requireGsb && !sources.some((s) => s.source === "Google Safe Browsing")) {
    return { verdict: "unverified", sources, reason: "Google Safe Browsing was not consulted" };
  }
  return { verdict: "safe", sources, reason: sources.map((s) => `${s.source}: ${s.detail}`).join("; ") };
}

/** Check one final URL across every configured source. */
export async function checkUrl(url: string, deps: ReputationDeps = {}): Promise<ReputationReport> {
  const sources: SourceResult[] = [];
  sources.push(await checkSafeBrowsing([url], deps.safeBrowsingKey ?? "", deps));
  // URLhaus only indexes http(s) URLs; anything else is already blocked upstream.
  if (/^https?:\/\//i.test(url)) sources.push(await checkUrlhaus(url, deps));
  return combineReport(sources, Boolean(deps.safeBrowsingKey));
}
