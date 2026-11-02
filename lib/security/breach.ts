// Breach monitoring. One question: has this address appeared in a known breach,
// and which one? The answer is safe, flagged, or unchecked — never a guess, and
// "unchecked" is reported as such when no API key is configured or the lookup
// failed.

export interface BreachHit {
  /** Human name of the breached site or incident. */
  name: string;
  /** Breach date as reported by the source (YYYY-MM-DD). */
  date: string;
  domain?: string;
}

export interface BreachReport {
  email: string;
  checkedAt: number;
  verdict: "safe" | "flagged" | "unchecked";
  breaches: BreachHit[];
  reason: string;
}

export const BREACH_TTL_MS = 7 * 24 * 60 * 60_000;
const HIBP_ENDPOINT = "https://haveibeenpwned.com/api/v3/breachedaccount";

/** True when the stored answer is old enough to ask again. */
export function dueForCheck(report: BreachReport | null | undefined, now: number, ttl = BREACH_TTL_MS): boolean {
  if (!report) return true;
  if (report.verdict === "unchecked") return true;
  return now - report.checkedAt >= ttl;
}

function normalize(email: string): string {
  return email.trim().toLowerCase();
}

function oneLine(parts: string[]): string {
  return parts.filter(Boolean).join(" ").replace(/\s+/g, " ").trim();
}

interface HibpBreach {
  Name?: string;
  Title?: string;
  BreachDate?: string;
  Domain?: string;
}

/**
 * Ask Have I Been Pwned about one address. Fail closed: anything other than a
 * clean 404 is "unchecked", never "safe".
 */
export async function checkBreaches(input: {
  email: string;
  apiKey?: string;
  fetcher?: typeof fetch;
  now?: number;
  timeoutMs?: number;
}): Promise<BreachReport> {
  const email = normalize(input.email);
  const now = input.now ?? Date.now();
  const base = { email, checkedAt: now, breaches: [] as BreachHit[] };

  if (!input.apiKey) {
    return { ...base, verdict: "unchecked", reason: "No breach-check API key is configured, so this address has not been checked." };
  }
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    return { ...base, verdict: "unchecked", reason: "That does not look like an email address, so there was nothing to check." };
  }

  const fetcher = input.fetcher ?? fetch;
  let res: Response;
  try {
    res = await fetcher(`${HIBP_ENDPOINT}/${encodeURIComponent(email)}?truncateResponse=false`, {
      method: "GET",
      headers: { "hibp-api-key": input.apiKey, "user-agent": "RoboDeebo-BreachMonitor", accept: "application/json" },
      signal: AbortSignal.timeout(input.timeoutMs ?? 8000),
      cache: "no-store",
    });
  } catch {
    return { ...base, verdict: "unchecked", reason: "The breach service did not answer, so nothing was verified." };
  }

  if (res.status === 404) {
    return { ...base, verdict: "safe", reason: "No breach on record for this address in the Have I Been Pwned database." };
  }
  if (res.status === 401 || res.status === 403) {
    return { ...base, verdict: "unchecked", reason: `The breach service rejected the API key (HTTP ${res.status}), so nothing was verified.` };
  }
  if (res.status === 429) {
    return { ...base, verdict: "unchecked", reason: "The breach service is rate limiting requests; try again later." };
  }
  if (!res.ok) {
    return { ...base, verdict: "unchecked", reason: `The breach check failed (HTTP ${res.status}), so nothing was verified.` };
  }

  let parsed: unknown;
  try {
    parsed = await res.json();
  } catch {
    return { ...base, verdict: "unchecked", reason: "The breach service returned something unreadable, so nothing was verified." };
  }
  if (!Array.isArray(parsed)) {
    return { ...base, verdict: "unchecked", reason: "The breach service returned an unexpected shape, so nothing was verified." };
  }

  const breaches: BreachHit[] = parsed.slice(0, 50).map((raw) => {
    const row = (raw ?? {}) as HibpBreach;
    return {
      name: String(row.Title ?? row.Name ?? "Unnamed breach").slice(0, 120),
      date: String(row.BreachDate ?? "unknown date").slice(0, 20),
      domain: row.Domain ? String(row.Domain).slice(0, 120) : undefined,
    };
  });

  if (breaches.length === 0) {
    return { ...base, breaches, verdict: "safe", reason: "No breach on record for this address in the Have I Been Pwned database." };
  }
  const listed = breaches.slice(0, 5).map((b) => `${b.name} (${b.date})`).join(", ");
  return {
    ...base,
    breaches,
    verdict: "flagged",
    reason: oneLine([`Found in ${breaches.length} breach(es): ${listed}${breaches.length > 5 ? ", and more" : ""}.`, "Change that password anywhere you reused it."]),
  };
}
