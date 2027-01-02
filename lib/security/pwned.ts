// Server side of the Pwned Passwords range lookup. It receives only a 5-hex
// prefix, asks the HIBP range API with Add-Padding on, and returns the range
// body to the browser, which matches its own suffix locally. The full hash and
// the password never reach this server. No keys, no logging of the query.

import { normalizePwnedPrefix } from "./password";

export const PWNED_RANGE_ENDPOINT = "https://api.pwnedpasswords.com/range/";
export const PWNED_TIMEOUT_MS = 8000;

export type PwnedRangeResult =
  | { ok: true; prefix: string; body: string; status: 200 }
  | { ok: false; status: number; error: string };

/** Ask the Pwned Passwords range API. Never throws. */
export async function fetchPwnedRange(
  rawPrefix: unknown,
  deps: { fetcher?: typeof fetch; timeoutMs?: number } = {},
): Promise<PwnedRangeResult> {
  const prefix = normalizePwnedPrefix(rawPrefix);
  if (!prefix) return { ok: false, status: 400, error: "The prefix must be 5 hexadecimal characters." };

  const fetcher = deps.fetcher ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), deps.timeoutMs ?? PWNED_TIMEOUT_MS);
  try {
    const res = await fetcher(`${PWNED_RANGE_ENDPOINT}${prefix}`, {
      method: "GET",
      headers: { "Add-Padding": "true", "User-Agent": "RoboDeebo-PasswordCheck", accept: "text/plain" },
      signal: controller.signal,
      cache: "no-store",
    });
    if (res.status === 429) return { ok: false, status: 429, error: "The breach service is rate limiting requests. Try again in a moment." };
    if (!res.ok) return { ok: false, status: 502, error: `The breach service answered HTTP ${res.status}, so the password was not checked.` };
    const body = await res.text();
    if (body.length > 500_000) return { ok: false, status: 502, error: "The breach service returned an unexpected response." };
    return { ok: true, prefix, body, status: 200 };
  } catch {
    return { ok: false, status: 502, error: "The breach service did not answer, so the password was not checked." };
  } finally {
    clearTimeout(timer);
  }
}
