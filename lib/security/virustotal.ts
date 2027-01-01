// VirusTotal file-hash lookup. Only a SHA-256 hash is sent. Without a key the
// result is "not_configured", never a fake clean.

import { isSha256Hex } from "./file-scan";

export type HashLookupStatus = "malicious" | "clean" | "unseen" | "not_configured" | "error";

export interface HashLookupResult {
  status: HashLookupStatus;
  malicious: number;
  total: number;
  detail: string;
  checkedAt: number;
}

interface VirusTotalStats {
  data?: { attributes?: { last_analysis_stats?: Record<string, number> } };
}

export async function lookupFileHash(
  hash: string,
  deps: { vtKey?: string; fetcher?: typeof fetch; timeoutMs?: number; now?: number } = {},
): Promise<HashLookupResult> {
  const now = deps.now ?? Date.now();
  const base = { malicious: 0, total: 0, checkedAt: now };

  if (!isSha256Hex(hash)) {
    return { ...base, status: "error", detail: "That is not a valid SHA-256 file hash." };
  }
  if (!deps.vtKey) {
    return { ...base, status: "not_configured", detail: "VirusTotal is not configured on this deployment, so this file hash was not checked." };
  }

  const fetcher = deps.fetcher ?? fetch;
  let res: Response;
  try {
    res = await fetcher(`https://www.virustotal.com/api/v3/files/${hash}`, {
      method: "GET",
      headers: { "x-apikey": deps.vtKey, accept: "application/json" },
      signal: AbortSignal.timeout(deps.timeoutMs ?? 8000),
      cache: "no-store",
    });
  } catch {
    return { ...base, status: "error", detail: "VirusTotal did not answer, so the file hash was not verified." };
  }
  if (res.status === 404) {
    return { ...base, status: "unseen", detail: "VirusTotal has never seen this file hash. That is not the same as clean." };
  }
  if (res.status === 401 || res.status === 403) {
    return { ...base, status: "error", detail: `VirusTotal rejected the API key (HTTP ${res.status}).` };
  }
  if (res.status === 429) {
    return { ...base, status: "error", detail: "VirusTotal is rate limiting requests right now. Try again shortly." };
  }
  if (!res.ok) {
    return { ...base, status: "error", detail: `VirusTotal lookup failed (HTTP ${res.status}).` };
  }
  let body: VirusTotalStats;
  try {
    body = (await res.json()) as VirusTotalStats;
  } catch {
    return { ...base, status: "error", detail: "VirusTotal returned something unreadable." };
  }
  const stats = body.data?.attributes?.last_analysis_stats ?? {};
  const malicious = Number(stats.malicious ?? 0);
  const total = Object.values(stats).reduce((sum, n) => sum + Number(n ?? 0), 0);
  if (malicious > 0) {
    return { ...base, malicious, total, status: "malicious", detail: `${malicious} of ${total} engines flagged this exact file hash.` };
  }
  if (total === 0) {
    return { ...base, total, status: "unseen", detail: "VirusTotal had no scan results for this file hash." };
  }
  return { ...base, total, status: "clean", detail: `None of ${total} engines flagged this exact file hash.` };
}
