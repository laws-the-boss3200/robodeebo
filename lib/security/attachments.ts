// Attachment scanning. Nothing here executes a file: the name and type are
// inspected, the bytes are hashed, and the hash is looked up in a malware
// reputation service. Anything flagged is quarantined.

import { inspectFile } from "../copilot/tools";

export interface AttachmentCheck {
  id: string;
  label: string;
  state: "pass" | "fail" | "skipped";
  detail: string;
}

export interface AttachmentScan {
  name: string;
  size: number;
  hash: string;
  verdict: "safe" | "flagged";
  reason: string;
  checks: AttachmentCheck[];
  quarantined: boolean;
  scannedAt: number;
}

/** The standard EICAR antivirus test string. Harmless by design, flags scanners. */
export const EICAR_SIGNATURE = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE";

export function eicarPresent(text: string | undefined): boolean {
  return typeof text === "string" && text.includes(EICAR_SIGNATURE);
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

interface VirusTotalStats {
  data?: { attributes?: { last_analysis_stats?: Record<string, number> } };
}

/**
 * Look up a file hash in VirusTotal. Only the hash leaves this server.
 * 404 means "never seen", which is not the same as clean and is reported as such.
 */
async function reputation(
  hash: string,
  input: { vtKey?: string; fetcher?: typeof fetch; timeoutMs?: number },
): Promise<AttachmentCheck> {
  const base: AttachmentCheck = { id: "reputation", label: "Hash reputation (VirusTotal)", state: "skipped", detail: "" };
  if (!input.vtKey) {
    return { ...base, detail: "No VirusTotal key is configured, so this hash was not checked against a malware database." };
  }
  const fetcher = input.fetcher ?? fetch;
  let res: Response;
  try {
    res = await fetcher(`https://www.virustotal.com/api/v3/files/${hash}`, {
      method: "GET",
      headers: { "x-apikey": input.vtKey, accept: "application/json" },
      signal: AbortSignal.timeout(input.timeoutMs ?? 8000),
      cache: "no-store",
    });
  } catch {
    return { ...base, detail: "VirusTotal did not answer, so the hash was not verified." };
  }
  if (res.status === 404) {
    return { ...base, detail: "VirusTotal has never seen this hash, which is not the same as clean." };
  }
  if (res.status === 401 || res.status === 403) {
    return { ...base, detail: `VirusTotal rejected the API key (HTTP ${res.status}).` };
  }
  if (res.status === 429) {
    return { ...base, detail: "VirusTotal is rate limiting requests right now." };
  }
  if (!res.ok) {
    return { ...base, detail: `VirusTotal lookup failed (HTTP ${res.status}).` };
  }
  let body: VirusTotalStats;
  try {
    body = (await res.json()) as VirusTotalStats;
  } catch {
    return { ...base, detail: "VirusTotal returned something unreadable." };
  }
  const stats = body.data?.attributes?.last_analysis_stats ?? {};
  const malicious = Number(stats.malicious ?? 0);
  const total = Object.values(stats).reduce((sum, n) => sum + Number(n ?? 0), 0);
  if (malicious > 0) {
    return { id: "reputation", label: "Hash reputation (VirusTotal)", state: "fail", detail: `${malicious} of ${total} engines flagged this exact file hash.` };
  }
  if (total === 0) {
    return { ...base, detail: "VirusTotal had no scan results for this hash." };
  }
  return { id: "reputation", label: "Hash reputation (VirusTotal)", state: "pass", detail: `None of ${total} engines flagged this exact file hash.` };
}

export async function scanAttachment(input: {
  name: string;
  size: number;
  mime?: string;
  text?: string;
  vtKey?: string;
  fetcher?: typeof fetch;
  now?: number;
  timeoutMs?: number;
}): Promise<AttachmentScan> {
  const now = input.now ?? Date.now();
  const hash = await sha256Hex(input.text ?? "");
  const file = inspectFile({ name: input.name, size: input.size, mime: input.mime, text: input.text });

  const nameCheck: AttachmentCheck = {
    id: "name",
    label: "File type and name",
    state: file.danger === "dangerous" ? "fail" : "pass",
    detail: file.reasons.length ? file.reasons.join("; ") : `No name or type trick found (.${input.name.split(".").pop() ?? "unknown"}).`,
  };
  const signature: AttachmentCheck = eicarPresent(input.text)
    ? { id: "signature", label: "Malware signature", state: "fail", detail: "Matches the EICAR antivirus test signature." }
    : { id: "signature", label: "Malware signature", state: "pass", detail: "No known test signature in the readable content." };
  const malformed: AttachmentCheck =
    file.structure && !file.structure.valid
      ? { id: "structure", label: "File structure", state: "fail", detail: file.structure.detail }
      : { id: "structure", label: "File structure", state: "pass", detail: file.structure?.detail ?? "No readable structure to test." };

  const rep = await reputation(hash, input);
  const checks = [nameCheck, signature, malformed, rep];
  const failures = checks.filter((c) => c.state === "fail");
  const skipped = checks.filter((c) => c.state === "skipped");
  const caution = file.danger === "caution" && failures.length === 0;

  if (failures.length > 0) {
    return {
      name: input.name,
      size: input.size,
      hash,
      verdict: "flagged",
      quarantined: true,
      checks,
      reason: `Flagged: ${failures.map((f) => f.detail.replace(/\.$/, "")).join("; ")}. It was not opened.`,
      scannedAt: now,
    };
  }
  const note = skipped.length ? ` Not every check ran: ${skipped.map((s) => s.detail).join(" ")}` : "";
  return {
    name: input.name,
    size: input.size,
    hash,
    verdict: "safe",
    quarantined: false,
    checks,
    reason: `Safe: ${caution ? `no dangerous pattern found, but it carries ${file.pii.join(", ")}.` : "no dangerous pattern or bad hash found."}${note}`,
    scannedAt: now,
  };
}
