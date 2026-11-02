// Sender authentication. Reads SPF/DKIM/DMARC results the receiving server
// recorded, checks alignment with the From domain, compares the sender against
// the mailbox's own history, and catches brand display names on foreign domains.

import type { AuthOutcome, SenderCheck } from "./types";

const AUTH_MECHANISMS = ["spf", "dkim", "dmarc"] as const;

/** Brands and roles that a display name must not borrow from another domain. */
const BRANDS: Record<string, string[]> = {
  "paypal.com": ["paypal"],
  "microsoft.com": ["microsoft", "office 365", "outlook", "ms teams"],
  "google.com": ["google", "gmail", "google workspace"],
  "apple.com": ["apple", "icloud"],
  "amazon.com": ["amazon", "aws"],
  "docusign.com": ["docusign"],
  "dropbox.com": ["dropbox"],
  "adobe.com": ["adobe"],
  "stripe.com": ["stripe"],
  "coinbase.com": ["coinbase"],
  "chase.com": ["chase"],
  "bankofamerica.com": ["bank of america"],
  "wellsfargo.com": ["wells fargo"],
};

/** Detect a recorded result for one mechanism in Authentication-Results. */
function outcomeFromAuthResults(authResults: string, mechanism: (typeof AUTH_MECHANISMS)[number]): AuthOutcome {
  const re = new RegExp(`\\b${mechanism}\\s*=\\s*([a-z]+)`, "i");
  const m = re.exec(authResults);
  if (!m) return "unknown";
  const value = m[1]!.toLowerCase();
  if (value === "pass") return "pass";
  if (["fail", "softfail", "hardfail", "permerror", "temperror", "quarantine", "reject"].includes(value)) return "fail";
  if (value === "none") return "none";
  return "unknown";
}

function dkimDomain(authResults: string, dkimSignature: string, fromDomain: string): string | null {
  const m = /dkim\s*=\s*pass[^;]*?header\.d\s*=\s*([a-z0-9.-]+)/i.exec(authResults);
  if (m) return m[1]!.toLowerCase();
  const sig = /\bd\s*=\s*([a-z0-9.-]+)/i.exec(dkimSignature);
  if (sig) return sig[1]!.toLowerCase();
  return null;
}

function dmarcFromDomain(authResults: string): string | null {
  const m = /dmarc\s*=\s*[a-z]+[^;]*?header\.from\s*=\s*([a-z0-9.-]+)/i.exec(authResults);
  return m ? m[1]!.toLowerCase() : null;
}

/** Same organisation: email.example.com aligns with example.com. */
export function domainsAlign(a: string | null, b: string | null): boolean {
  if (!a || !b) return false;
  const norm = (d: string) => d.toLowerCase().replace(/^\./, "");
  const one = norm(a);
  const two = norm(b);
  return one === two || one.endsWith(`.${two}`) || two.endsWith(`.${one}`);
}

/** Display name impersonation: brand names on unrelated domains, or fake addresses. */
export function detectDisplayNameSpoof(fromName: string, fromAddress: string, fromDomain: string): boolean {
  const name = fromName.trim().toLowerCase();
  if (!name) return false;

  for (const [domain, brandNames] of Object.entries(BRANDS)) {
    if (!brandNames.some((brand) => name.includes(brand))) continue;
    if (domainsAlign(fromDomain, domain)) continue;
    return true;
  }

  // "PayPal <billing@paypal-secure.example>" style: address-looking display name
  // that does not match the real From address.
  if (/@/.test(name) && name !== fromAddress.toLowerCase()) return true;

  return false;
}

export interface SenderHistory {
  /** Times this domain has emailed this mailbox. */
  seen: number;
  firstSeenAt: number | null;
}

export interface SenderDeps {
  /** Days since the sending domain was registered, or null when unknown. */
  domainAgeDays?: (domain: string) => Promise<number | null>;
  history?: SenderHistory;
  now?: number;
}

export const NEW_DOMAIN_DAYS = 30;

function lower(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) out[k.toLowerCase()] = v;
  return out;
}

/** Parse a From header into name + address, tolerant of malformed input. */
export function parseAddress(raw: string): { name: string; address: string } {
  const trimmed = (raw ?? "").trim();
  const angle = /^(.*?)<([^>]+)>\s*$/.exec(trimmed);
  if (angle) return { name: angle[1]!.trim().replace(/^"([\s\S]*)"$/, "$1").trim(), address: angle[2]!.trim().toLowerCase() };
  const bare = /([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})/i.exec(trimmed);
  return { name: "", address: bare ? bare[1]!.toLowerCase() : trimmed.toLowerCase() };
}

export function domainFromAddress(address: string): string {
  const at = address.lastIndexOf("@");
  return at === -1 ? "" : address.slice(at + 1).toLowerCase();
}

/**
 * Evaluate the sender. SPF/DKIM/DMARC come from what the receiving server
 * recorded; nothing here trusts the sending side's claims.
 */
export async function checkSender(
  from: { name: string; address: string },
  rawHeaders: Record<string, string>,
  deps: SenderDeps = {},
): Promise<SenderCheck> {
  const headers = lower(rawHeaders);
  const authResults = headers["authentication-results"] ?? "";
  const receivedSpf = headers["received-spf"] ?? "";
  const dkimSignature = headers["dkim-signature"] ?? "";
  const fromDomain = domainFromAddress(from.address);

  let spf = outcomeFromAuthResults(authResults, "spf");
  if (spf === "unknown" && receivedSpf) spf = /\bpass\b/i.test(receivedSpf) ? "pass" : "fail";

  const signedDomain = dkimDomain(authResults, dkimSignature, fromDomain);
  // A signature header is a claim, not a result: only the receiving server's
  // recorded verdict counts as pass.
  const dkim = outcomeFromAuthResults(authResults, "dkim");
  const aligned = domainsAlign(signedDomain, fromDomain);

  const dmarcHeader = outcomeFromAuthResults(authResults, "dmarc");
  const policyFrom = dmarcFromDomain(authResults);
  let dmarc: AuthOutcome = dmarcHeader;
  if (dmarc === "unknown" && policyFrom) dmarc = domainsAlign(policyFrom, fromDomain) ? "pass" : "fail";

  const displayNameSpoof = detectDisplayNameSpoof(from.name, from.address, fromDomain);

  let ageDays: number | null = null;
  if (deps.domainAgeDays) {
    try {
      ageDays = await deps.domainAgeDays(fromDomain);
    } catch {
      ageDays = null;
    }
  }
  const firstSeenAt = deps.history?.firstSeenAt ?? null;
  const seen = deps.history?.seen ?? 0;
  const now = deps.now ?? Date.now();
  // A domain is "new" when the registry says it is young, or when it is young
  // relative to this mailbox's own history (first sighting within 30 days).
  const newDomain = ageDays !== null ? ageDays < NEW_DOMAIN_DAYS : firstSeenAt !== null && seen <= 1 && now - firstSeenAt < NEW_DOMAIN_DAYS * 86_400_000;
  const knownSender = seen > 0;

  const reasons: string[] = [];
  if (spf === "fail") reasons.push("SPF failed");
  if (dkim === "fail") reasons.push("DKIM failed");
  if (dkim === "pass" && !aligned) reasons.push("DKIM domain does not match the From domain");
  if (dmarc === "fail") reasons.push("DMARC failed");
  if (spf === "unknown" || dkim === "unknown" || dmarc === "unknown") reasons.push("authentication results incomplete");
  if (displayNameSpoof) reasons.push("display name impersonates a brand or person it does not belong to");
  if (newDomain) reasons.push("sending domain is newly registered");
  if (!knownSender) reasons.push("no prior mail from this domain");

  return { spf, dkim, dmarc, aligned, displayNameSpoof, newDomain, knownSender, reasons };
}

/** True when the sender passed every check the pipeline can make. */
export function senderVerified(check: SenderCheck): boolean {
  return (
    check.dmarc === "pass" &&
    check.aligned &&
    !check.displayNameSpoof &&
    !check.newDomain &&
    check.reasons.length === 0
  );
}

/** Short human label for the dashboard. */
export function describeSender(check: SenderCheck): string {
  return `SPF ${check.spf} · DKIM ${check.dkim} · DMARC ${check.dmarc}`;
}
