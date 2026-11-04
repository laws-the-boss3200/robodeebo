// The pipeline: phishing pretexts, sender authentication, and link reputation,
// combined into one verdict. Anything that cannot be verified is quarantined.

import { detectPhishing } from "./phishing";
import { checkUrl, type ReputationDeps } from "./reputation";
import { checkSender, senderVerified, type SenderDeps } from "./sender";
import { domainOf, followRedirects, hostOf, isDoctypeUrl, stripTracking, unwindUrl, type HeadFetcher } from "./urls";
import type { IncomingMessage, LinkFinding, ScanResult } from "./types";

export const MAX_LINKS_SCANNED = 5;

export interface ScanDeps {
  reputation?: ReputationDeps;
  sender?: Omit<SenderDeps, "history"> & { historyFor?: (domain: string) => SenderDeps["history"] };
  /** Injected redirect fetcher (HEAD); production supplies a timeout wrapper. */
  head?: HeadFetcher;
  now?: number;
}

function finding(original: string, finalUrl: string, verdict: LinkFinding["verdict"], reason: string, sources: string[], hops: number): LinkFinding {
  return { original: original.slice(0, 2048), finalUrl: finalUrl.slice(0, 2048), verdict, reason: reason.slice(0, 300), sources, hops };
}

/** Resolve one link and issue exactly one of safe / flagged / unverified. */
export async function scanLink(raw: string, deps: ScanDeps = {}): Promise<LinkFinding> {
  const unwound = unwindUrl(raw);
  if (!unwound.url) return finding(raw, "", "flagged", "empty or unparseable link", [], 0);
  if (unwound.blocked) {
    return finding(raw, unwound.url, "flagged", unwound.reason ?? "unsafe link scheme", [], 0);
  }

  const start = stripTracking(unwound.url);
  let finalUrl = start;
  let hops = 0;
  if (deps.head) {
    const followed = await followRedirects(start, deps.head);
    finalUrl = followed.finalUrl;
    hops = followed.hops;
    if (followed.loop) return finding(raw, finalUrl, "flagged", "redirect loop", [], hops);
    if (followed.error) return finding(raw, finalUrl, "unverified", followed.error, [], hops);
  }

  // Redirect targets get the same treatment as the original input.
  const resolved = unwindUrl(finalUrl);
  if (resolved.blocked) return finding(raw, resolved.url, "flagged", resolved.reason ?? "unsafe redirect target", [], hops);
  finalUrl = resolved.url;

  if (unwound.punycode || resolved.punycode) {
    return finding(raw, finalUrl, "flagged", "internationalised domain that may imitate another", ["hostname check"], hops);
  }

  const report = await checkUrl(finalUrl, deps.reputation ?? {});
  const sources = report.sources.map((s) => s.source);
  return finding(raw, finalUrl, report.verdict, report.reason, sources, hops);
}

/**
 * Scan a message before it is stored or rendered. Never throws: a failure to
 * verify is a quarantine, not an exception that would let the message through.
 */
export async function scanMessage(message: IncomingMessage, deps: ScanDeps = {}): Promise<ScanResult> {
  const now = deps.now ?? Date.now();
  const reasons: string[] = [];

  const tactics = detectPhishing(message.subject, message.text);
  for (const tactic of tactics) reasons.push(`${tactic.label}: ${tactic.evidence}`);

  const fromDomain = domainOf(`https://${(message.from.address.split("@")[1] ?? "").toLowerCase()}`) ?? "";
  let sender;
  try {
    // History lookup is part of verification: if the store is unreachable the
    // message is not verified, so it must be held rather than waved through.
    const history = deps.sender?.historyFor?.(fromDomain);
    sender = await checkSender(message.from, message.headers, { ...deps.sender, history, now });
  } catch (e) {
    sender = {
      spf: "unknown" as const,
      dkim: "unknown" as const,
      dmarc: "unknown" as const,
      aligned: false,
      displayNameSpoof: false,
      newDomain: false,
      knownSender: false,
      reasons: [`sender verification failed: ${e instanceof Error ? e.message : String(e)}`],
    };
  }
  for (const reason of sender.reasons) reasons.push(reason);

  const links: LinkFinding[] = [];
  const seen = new Set<string>();
  // Doctype declarations and DTD/xmlns URLs are not clickable links: never judged.
  const candidates = message.links.filter((link) => !isDoctypeUrl(link)).slice(0, MAX_LINKS_SCANNED);
  for (const raw of candidates) {
    const key = raw.trim();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    links.push(await scanLink(key, deps));
  }
  for (const link of links) {
    if (link.verdict === "flagged") reasons.push(`link flagged (${link.reason})`);
    else if (!link.verdict || link.verdict === "unverified") reasons.push(`link not verifiable (${link.reason})`);
  }

  const badSender = sender.dmarc === "fail" || sender.dkim === "fail" || sender.spf === "fail" || sender.displayNameSpoof;
  const conflictingLink = links.some((l) => l.verdict === "unverified");
  const anyFlaggedLink = links.some((l) => l.verdict === "flagged");
  const verified = senderVerified(sender) && !conflictingLink && !anyFlaggedLink && tactics.length === 0;

  // Fail closed: a message that was not fully verified is held, not delivered.
  const quarantined = !verified || badSender;
  const verdict = quarantined ? "flagged" : "cleared";

  if (hostOf(`https://${fromDomain}`) === null) reasons.push("sender domain could not be parsed");

  return { verdict, quarantined, tactics, links, sender, reasons: [...new Set(reasons)].slice(0, 40) };
}

/** The two labels the inbox shows, in the words the product promises. */
export function linkLabel(link: LinkFinding): "Cleared at the door" | "Not getting in" {
  return link.verdict === "safe" ? "Cleared at the door" : "Not getting in";
}

export function messageLabel(verdict: ScanResult["verdict"]): "Cleared at the door" | "Not getting in" {
  return verdict === "cleared" ? "Cleared at the door" : "Not getting in";
}
