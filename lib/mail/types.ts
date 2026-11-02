// Shared shapes for the mail-scanning pipeline. Pure TypeScript: no Node, no
// browser, no platform APIs, so the same code runs in Next.js routes, Convex
// functions and the test suite.

/** What the inbox shows. Two labels, never a score. */
export type MessageVerdict = "cleared" | "flagged";
export type LinkVerdict = "safe" | "flagged";
/** Authentication item outcome as reported by the receiving mail server. */
export type AuthOutcome = "pass" | "fail" | "none" | "unknown";

export interface Tactic {
  id: string;
  /** Human-readable name of the manipulation technique, shown beside the message. */
  label: string;
  /** Short excerpt that triggered it. Already bounded. */
  evidence: string;
}

export interface LinkFinding {
  /** The link exactly as it appeared in the message. */
  original: string;
  /** Where the link actually ends up after unwinding and redirects. */
  finalUrl: string;
  verdict: LinkVerdict | "unverified";
  /** Plain-language reason, e.g. "Google Safe Browsing: threat match". */
  reason: string;
  sources: string[];
  hops: number;
}

export interface SenderCheck {
  spf: AuthOutcome;
  dkim: AuthOutcome;
  dmarc: AuthOutcome;
  /** DKIM signing domain aligns with the From domain. */
  aligned: boolean;
  /** Display name claims a brand (or a person) it does not belong to. */
  displayNameSpoof: boolean;
  /** Domain registered recently enough that history cannot exist yet. */
  newDomain: boolean;
  /** Domain has emailed this mailbox before. */
  knownSender: boolean;
  reasons: string[];
}

/** The *only* mail data that is persisted: envelope metadata and a short snippet. */
export interface StoredMessage {
  id: string;
  fromName: string;
  fromAddress: string;
  fromDomain: string;
  replyTo: string | null;
  subject: string;
  snippet: string;
  receivedAt: number;
  linkCount: number;
  verdict: MessageVerdict;
  quarantined: boolean;
  tactics: Tactic[];
  sender: SenderCheck;
  links: LinkFinding[];
  reasons: string[];
  scannedAt: number;
}

/** A message as delivered by the provider, before minimisation. */
export interface IncomingMessage {
  id: string;
  from: { name: string; address: string };
  replyTo?: string | null;
  subject: string;
  /** Plain-text body (HTML is stripped upstream). Never stored. */
  text: string;
  receivedAt: number;
  /** Raw authentication headers, lowercased keys. */
  headers: Record<string, string>;
  links: string[];
}

export interface ScanResult {
  verdict: MessageVerdict;
  quarantined: boolean;
  tactics: Tactic[];
  links: LinkFinding[];
  sender: SenderCheck;
  reasons: string[];
}
