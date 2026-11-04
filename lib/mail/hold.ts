// Why a message was held, in plain language. Short enough to sit on a card and
// specific enough that the reader knows what to do about it.

export interface HoldLike {
  sender?: { spf?: string; dkim?: string; dmarc?: string; displayNameSpoof?: boolean; newDomain?: boolean } | null;
  tactics?: { label?: string }[];
  links?: { verdict?: string }[];
  reasons?: string[];
}

/** Tactic families, in the words the inbox already uses. */
const TACTIC_TEXT: Record<string, string> = {
  Urgency: "The wording uses urgency to rush you.",
  "Authority appeal": "It leans on an official-sounding authority.",
  "Credential harvesting": "It asks you to confirm account credentials.",
};

/** One sentence naming the actual reason the message did not get in. */
export function holdReason(message: HoldLike): string {
  const sender = message.sender;
  if (sender?.displayNameSpoof) return "The sender name imitates a brand it does not own.";
  if (sender?.dmarc === "fail") return "The sending domain failed authentication (DMARC).";
  if (sender?.spf === "fail") return "The sending server failed authentication (SPF).";
  if (sender?.dkim === "fail") return "The message signature failed verification (DKIM).";

  const label = message.tactics?.find((t) => t.label)?.label;
  if (label) return TACTIC_TEXT[label] ?? `It uses ${label.toLowerCase()} wording.`;

  if (message.links?.some((l) => l.verdict === "flagged")) return "A link in it points to a known-unsafe site.";
  if (message.links?.some((l) => l.verdict === "unverified")) return "A link in it could not be verified, so it was held.";
  if (sender?.newDomain) return "The sender domain is brand new, so its history cannot be checked.";

  const first = message.reasons?.find((r) => r && r.trim().length > 2)?.trim();
  if (first) return `${first.replace(/[.\s]+$/, "")}.`;
  return "It could not be verified, so it was held at the door.";
}
