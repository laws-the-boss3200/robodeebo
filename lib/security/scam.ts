// Scam message check. Deterministic rules over pasted text, returning the same
// safe/flagged style as link verdicts, with a one-line reason.

export interface ScamSignal {
  id: string;
  label: string;
  weight: number;
}

export interface ScamVerdict {
  verdict: "safe" | "flagged";
  reason: string;
  signals: ScamSignal[];
  checkedAt: number;
}

interface Rule {
  id: string;
  label: string;
  weight: number;
  pattern: RegExp;
}

const RULES: Rule[] = [
  { id: "gift-card", label: "asks for gift-card payment", weight: 3, pattern: /\b(gift ?cards?|itunes cards?|google play cards?|steam cards?|amazon cards?)\b/i },
  { id: "credentials", label: "asks you to verify a password, PIN or one-time code", weight: 3, pattern: /\b(verify your (account|password|identity)|confirm your (password|pin|details|identity)|one[- ]time (code|password|passcode)|click (here|this link|below) to (verify|confirm|unlock|restore))\b/i },
  { id: "urgency", label: "creates urgency or a deadline", weight: 2, pattern: /\b(act now|immediately|within (24|48) hours|final (notice|warning)|urgent|last chance|expires (today|tomorrow)|right away)\b/i },
  { id: "crypto", label: "asks for cryptocurrency", weight: 2, pattern: /\b(bitcoin|btc|ethereum|usdt|crypto ?(wallet|currency)|binance)\b/i },
  { id: "transfer", label: "asks for a wire, transfer or cash-app payment", weight: 2, pattern: /\b(wire transfer|western union|moneygram|zelle|cash ?app|venmo|bank transfer)\b/i },
  { id: "impersonation", label: "claims to be a bank, tax office or big-brand support", weight: 2, pattern: /\b(irs|internal revenue|social security administration|medicare|hmrc|your bank|microsoft support|apple support|amazon security|paypal security|geek squad)\b/i },
  { id: "threat", label: "threatens legal action, arrest or account closure", weight: 2, pattern: /\b(legal action|law ?suit|arrest|warrant|police|account will be (closed|suspended)|permanently (locked|disabled|suspended))\b/i },
  { id: "prize", label: "claims a prize or winnings", weight: 2, pattern: /\b(you('ve| have) won|lottery|claim your (prize|reward)|selected as a winner|congratulations,? you)\b/i },
  { id: "secrecy", label: "asks for secrecy", weight: 2, pattern: /\b(keep this (confidential|between us|quiet)|do not tell|don'?t tell anyone)\b/i },
  { id: "investment", label: "promises guaranteed or risk-free returns", weight: 3, pattern: /\b(guaranteed (profit|return|income)|double your (money|investment)|risk[- ]free (investment|profit)|passive income guaranteed)\b/i },
  { id: "ip-link", label: "links to a bare IP address", weight: 2, pattern: /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i },
  { id: "short-link", label: "hides its destination behind a short link", weight: 1, pattern: /\b(bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|ow\.ly|rb\.gy|rebrand\.ly)\b/i },
  { id: "risky-tld", label: "uses a domain ending often used for abuse", weight: 1, pattern: /https?:\/\/[^\s/]+\.(top|xyz|ru|cn|tk|gq|cf|ml|zip|mov)\b/i },
  { id: "plain-http", label: "sends you to an unencrypted http:// page", weight: 1, pattern: /http:\/\/[^\s]/i },
  { id: "delivery-fee", label: "asks for a fee to release a parcel", weight: 1, pattern: /\b(parcel|package|delivery|shipment)\b[^.]{0,60}\b(fee|failed|held|customs|redelivery)\b/i },
  { id: "callback", label: "asks you to call a number or reply with a code", weight: 1, pattern: /\b(call (this|our|the) (number|line)|reply with (your )?(pin|password|code)|text (us )?(your )?(pin|code))\b/i },
];

const THRESHOLD = 3;

export function checkScam(text: string, now: number = Date.now()): ScamVerdict {
  const body = text.slice(0, 5000);
  const signals: ScamSignal[] = [];
  for (const rule of RULES) {
    if (rule.pattern.test(body)) signals.push({ id: rule.id, label: rule.label, weight: rule.weight });
  }
  const score = signals.reduce((sum, s) => sum + s.weight, 0);
  const flagged = signals.some((s) => s.weight >= 3) || score >= THRESHOLD;

  if (!flagged) {
    return {
      verdict: "safe",
      reason: signals.length
        ? `Safe: only minor signals (${signals.map((s) => s.label).join(", ")}); nothing here matches a known scam pattern. Verify any payment request another way.`
        : "Safe: nothing in this message matches a known scam pattern. That is not a guarantee — verify any payment or code request another way.",
      signals,
      checkedAt: now,
    };
  }
  const top = [...signals].sort((a, b) => b.weight - a.weight).slice(0, 2);
  return {
    verdict: "flagged",
    reason: `Flagged: this message ${top.map((s) => s.label).join(" and ")}. Do not reply, pay, or enter any code.`,
    signals,
    checkedAt: now,
  };
}
