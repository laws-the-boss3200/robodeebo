// Password strength and Have I Been Pwned Pwned Passwords helpers. All of the
// hashing here runs in the browser (Web Crypto). Only the first 5 hex
// characters of the SHA-1 hash are ever sent to the server; the password itself
// is never sent, stored or logged.

export interface StrengthCheck {
  id: string;
  label: string;
  pass: boolean;
}

export interface PasswordStrength {
  /** 0 (very weak) to 4 (very strong). */
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  checks: StrengthCheck[];
  suggestions: string[];
}

const COMMON = new Set([
  "password", "password1", "password123", "123456", "12345678", "123456789", "qwerty", "qwerty123",
  "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon", "football", "abc123", "111111",
  "000000", "654321", "sunshine", "princess", "login", "passw0rd", "p@ssword", "qwertyuiop",
]);

function hasRun(value: string): boolean {
  let run = 1;
  for (let i = 1; i < value.length; i++) {
    if (value[i] === value[i - 1]) {
      run++;
      if (run >= 4) return true;
    } else {
      run = 1;
    }
  }
  return false;
}

/** Estimate password strength. Pure and deterministic. */
export function passwordStrength(password: string): PasswordStrength {
  const value = typeof password === "string" ? password : "";
  const lower = /[a-z]/.test(value);
  const upper = /[A-Z]/.test(value);
  const digit = /\d/.test(value);
  const symbol = /[^A-Za-z0-9]/.test(value);
  const classes = [lower, upper, digit, symbol].filter(Boolean).length;
  const repeated = hasRun(value);
  const common = COMMON.has(value.toLowerCase());

  const checks: StrengthCheck[] = [
    { id: "length", label: "At least 12 characters", pass: value.length >= 12 },
    { id: "case", label: "Upper and lower case letters", pass: lower && upper },
    { id: "digit", label: "At least one number", pass: digit },
    { id: "symbol", label: "At least one symbol", pass: symbol },
    { id: "common", label: "Not a common password", pass: value.length > 0 && !common },
    { id: "repeat", label: "No four repeated characters in a row", pass: value.length > 0 && !repeated },
  ];

  let score = 0;
  if (value.length >= 8) score++;
  if (value.length >= 12) score++;
  if (value.length >= 16) score++;
  if (classes >= 3 && value.length >= 8) score++;
  if (common || repeated || value.length < 8) score = Math.min(score, 1);
  if (!value) score = 0;
  const bounded = Math.max(0, Math.min(4, score)) as 0 | 1 | 2 | 3 | 4;
  const labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"] as const;

  const suggestions: string[] = [];
  if (!value) suggestions.push("Type a password to check its strength.");
  else {
    if (value.length < 12) suggestions.push("Make it longer: 12 characters or more.");
    if (classes < 3) suggestions.push("Mix upper case, lower case, numbers and symbols.");
    if (common) suggestions.push("This is a common password. Pick something nobody would guess.");
    if (repeated) suggestions.push("Avoid repeating the same character four or more times.");
    if (value.length >= 12 && classes >= 3 && !common && !repeated) suggestions.push("Good length and variety. Check it for leaks below.");
  }

  return { score: bounded, label: labels[bounded]!, checks, suggestions };
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

/** SHA-1 hex digest, uppercase. Web Crypto is available in browsers and Node 20+. */
export async function sha1Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return toHex(new Uint8Array(digest));
}

/** The only part of the hash that ever leaves the browser: the first 5 hex characters. */
export function pwnedPrefix(sha1: string): string {
  return sha1.slice(0, 5).toUpperCase();
}

/** The remaining 35 hex characters, matched locally against the range response. */
export function pwnedSuffix(sha1: string): string {
  return sha1.slice(5).toUpperCase();
}

export const PWNED_PREFIX_RE = /^[0-9A-F]{5}$/;

/** Validate and normalize a 5-character hex prefix from a query string. */
export function normalizePwnedPrefix(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const prefix = input.trim().toUpperCase();
  return PWNED_PREFIX_RE.test(prefix) ? prefix : null;
}

/**
 * Parse a Pwned Passwords range response into suffix -> breach count.
 * Entries with count 0 are padding and are ignored.
 */
export function parsePwnedRange(body: string): Map<string, number> {
  const out = new Map<string, number>();
  if (typeof body !== "string") return out;
  for (const line of body.split(/\r?\n/)) {
    const [rawSuffix, rawCount] = line.trim().split(":");
    if (!rawSuffix || rawCount === undefined) continue;
    const suffix = rawSuffix.trim().toUpperCase();
    const count = Number(rawCount);
    if (!/^[0-9A-F]{35}$/.test(suffix) || !Number.isFinite(count) || count <= 0) continue;
    out.set(suffix, Math.floor(count));
  }
  return out;
}

/** How many times this password appears in known breaches (0 = not found). */
export function matchPwnedRange(sha1: string, body: string): number {
  if (!/^[0-9A-F]{40}$/.test(sha1.toUpperCase())) return 0;
  return parsePwnedRange(body).get(pwnedSuffix(sha1)) ?? 0;
}
