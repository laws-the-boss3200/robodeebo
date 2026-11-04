// Signed OAuth state. A "mail" state binds the callback to the signed-in
// account that started the flow, so a leaked redirect URL cannot attach an
// attacker's mailbox. A "login" state carries no user: the callback creates or
// finds the account from the Google identity instead.

const SECRET = () => process.env.MESH_SHARED_SECRET ?? "robodeebo-local-development-secret";

function b64url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function hmac(payload: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(SECRET()), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  return b64url(new Uint8Array(sig));
}

export const STATE_TTL_MS = 10 * 60_000;

export type OAuthIntent = "mail" | "login";

interface StatePayload {
  userId?: string;
  intent?: OAuthIntent;
  exp: number;
  nonce: string;
}

async function sign(payload: StatePayload): Promise<string> {
  const encoded = b64url(new TextEncoder().encode(JSON.stringify(payload)));
  return `${encoded}.${await hmac(encoded)}`;
}

/** Verify signature and expiry. Anything else is treated as absent. */
async function verified(state: string | undefined, now: number): Promise<StatePayload | null> {
  if (!state) return null;
  const [payload, signature] = state.split(".");
  if (!payload || !signature) return null;
  const expected = await hmac(payload);
  // Constant-time comparison of the two base64url signatures.
  let diff = expected.length ^ signature.length;
  for (let i = 0; i < Math.max(expected.length, signature.length); i++) diff |= (expected.charCodeAt(i) || 0) ^ (signature.charCodeAt(i) || 0);
  if (diff !== 0) return null;
  try {
    const decoded = JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/"))) as StatePayload;
    if (typeof decoded.exp !== "number" || decoded.exp < now) return null;
    if (decoded.intent === "login") return decoded;
    if (typeof decoded.userId !== "string") return null;
    return decoded;
  } catch {
    return null;
  }
}

export async function signState(userId: string, now = Date.now()): Promise<string> {
  return sign({ userId, intent: "mail", exp: now + STATE_TTL_MS, nonce: crypto.randomUUID() });
}

export async function signLoginState(now = Date.now()): Promise<string> {
  return sign({ intent: "login", exp: now + STATE_TTL_MS, nonce: crypto.randomUUID() });
}

/** Full state: intent plus the bound user id when the flow was started signed in. */
export async function verifyStateFull(state: string | undefined, now = Date.now()): Promise<{ userId?: string; intent: OAuthIntent } | null> {
  const payload = await verified(state, now);
  if (!payload) return null;
  if (payload.intent === "login") return { intent: "login" };
  return { userId: payload.userId, intent: "mail" };
}

/** User id for a mail state, or null for login states and bad states. */
export async function verifyState(state: string | undefined, now = Date.now()): Promise<string | null> {
  const full = await verifyStateFull(state, now);
  if (!full || full.intent !== "mail" || typeof full.userId !== "string") return null;
  return full.userId;
}
