// Signed OAuth state. The state binds the callback to the account that started
// the flow, so a leaked redirect URL cannot attach an attacker's mailbox.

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

export async function signState(userId: string, now = Date.now()): Promise<string> {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ userId, exp: now + STATE_TTL_MS, nonce: crypto.randomUUID() })));
  return `${payload}.${await hmac(payload)}`;
}

export async function verifyState(state: string | undefined, now = Date.now()): Promise<string | null> {
  if (!state) return null;
  const [payload, signature] = state.split(".");
  if (!payload || !signature) return null;
  const expected = await hmac(payload);
  // Constant-time comparison of the two base64url signatures.
  let diff = expected.length ^ signature.length;
  for (let i = 0; i < Math.max(expected.length, signature.length); i++) diff |= (expected.charCodeAt(i) || 0) ^ (signature.charCodeAt(i) || 0);
  if (diff !== 0) return null;
  try {
    const decoded = JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/"))) as { userId?: string; exp?: number };
    if (typeof decoded.userId !== "string" || typeof decoded.exp !== "number" || decoded.exp < now) return null;
    return decoded.userId;
  } catch {
    return null;
  }
}
