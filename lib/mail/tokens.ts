// Server-side token box. Gmail refresh/access tokens are sealed with AES-GCM
// before they reach the database, using a key derived from the mesh secret, so a
// dump of the tables cannot be turned into mailbox access.

const SECRET = () => process.env.MESH_SHARED_SECRET ?? "robodeebo-local-development-secret";

function b64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function unb64(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function key(): Promise<CryptoKey> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(SECRET()));
  return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/** Seal a token as iv.ciphertext (both base64url). Empty input stays empty. */
export async function sealToken(plain: string): Promise<string> {
  if (!plain) return "";
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource }, await key(), new TextEncoder().encode(plain));
  return `${b64(iv)}.${b64(new Uint8Array(cipher))}`;
}

export async function openToken(sealed: string): Promise<string> {
  if (!sealed) return "";
  const [ivPart, dataPart] = sealed.split(".");
  if (!ivPart || !dataPart) return "";
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(ivPart) as BufferSource }, await key(), unb64(dataPart) as BufferSource);
    return new TextDecoder().decode(plain);
  } catch {
    return "";
  }
}
