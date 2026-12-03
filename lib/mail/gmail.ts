// Gmail connection. Read-only scope, PKCE, no client secret in the browser, and
// only the metadata the scanner needs. Every network call takes an injected
// fetch so the whole flow is testable without Google.

import type { IncomingMessage } from "./types";
import { isDoctypeUrl } from "./urls";

export const GMAIL_READONLY = "https://www.googleapis.com/auth/gmail.readonly";
/** Sign-in asks for identity only; Gmail read access is a separate, explicit step. */
export const LOGIN_SCOPES = ["openid", "email"];
export const GMAIL_SCOPES = [GMAIL_READONLY, "openid", "email"];
export const AUTHORIZE_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth";
export const TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
export const REVOKE_ENDPOINT = "https://oauth2.googleapis.com/revoke";
const API = "https://gmail.googleapis.com/gmail/v1/users/me";

export interface GmailConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

export const GMAIL_ENV_VARS = ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"] as const;

/** The config plus the names of the variables that are missing, for clear errors. */
export function gmailConfigStatus(source: Record<string, string | undefined> = process.env): { config: GmailConfig | null; missing: string[] } {
  const config = gmailConfig(source);
  return { config, missing: config ? [] : GMAIL_ENV_VARS.filter((name) => !source[name]) };
}

/** Configured when all three values are present. Without them, connect fails closed. */
export function gmailConfig(source: Record<string, string | undefined> = process.env): GmailConfig | null {
  const clientId = source.GOOGLE_CLIENT_ID;
  const clientSecret = source.GOOGLE_CLIENT_SECRET;
  const redirectUri = source.GOOGLE_REDIRECT_URI;
  if (!clientId || !clientSecret || !redirectUri) return null;
  return { clientId, clientSecret, redirectUri };
}

function b64url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** PKCE verifier (43-128 chars) and its S256 challenge. */
export async function createPkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, challenge: b64url(new Uint8Array(digest)) };
}

export interface AuthUrlOptions {
  state: string;
  codeChallenge: string;
  loginHint?: string;
  /** Defaults to the read-only Gmail scopes; sign-in passes LOGIN_SCOPES. */
  scopes?: string[];
  /** "online" omits access_type, which is what a login-only consent needs. */
  accessType?: "offline" | "online";
  /** false omits the prompt parameter entirely (no forced consent screen). */
  prompt?: "consent" | "select_account" | false;
  includeGrantedScopes?: boolean;
}

export function buildAuthUrl(config: GmailConfig, params: AuthUrlOptions): string {
  const scopes = params.scopes ?? GMAIL_SCOPES;
  const prompt = params.prompt ?? "consent";
  const accessType = params.accessType ?? (scopes.includes(GMAIL_READONLY) ? "offline" : "online");
  const includeGranted = params.includeGrantedScopes ?? scopes.includes(GMAIL_READONLY);
  const url = new URL(AUTHORIZE_ENDPOINT);
  url.searchParams.set("client_id", config.clientId);
  url.searchParams.set("redirect_uri", config.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", scopes.join(" "));
  if (accessType === "offline") url.searchParams.set("access_type", "offline");
  if (prompt) url.searchParams.set("prompt", prompt);
  if (includeGranted) url.searchParams.set("include_granted_scopes", "true");
  url.searchParams.set("state", params.state);
  url.searchParams.set("code_challenge", params.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (params.loginHint) url.searchParams.set("login_hint", params.loginHint);
  return url.toString();
}

export interface TokenSet {
  accessToken: string;
  refreshToken: string | null;
  expiresAt: number;
  scope: string;
  email: string;
}

/** Read the email claim from an ID token. The token came from Google's token endpoint over TLS. */
export function emailFromIdToken(idToken: string | undefined, expectedClientId: string): string | null {
  if (!idToken) return null;
  const parts = idToken.split(".");
  if (parts.length !== 3) return null;
  try {
    const payload = JSON.parse(atob(parts[1]!.replace(/-/g, "+").replace(/_/g, "/"))) as { email?: string; aud?: string; exp?: number };
    if (payload.aud && payload.aud !== expectedClientId) return null;
    if (payload.exp && payload.exp * 1000 < Date.now()) return null;
    return typeof payload.email === "string" ? payload.email.toLowerCase() : null;
  } catch {
    return null;
  }
}

async function tokenRequest(body: Record<string, string>, fetchImpl: typeof fetch): Promise<Record<string, unknown>> {
  const res = await fetchImpl(TOKEN_ENDPOINT, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(body).toString(),
  });
  const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) throw new Error(`Google token endpoint: ${String(json.error ?? res.status)}`);
  return json;
}

export async function exchangeCode(config: GmailConfig, code: string, codeVerifier: string, fetchImpl: typeof fetch = fetch): Promise<TokenSet> {
  const json = await tokenRequest(
    {
      code,
      client_id: config.clientId,
      client_secret: config.clientSecret,
      redirect_uri: config.redirectUri,
      grant_type: "authorization_code",
      code_verifier: codeVerifier,
    },
    fetchImpl,
  );
  const accessToken = String(json.access_token ?? "");
  if (!accessToken) throw new Error("Google did not return an access token");
  return {
    accessToken,
    refreshToken: typeof json.refresh_token === "string" ? json.refresh_token : null,
    expiresAt: Date.now() + Number(json.expires_in ?? 3600) * 1000,
    // Trust only the scope Google reports. Defaulting to the Gmail scopes here
    // would make a login-only consent look like a mailbox connection.
    scope: String(json.scope ?? ""),
    email: emailFromIdToken(typeof json.id_token === "string" ? json.id_token : undefined, config.clientId) ?? "",
  };
}

export async function refreshAccessToken(config: GmailConfig, refreshToken: string, fetchImpl: typeof fetch = fetch): Promise<{ accessToken: string; expiresAt: number; scope: string }> {
  const json = await tokenRequest(
    { client_id: config.clientId, client_secret: config.clientSecret, refresh_token: refreshToken, grant_type: "refresh_token" },
    fetchImpl,
  );
  const accessToken = String(json.access_token ?? "");
  if (!accessToken) throw new Error("Google did not return an access token");
  return { accessToken, expiresAt: Date.now() + Number(json.expires_in ?? 3600) * 1000, scope: String(json.scope ?? "") };
}

export async function revokeToken(token: string, fetchImpl: typeof fetch = fetch): Promise<boolean> {
  try {
    const res = await fetchImpl(REVOKE_ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token }).toString(),
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function gmailGet(path: string, accessToken: string, fetchImpl: typeof fetch): Promise<Record<string, unknown>> {
  const res = await fetchImpl(`${API}${path}`, { headers: { authorization: `Bearer ${accessToken}` } });
  if (!res.ok) throw new Error(`Gmail API: HTTP ${res.status}`);
  return (await res.json()) as Record<string, unknown>;
}

/** Message ids newer than the last sync, newest first, inbox only. */
export async function listMessageIds(accessToken: string, opts: { maxResults?: number; fetchImpl?: typeof fetch } = {}): Promise<string[]> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const query = `in:inbox newer_than:2d`;
  const data = await gmailGet(`/messages?maxResults=${opts.maxResults ?? 10}&q=${encodeURIComponent(query)}`, accessToken, fetchImpl);
  const messages = Array.isArray(data.messages) ? (data.messages as { id?: string }[]) : [];
  return messages.map((m) => m.id).filter((id): id is string => typeof id === "string");
}

function header(headers: { name?: string; value?: string }[], name: string): string {
  const found = headers.find((h) => (h.name ?? "").toLowerCase() === name.toLowerCase());
  return found?.value ?? "";
}

function decodeBody(data: string | undefined): string {
  if (!data) return "";
  try {
    return Buffer.from(data.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
  } catch {
    return "";
  }
}

function collectBody(part: Record<string, unknown> | undefined, mime: string, out: string[]): void {
  if (!part) return;
  const parts = Array.isArray(part.parts) ? (part.parts as Record<string, unknown>[]) : [];
  const type = String(part.mimeType ?? "");
  if (type === mime) {
    const body = part.body as { data?: string } | undefined;
    const text = decodeBody(body?.data);
    if (text) out.push(text);
  }
  for (const child of parts) collectBody(child, mime, out);
}

const LINK_RE = /(?:href\s*=\s*["']([^"']+)["'])|(?:https?:\/\/[^\s<>"')]+)/gi;

/** Every candidate link in a message body, de-duplicated and bounded. */
export function extractLinks(text: string, html = ""): string[] {
  const out = new Set<string>();
  for (const source of [html, text]) {
    let match: RegExpExecArray | null;
    LINK_RE.lastIndex = 0;
    while ((match = LINK_RE.exec(source)) !== null) {
      const value = (match[1] ?? match[0]).trim();
      if (!value || value.startsWith("#") || value.startsWith("mailto:")) continue;
      // Doctype declarations and DTD/xmlns URLs in HTML mail are not links.
      if (isDoctypeUrl(value)) continue;
      out.add(value);
      if (out.size >= 25) return [...out];
    }
  }
  return [...out];
}

/** Turn a Gmail `format=full` payload into the shape the scanner consumes. */
export function parseGmailMessage(raw: Record<string, unknown>): IncomingMessage {
  const payload = (raw.payload ?? {}) as Record<string, unknown>;
  const rawHeaders = Array.isArray(payload.headers) ? (payload.headers as { name?: string; value?: string }[]) : [];
  const fromRaw = header(rawHeaders, "From");
  const angle = /<([^>]+)>/.exec(fromRaw);
  const address = (angle ? angle[1]! : fromRaw).trim().toLowerCase();
  const name = angle ? fromRaw.slice(0, fromRaw.indexOf("<")).trim().replace(/^"|"$/g, "") : "";
  const textParts: string[] = [];
  const htmlParts: string[] = [];
  collectBody(payload, "text/plain", textParts);
  collectBody(payload, "text/html", htmlParts);
  const snippet = String(raw.snippet ?? "");
  const text = textParts.join("\n").slice(0, 20_000);
  const html = htmlParts.join("\n").slice(0, 40_000);

  const headers: Record<string, string> = {};
  for (const h of rawHeaders) {
    if (!h.name) continue;
    const key = h.name.toLowerCase();
    if (["authentication-results", "received-spf", "dkim-signature", "from", "reply-to", "subject", "date"].includes(key)) {
      headers[key] = (h.value ?? "").slice(0, 4000);
    }
  }

  const internalDate = Number(raw.internalDate ?? Date.now());
  return {
    id: String(raw.id ?? ""),
    from: { name, address },
    replyTo: header(rawHeaders, "Reply-To") || null,
    subject: header(rawHeaders, "Subject").slice(0, 400),
    text: text || snippet,
    receivedAt: Number.isFinite(internalDate) ? internalDate : Date.now(),
    headers,
    links: extractLinks(text, html),
  };
}

export async function fetchMessage(accessToken: string, id: string, fetchImpl: typeof fetch = fetch): Promise<IncomingMessage> {
  const raw = await gmailGet(`/messages/${encodeURIComponent(id)}?format=full`, accessToken, fetchImpl);
  return parseGmailMessage(raw);
}
