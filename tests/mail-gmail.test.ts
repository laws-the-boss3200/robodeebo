import { describe, expect, it, vi } from "vitest";
import { LOGIN_SCOPES, buildAuthUrl, createPkce, emailFromIdToken, extractLinks, gmailConfig, parseGmailMessage } from "@/lib/mail/gmail";

const CONFIG = { clientId: "client-123.apps.googleusercontent.com", clientSecret: "secret", redirectUri: "https://www.robodeebo.online/api/mail/callback" };

describe("configuration", () => {
  it("requires every part of the OAuth client", () => {
    expect(gmailConfig({})).toBeNull();
    expect(gmailConfig({ GOOGLE_CLIENT_ID: "a", GOOGLE_CLIENT_SECRET: "b" })).toBeNull();
    expect(gmailConfig({ GOOGLE_CLIENT_ID: "a", GOOGLE_CLIENT_SECRET: "b", GOOGLE_REDIRECT_URI: "https://x/cb" })).toEqual({
      clientId: "a",
      clientSecret: "b",
      redirectUri: "https://x/cb",
    });
  });
});

describe("authorization", () => {
  it("asks for read-only mail plus identity, with PKCE", async () => {
    const pkce = await createPkce();
    const url = new URL(buildAuthUrl(CONFIG, { state: "signed-state", codeChallenge: pkce.challenge }));
    expect(url.origin).toBe("https://accounts.google.com");
    expect(url.searchParams.get("scope")).toContain("gmail.readonly");
    expect(url.searchParams.get("scope")).not.toContain("gmail.modify");
    expect(url.searchParams.get("access_type")).toBe("offline");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("state")).toBe("signed-state");
    expect(url.searchParams.get("redirect_uri")).toBe(CONFIG.redirectUri);
  });

  it("sign-in asks for identity only, with no forced consent", async () => {
    const pkce = await createPkce();
    const url = new URL(
      buildAuthUrl(CONFIG, {
        state: "login-state",
        codeChallenge: pkce.challenge,
        scopes: LOGIN_SCOPES,
        accessType: "online",
        prompt: false,
        includeGrantedScopes: false,
      }),
    );
    expect(url.searchParams.get("scope")).toBe("openid email");
    expect(url.searchParams.get("scope")).not.toContain("gmail");
    expect(url.searchParams.get("prompt")).toBeNull();
    expect(url.searchParams.get("access_type")).toBeNull();
    expect(url.searchParams.get("include_granted_scopes")).toBeNull();
  });

  it("produces a verifier and a different challenge", async () => {
    const { verifier, challenge } = await createPkce();
    expect(verifier.length).toBeGreaterThanOrEqual(40);
    expect(challenge).not.toBe(verifier);
    expect(challenge).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it("reads the account email from an ID token and checks the audience", () => {
    const payload = Buffer.from(JSON.stringify({ email: "Ada@Example.com", aud: CONFIG.clientId, exp: Math.floor(Date.now() / 1000) + 600 })).toString("base64url");
    expect(emailFromIdToken(`x.${payload}.y`, CONFIG.clientId)).toBe("ada@example.com");
    expect(emailFromIdToken(`x.${payload}.y`, "other-client")).toBeNull();
    expect(emailFromIdToken("garbage", CONFIG.clientId)).toBeNull();
  });
});

describe("message parsing", () => {
  const raw = {
    id: "18c",
    internalDate: "1800000000000",
    snippet: "Your account will be suspended.",
    payload: {
      headers: [
        { name: "From", value: "PayPal Support <billing@paypa1-secure.example>" },
        { name: "Subject", value: "Final notice: verify your account" },
        { name: "Authentication-Results", value: "mx; spf=fail; dkim=fail; dmarc=fail header.from=paypa1-secure.example" },
        { name: "Received-SPF", value: "fail" },
      ],
      parts: [
        { mimeType: "text/plain", body: { data: Buffer.from("Act now. Verify your account at https://paypa1-secure.example/login").toString("base64url") } },
        { mimeType: "text/html", body: { data: Buffer.from('<a href="https://paypa1-secure.example/login">click</a><a href="mailto:x@y.z">mail</a>').toString("base64url") } },
      ],
    },
  };

  it("extracts the envelope, auth headers and links", () => {
    const message = parseGmailMessage(raw);
    expect(message.from).toEqual({ name: "PayPal Support", address: "billing@paypa1-secure.example" });
    expect(message.subject).toContain("Final notice");
    expect(message.headers["authentication-results"]).toContain("dmarc=fail");
    expect(message.links).toContain("https://paypa1-secure.example/login");
    expect(message.links.some((l) => l.startsWith("mailto:"))).toBe(false);
    expect(message.receivedAt).toBe(1800000000000);
  });

  it("falls back to the snippet when there is no body part", () => {
    const message = parseGmailMessage({ id: "x", snippet: "hello", payload: { headers: [{ name: "From", value: "a@b.co" }] } });
    expect(message.text).toBe("hello");
    expect(message.from.address).toBe("a@b.co");
  });

  it("bounds link extraction", () => {
    const many = Array.from({ length: 40 }, (_, i) => `https://x.example/${i}`).join(" ");
    expect(extractLinks(many).length).toBeLessThanOrEqual(25);
  });
});

describe("token exchange", () => {
  it("seals and returns the token set", async () => {
    const { exchangeCode } = await import("@/lib/mail/gmail");
    const fetchImpl = vi.fn(async () =>
      new Response(JSON.stringify({ access_token: "at", refresh_token: "rt", expires_in: 3600, scope: "gmail.readonly", id_token: null }), { status: 200 }),
    );
    const tokens = await exchangeCode(CONFIG, "code", "verifier", fetchImpl as unknown as typeof fetch);
    expect(tokens).toMatchObject({ accessToken: "at", refreshToken: "rt", scope: "gmail.readonly" });
    expect(tokens.expiresAt).toBeGreaterThan(Date.now());
  });

  it("surfaces a Google error instead of pretending it worked", async () => {
    const { exchangeCode } = await import("@/lib/mail/gmail");
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 }));
    await expect(exchangeCode(CONFIG, "code", "verifier", fetchImpl as unknown as typeof fetch)).rejects.toThrow(/invalid_grant/);
  });
});

describe("token sealing", () => {
  it("round-trips a token and fails closed on tampering", async () => {
    const { openToken, sealToken } = await import("@/lib/mail/tokens");
    const sealed = await sealToken("refresh-token-value");
    expect(sealed).not.toContain("refresh-token-value");
    expect(await openToken(sealed)).toBe("refresh-token-value");
    expect(await openToken("bm90LWEtc2VhbGVkLXZhbHVl")).toBe("");
  });
});
