import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { GET as googleGET } from "@/app/api/auth/google/route";
import { GET as connectGET } from "@/app/api/mail/connect/route";
import { GET as callbackGET } from "@/app/api/mail/callback/route";
import { signUp } from "@/lib/workspace/auth";
import { GET as sessionGET } from "@/app/api/auth/session/route";
import { signLoginState, signState, verifyState, verifyStateFull } from "@/lib/workspace/oauthstate";
import { __resetMemoryForTests } from "@/lib/mesh";
import { getStore } from "@/lib/workspace/store";

const CLIENT_ID = "test-client.apps.googleusercontent.com";
const REDIRECT = "https://www.robodeebo.online/api/mail/callback";
const UA = "Mozilla/5.0 (Macintosh) Chrome/131.0 Safari/537.36";

function cookiesOf(res: Response): Record<string, string> {
  const raw = res.headers.getSetCookie?.() ?? [res.headers.get("set-cookie") ?? ""];
  const out: Record<string, string> = {};
  for (const line of raw) {
    const m = /(deebo_[a-z]+)=([^;]*)/.exec(line);
    if (m?.[1] && m[2]) out[m[1]] = decodeURIComponent(m[2]);
  }
  return out;
}

function idToken(email: string): string {
  const payload = Buffer.from(JSON.stringify({ email, aud: CLIENT_ID, exp: Math.floor(Date.now() / 1000) + 600 })).toString("base64url");
  return `header.${payload}.signature`;
}

/** Google's token endpoint and Gmail list, stubbed. No network leaves the process. */
function stubGoogle(email: string, scope = "openid email") {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.startsWith("https://oauth2.googleapis.com/token")) {
        return new Response(
          JSON.stringify({
            access_token: "google-access-token",
            refresh_token: "google-refresh-token",
            expires_in: 3600,
            scope,
            id_token: idToken(email),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.startsWith("https://gmail.googleapis.com/gmail/v1/users/me")) {
        return new Response(JSON.stringify({ messages: [] }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return new Response("{}", { status: 404, headers: { "content-type": "application/json" } });
    }),
  );
}

async function startLogin(ip = "198.51.100.61") {
  const res = await googleGET(new NextRequest("http://localhost/api/auth/google", { headers: { "x-real-ip": ip, "user-agent": UA } }));
  const location = res.headers.get("location");
  return {
    res,
    location: location ? new URL(location) : null,
    state: location ? new URL(location).searchParams.get("state") ?? "" : "",
    oauth: cookiesOf(res).deebo_oauth,
  };
}

function callbackRequest(state: string, oauth: string, ip = "198.51.100.62") {
  return new NextRequest(`http://localhost/api/mail/callback?code=auth-code&state=${encodeURIComponent(state)}`, {
    headers: { cookie: `deebo_oauth=${encodeURIComponent(oauth)}`, "x-real-ip": ip, "user-agent": UA },
  });
}

function sessionRequest(cookies: Record<string, string>) {
  const cookie = `deebo_session=${cookies.deebo_session}; deebo_device=${cookies.deebo_device}`;
  return new NextRequest("http://localhost/api/auth/session", { headers: { cookie } });
}

beforeEach(() => {
  __resetMemoryForTests();
  vi.stubEnv("GOOGLE_CLIENT_ID", CLIENT_ID);
  vi.stubEnv("GOOGLE_CLIENT_SECRET", "test-secret");
  vi.stubEnv("GOOGLE_REDIRECT_URI", REDIRECT);
  vi.stubEnv("MESH_SHARED_SECRET", "test-secret-".repeat(4));
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("OAuth state intents", () => {
  it("keeps login and mail states apart", async () => {
    const login = await signLoginState();
    const mail = await signState("user-1");
    expect(await verifyState(login)).toBeNull();
    expect((await verifyStateFull(login))?.intent).toBe("login");
    expect(await verifyState(mail)).toBe("user-1");
    expect((await verifyStateFull(mail))?.intent).toBe("mail");
  });

  it("rejects tampered and expired states", async () => {
    const login = await signLoginState();
    expect(await verifyStateFull(undefined)).toBeNull();
    expect(await verifyStateFull(`${login.slice(0, -2)}xx`)).toBeNull();
    expect(await verifyStateFull(await signLoginState(Date.now() - 11 * 60_000))).toBeNull();
  });
});

describe("GET /api/auth/google", () => {
  it("fails closed when Google is not configured", async () => {
    vi.stubEnv("GOOGLE_CLIENT_ID", "");
    const res = await googleGET(new NextRequest("http://localhost/api/auth/google", { headers: { "x-real-ip": "198.51.100.63", "user-agent": UA } }));
    expect(res.status).toBe(503);
    expect(((await res.json()) as { code?: string }).code).toBe("google_not_configured");
  });

  it("redirects to Google with PKCE, the exact callback and a login state", async () => {
    const { res, location, state, oauth } = await startLogin("198.51.100.64");
    expect(res.status).toBe(303);
    expect(`${location!.origin}${location!.pathname}`).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(location!.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(location!.searchParams.get("redirect_uri")).toBe(REDIRECT);
    expect(location!.searchParams.get("response_type")).toBe("code");
    expect(location!.searchParams.get("code_challenge_method")).toBe("S256");
    expect(location!.searchParams.get("code_challenge")!.length).toBeGreaterThan(20);
    expect(location!.searchParams.get("scope")).toBe("openid email");
    expect(location!.searchParams.get("prompt")).toBeNull();
    expect(location!.searchParams.get("access_type")).toBeNull();
    expect(location!.searchParams.get("include_granted_scopes")).toBeNull();
    expect((await verifyStateFull(state))?.intent).toBe("login");
    expect(oauth).toBeTruthy();
  });
});

describe("Google login through /api/mail/callback", () => {
  it("creates the account, opens a session and does not attach a mailbox", async () => {
    stubGoogle("new.person@example.com");
    const { state, oauth } = await startLogin();
    const res = await callbackGET(callbackRequest(state, oauth));

    expect(res.status).toBe(303);
    const target = new URL(res.headers.get("location")!);
    expect(target.pathname).toBe("/dashboard");
    expect(target.searchParams.get("google")).toBe("connected");
    expect(target.searchParams.get("mail")).toBeNull();

    const cookies = cookiesOf(res);
    expect(cookies.deebo_session).toBeTruthy();
    expect(cookies.deebo_device).toBeTruthy();

    const session = await sessionGET(sessionRequest(cookies));
    expect(session.status).toBe(200);
    const body = (await session.json()) as { signedIn: boolean; account: { id: string; email: string } };
    expect(body.signedIn).toBe(true);
    expect(body.account.email).toBe("new.person@example.com");

    // A sign-in consent must never leave a mailbox attached.
    expect(await getStore().mailAccountForUser(body.account.id)).toBeNull();

    const actions = (await getStore().activityForUser(body.account.id)).map((row) => row.action);
    expect(actions).toContain("signin.google");
    expect(actions).toContain("account.created");
    expect(actions).not.toContain("mail.connected");
  });

  it("attaches the mailbox only when the returned scope includes gmail.readonly", async () => {
    stubGoogle("connect.person@example.com", "https://www.googleapis.com/auth/gmail.readonly openid email");
    const { state, oauth } = await startLogin("198.51.100.64");
    const res = await callbackGET(callbackRequest(state, oauth));

    const target = new URL(res.headers.get("location")!);
    expect(target.pathname).toBe("/dashboard");
    expect(target.searchParams.get("mail")).toBe("connected");

    const cookies = cookiesOf(res);
    const body = (await (await sessionGET(sessionRequest(cookies))).json()) as { account: { id: string; email: string } };
    const mailbox = await getStore().mailAccountForUser(body.account.id);
    expect(mailbox?.provider).toBe("gmail");
    expect(mailbox?.email).toBe("connect.person@example.com");
    expect(mailbox?.sealedRefresh).not.toContain("google-refresh-token");
    expect((await getStore().activityForUser(body.account.id)).map((row) => row.action)).toContain("mail.connected");
  });

  it("reuses an existing account instead of creating a second one", async () => {
    await getStore().createAccount({ id: "acct-existing", email: "ada@example.com", name: "Ada", passwordHash: "pbkdf2$1$aa$bb", createdAt: Date.now() });
    stubGoogle("ada@example.com");
    const { state, oauth } = await startLogin();
    const res = await callbackGET(callbackRequest(state, oauth));

    const cookies = cookiesOf(res);
    const body = (await (await sessionGET(sessionRequest(cookies))).json()) as { account: { id: string } };
    expect(body.account.id).toBe("acct-existing");
    expect((await getStore().accountByEmail("ada@example.com"))?.id).toBe("acct-existing");
    expect((await getStore().listAccounts()).filter((row) => row.email === "ada@example.com")).toHaveLength(1);
  });

  it("rejects a state that does not match the sealed cookie", async () => {
    stubGoogle("mismatch@example.com");
    const first = await startLogin("198.51.100.66");
    const other = await startLogin("198.51.100.67");
    const res = await callbackGET(callbackRequest(other.state, first.oauth));
    expect(new URL(res.headers.get("location")!).searchParams.get("google_error")).toBe("state");
    expect(await getStore().accountByEmail("mismatch@example.com")).toBeNull();
  });

  it("sends a tampered login callback back to the login page", async () => {
    stubGoogle("tampered@example.com");
    const { state, oauth } = await startLogin("198.51.100.68");
    const res = await callbackGET(callbackRequest(`${state.slice(0, -3)}zzz`, oauth, "198.51.100.69"));
    const target = new URL(res.headers.get("location")!);
    expect(target.pathname).toBe("/login");
    expect(target.searchParams.get("google_error")).toBe("state");
  });

  it("sends a callback with no state back to the login page", async () => {
    const res = await callbackGET(new NextRequest("http://localhost/api/mail/callback?code=x", { headers: { "x-real-ip": "198.51.100.70", "user-agent": UA } }));
    const target = new URL(res.headers.get("location")!);
    expect(target.pathname).toBe("/login");
    expect(target.searchParams.get("google_error")).toBe("state");
  });

  it("still requires a session for the mailbox-connect flow", async () => {
    const state = await signState("some-user");
    const res = await callbackGET(callbackRequest(state, ""));
    const target = new URL(res.headers.get("location")!);
    expect(target.pathname).toBe("/dashboard");
    expect(target.searchParams.get("mail_error")).toBe("session");
  });
});

describe("Gmail connect through the shared callback", () => {
  it("attaches the mailbox for a signed-in user and keeps the session", async () => {
    const signup = await signUp(
      { store: getStore() },
      { name: "Ada", email: "gmail.user@example.com", password: "correct horse battery", deviceId: "device-connect-1", deviceLabel: UA, ipKey: "ip-connect" },
    );
    expect(signup.ok).toBe(true);
    if (!signup.ok) return;
    const sessionCookie = `deebo_session=${signup.token}; deebo_device=${signup.deviceId}`;

    const connectRes = await connectGET(
      new NextRequest("http://localhost/api/mail/connect", { headers: { cookie: sessionCookie, "x-real-ip": "198.51.100.71", "user-agent": UA } }),
    );
    expect(connectRes.status).toBe(303);
    const location = new URL(connectRes.headers.get("location")!);
    expect(`${location.origin}${location.pathname}`).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(location.searchParams.get("redirect_uri")).toBe(REDIRECT);
    expect(location.searchParams.get("scope")).toContain("https://www.googleapis.com/auth/gmail.readonly");
    expect(location.searchParams.get("access_type")).toBe("offline");
    expect(location.searchParams.get("prompt")).toBe("consent");
    const state = location.searchParams.get("state")!;
    expect(await verifyState(state)).toBe(signup.account.id);
    expect((await verifyStateFull(state))?.intent).toBe("mail");
    const oauth = cookiesOf(connectRes).deebo_oauth;
    expect(oauth).toBeTruthy();

    stubGoogle("gmail.user@example.com", "https://www.googleapis.com/auth/gmail.readonly openid email");
    const callbackRes = await callbackGET(
      new NextRequest(`http://localhost/api/mail/callback?code=auth-code&state=${encodeURIComponent(state)}`, {
        headers: { cookie: `${sessionCookie}; deebo_oauth=${encodeURIComponent(oauth)}`, "x-real-ip": "198.51.100.72", "user-agent": UA },
      }),
    );
    expect(callbackRes.status).toBe(303);
    const target = new URL(callbackRes.headers.get("location")!);
    expect(target.pathname).toBe("/dashboard");
    expect(target.searchParams.get("mail")).toBe("connected");

    const session = await sessionGET(sessionRequest({ deebo_session: signup.token, deebo_device: signup.deviceId }));
    expect(session.status).toBe(200);
    const body = (await session.json()) as { signedIn: boolean; account: { id: string } };
    expect(body.signedIn).toBe(true);
    expect(body.account.id).toBe(signup.account.id);

    const mailbox = await getStore().mailAccountForUser(signup.account.id);
    expect(mailbox?.provider).toBe("gmail");
    expect(mailbox?.email).toBe("gmail.user@example.com");
    expect((await getStore().activityForUser(signup.account.id)).map((row) => row.action)).toContain("mail.connected");
  });
});
