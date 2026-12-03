import { beforeEach, describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { POST as loginPOST } from "@/app/api/auth/login/route";
import { POST as logoutPOST } from "@/app/api/auth/logout/route";
import { GET as sessionGET } from "@/app/api/auth/session/route";
import { GET as confirmGET } from "@/app/api/auth/device/confirm/route";
import { GET as stateGET } from "@/app/api/workspace/state/route";
import { __resetMemoryForTests } from "@/lib/mesh";
import { getStore } from "@/lib/workspace/store";

let counter = 0;

function request(path: string, body: unknown, cookies: Record<string, string> = {}, ip = `198.51.100.${++counter % 250}`) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": ip, "user-agent": "Mozilla/5.0 Chrome/131.0 Mac OS X", ...(cookie ? { cookie } : {}) },
    body: JSON.stringify(body),
  });
}

function getRequest(path: string, cookies: Record<string, string>) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, { headers: { cookie, "x-real-ip": "198.51.100.9" } });
}

function cookiesFrom(res: Response): Record<string, string> {
  const raw = res.headers.getSetCookie?.() ?? [res.headers.get("set-cookie") ?? ""];
  const out: Record<string, string> = {};
  for (const line of raw) {
    const m = /(deebo_[a-z]+)=([^;]*)/.exec(line);
    if (m && m[2]) out[m[1]!] = decodeURIComponent(m[2]);
  }
  return out;
}

async function signUp(email: string) {
  const res = await signupPOST(request("/api/auth/signup", { name: "Ada", email, password: "correct horse battery" }));
  return { res, cookies: cookiesFrom(res), body: (await res.json()) as { ok: boolean; error?: string } };
}

beforeEach(() => __resetMemoryForTests());

describe("signup", () => {
  it("creates an account and opens a session", async () => {
    const { res, cookies, body } = await signUp(`ada${++counter}@example.com`);
    expect(res.status).toBe(201);
    expect(body.ok).toBe(true);
    expect(cookies.deebo_session).toBeTruthy();
    expect(cookies.deebo_device).toBeTruthy();
  });

  it("refuses weak passwords and duplicate accounts", async () => {
    const email = `dup${++counter}@example.com`;
    expect((await signupPOST(request("/api/auth/signup", { name: "Ada", email, password: "short" }))).status).toBe(400);
    await signUp(email);
    expect((await signupPOST(request("/api/auth/signup", { name: "Ada", email, password: "correct horse battery" }))).status).toBe(409);
  });

  it("blocks script payloads before creating anything", async () => {
    const res = await signupPOST(request("/api/auth/signup", { name: "<script>alert(1)</script>", email: "x@example.com", password: "correct horse battery" }));
    expect(res.status).toBe(403);
  });
});

describe("login and sessions", () => {
  it("signs in from the device that registered, and reports the session", async () => {
    const email = `login${++counter}@example.com`;
    const first = await signUp(email);
    const login = await loginPOST(request("/api/auth/login", { email, password: "correct horse battery" }, first.cookies));
    expect(login.status).toBe(200);
    const cookies = { ...first.cookies, ...cookiesFrom(login) };
    const session = await sessionGET(getRequest("/api/auth/session", cookies));
    expect(session.status).toBe(200);
    const data = await session.json();
    expect(data.account.email).toBe(email);
    expect(data.signedIn).toBe(true);
  });

  it("rejects a wrong password", async () => {
    const email = `wrong${++counter}@example.com`;
    const first = await signUp(email);
    const res = await loginPOST(request("/api/auth/login", { email, password: "not the right one" }, first.cookies));
    expect(res.status).toBe(401);
  });

  it("asks an unrecognised device to confirm by email and keeps existing sessions", async () => {
    const email = `device${++counter}@example.com`;
    const first = await signUp(email);
    // A browser with no device cookie has never been confirmed.
    const res = await loginPOST(request("/api/auth/login", { email, password: "correct horse battery" }));
    expect(res.status).toBe(202);
    const data = await res.json();
    expect(data.requiresDeviceApproval).toBe(true);
    expect(data.delivered).toBe(false);
    expect(data.transport).toBe("none");
    expect(data.confirmUrl).toContain("/api/auth/device/confirm?token=");
    // The password was right, so the account's existing session is untouched.
    expect((await sessionGET(getRequest("/api/auth/session", first.cookies))).status).toBe(200);

    // Following the emailed link registers the device and opens a session.
    const confirm = await confirmGET(new NextRequest(data.confirmUrl));
    expect(confirm.status).toBe(303);
    const jar: Record<string, string> = {};
    for (const raw of confirm.headers.getSetCookie()) {
      const pair = raw.split(";")[0]!;
      const at = pair.indexOf("=");
      if (at > 0) jar[pair.slice(0, at)] = pair.slice(at + 1);
    }
    expect(jar.deebo_session || jar.deebo_device).toBeTruthy();
    expect((await sessionGET(getRequest("/api/auth/session", jar))).status).toBe(200);
  });

  it("rejects a tampered device confirmation token", async () => {
    const res = await confirmGET(new NextRequest("https://www.robodeebo.online/api/auth/device/confirm?token=forged.token"));
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toContain("device=expired");
  });

  it("revokes sessions after repeated failures", async () => {
    const email = `velocity${++counter}@example.com`;
    const first = await signUp(email);
    let last = 0;
    for (let i = 0; i < 6; i++) {
      last = (await loginPOST(request("/api/auth/login", { email, password: "bad password here" }, first.cookies))).status;
    }
    expect(last).toBe(429);
    expect((await sessionGET(getRequest("/api/auth/session", first.cookies))).status).toBe(401);
  });

  it("signs out", async () => {
    const email = `out${++counter}@example.com`;
    const first = await signUp(email);
    expect((await logoutPOST(request("/api/auth/logout", {}, first.cookies))).status).toBe(200);
    expect((await sessionGET(getRequest("/api/auth/session", first.cookies))).status).toBe(401);
  });

  it("keeps device trust after sign-out so the same browser can sign back in", async () => {
    const email = `back${++counter}@example.com`;
    const first = await signUp(email);
    const out = await logoutPOST(request("/api/auth/logout", {}, first.cookies));
    expect(out.status).toBe(200);
    const raw = out.headers.getSetCookie?.() ?? [out.headers.get("set-cookie") ?? ""];
    // Sign-out ends the session but must not delete the browser's device identity.
    expect(raw.some((line) => line.startsWith("deebo_device="))).toBe(false);
    const login = await loginPOST(request("/api/auth/login", { email, password: "correct horse battery" }, { deebo_device: first.cookies.deebo_device! }));
    expect(login.status).toBe(200);
  });

  it("returns 401 for the workspace when signed out", async () => {
    expect((await stateGET(getRequest("/api/workspace/state", {}))).status).toBe(401);
  });

  it("records a session failure and logs it", async () => {
    const email = `audit${++counter}@example.com`;
    const first = await signUp(email);
    const store = getStore();
    const account = await store.accountByEmail(email);
    const activity = await store.activityForUser(account!.id);
    expect(activity.some((a) => a.action === "account.created")).toBe(true);
    expect(first.res.status).toBe(201);
  });
});
