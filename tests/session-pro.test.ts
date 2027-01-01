import { beforeEach, describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { GET as sessionGET } from "@/app/api/auth/session/route";
import { __resetMemoryForTests } from "@/lib/mesh";
import { getStore } from "@/lib/workspace/store";
import { isProActive } from "@/lib/entitlement";

let counter = 0;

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
  const res = await signupPOST(
    new NextRequest("http://localhost/api/auth/signup", {
      method: "POST",
      headers: { "content-type": "application/json", "x-real-ip": "198.51.100." + (++counter % 250), "user-agent": "Mozilla/5.0 Chrome/131.0 Mac OS X" },
      body: JSON.stringify({ name: "Ada", email, password: "correct horse battery" }),
    }),
  );
  expect(res.status).toBe(201);
  const account = await getStore().accountByEmail(email);
  return { cookies: cookiesFrom(res), accountId: account!.id };
}

function session(cookies: Record<string, string>) {
  const cookie = Object.entries(cookies).map(([k, v]) => k + "=" + v).join("; ");
  return sessionGET(new NextRequest("http://localhost/api/auth/session", { headers: { cookie, "x-real-ip": "198.51.100.9" } }));
}

const grant = (userId: string, periodEnd: number, status = "active") => ({
  userId,
  plan: "pro",
  paypalOrderId: "ORDER-" + ++counter,
  status,
  periodStart: Date.now() - 1000,
  periodEnd,
  createdAt: Date.now(),
});

describe("isProActive", () => {
  it("is true only for an active pass that has not ended", () => {
    const now = 1_000_000;
    expect(isProActive(null, now)).toBe(false);
    expect(isProActive(grant("u", now + 1), now)).toBe(true);
    expect(isProActive(grant("u", now), now)).toBe(false);
    expect(isProActive(grant("u", now + 1, "refunded"), now)).toBe(false);
  });
});

describe("session endpoint reports Pro for the extension", () => {
  beforeEach(() => __resetMemoryForTests());

  it("says pro: false without a pass and pro: true with an active one", async () => {
    const email = "pro" + ++counter + "@example.com";
    const { cookies, accountId } = await signUp(email);
    const before = await (await session(cookies)).json();
    expect(before.signedIn).toBe(true);
    expect(before.pro).toBe(false);

    await getStore().grantEntitlement(grant(accountId, Date.now() + 30 * 86_400_000));
    const after = await (await session(cookies)).json();
    expect(after.pro).toBe(true);
  });

  it("says pro: false once the pass has run out", async () => {
    const { cookies, accountId } = await signUp("expired" + ++counter + "@example.com");
    await getStore().grantEntitlement(grant(accountId, Date.now() - 1000));
    expect((await (await session(cookies)).json()).pro).toBe(false);
  });

  it("stays 401 with no pro field when signed out", async () => {
    const res = await session({});
    expect(res.status).toBe(401);
    expect((await res.json()).pro).toBeUndefined();
  });
});
