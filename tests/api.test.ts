import { beforeEach, describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { POST as inspectPOST } from "@/app/api/inspect/route";
import { POST as invitePOST } from "@/app/api/invite/route";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { GET as stateGET } from "@/app/api/security/state/route";
import { GET as healthGET } from "@/app/api/health/route";
import { __resetMemoryForTests } from "@/lib/mesh";
import { publicStatusView } from "@/lib/sites";
import { envSchema, productionIssues } from "@/lib/env";

let ipCounter = 0;
function req(path: string, body: unknown, ip = `198.51.100.${++ipCounter % 250}`) {
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": ip },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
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

/** A real account, so the probe has a session to check. */
async function signUp(): Promise<Record<string, string>> {
  const n = ++ipCounter;
  const res = await signupPOST(
    new NextRequest("http://localhost/api/auth/signup", {
      method: "POST",
      headers: { "content-type": "application/json", "x-real-ip": `198.18.${n % 200}.${(n % 100) + 10}` },
      body: JSON.stringify({ name: "Ada", email: `probe${n}@example.com`, password: "correct horse battery" }),
    }),
  );
  expect(res.status).toBe(201);
  return cookiesFrom(res);
}

function authedReq(path: string, body: unknown, cookies: Record<string, string>, ip = "203.0.113.90") {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": ip, cookie, "user-agent": "Mozilla/5.0 Chrome/131.0 Mac OS X" },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

beforeEach(() => __resetMemoryForTests());

describe("POST /api/inspect", () => {
  it("refuses anonymous callers", async () => {
    const res = await inspectPOST(req("/api/inspect", { body: { message: "hello there" } }));
    expect(res.status).toBe(401);
    expect((await res.json()).ok).toBe(false);
  });

  it("returns block for an attack and records it in security state", async () => {
    const cookies = await signUp();
    __resetMemoryForTests();
    const res = await inspectPOST(authedReq("/api/inspect", { path: "/login", body: { user: "' OR '1'='1' --" } }, cookies));
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.verdict).not.toBe("allow");
    const state = await (await stateGET(new NextRequest("http://localhost/api/security/state"))).json();
    expect(state.backend).toBe("memory");
    expect(state.totals.inspected).toBe(1);
    expect(state.posture).not.toBe("secure");
  });
  it("allows benign payloads", async () => {
    const cookies = await signUp();
    __resetMemoryForTests();
    const data = await (await inspectPOST(authedReq("/api/inspect", { body: { message: "hello there" } }, cookies))).json();
    expect(data.verdict).toBe("allow");
  });
  it("rejects invalid JSON and oversize bodies", async () => {
    const cookies = await signUp();
    expect((await inspectPOST(authedReq("/api/inspect", "{nope", cookies))).status).toBe(400);
    expect((await inspectPOST(authedReq("/api/inspect", { body: "x".repeat(70_000) }, cookies))).status).toBe(413);
  });
  it("rate limits a signed-in account", async () => {
    const cookies = await signUp();
    const statuses: number[] = [];
    for (let i = 0; i < 40; i++) statuses.push((await inspectPOST(authedReq("/api/inspect", { body: { i } }, cookies))).status);
    expect(statuses.filter((s) => s === 429).length).toBeGreaterThan(0);
  });
});

describe("POST /api/invite", () => {
  it("accepts a valid invite", async () => {
    const res = await invitePOST(req("/api/invite", { name: "Greg", email: "greg@example.com" }));
    expect(res.status).toBe(202);
  });
  it("validates input", async () => {
    expect((await invitePOST(req("/api/invite", { name: "", email: "bad" }))).status).toBe(400);
  });
  it("blocks malicious invite payloads", async () => {
    const res = await invitePOST(req("/api/invite", { name: "<script>alert(1)</script>", email: "x@example.com" }));
    expect(res.status).toBe(403);
  });
  it("enforces 5 invites/hour per client", async () => {
    const codes: number[] = [];
    for (let i = 0; i < 7; i++) codes.push((await invitePOST(req("/api/invite", { name: "N" + i, email: `n${i}@example.com` }, "203.0.113.77"))).status);
    expect(codes.slice(5)).toEqual([429, 429]);
  });
});

describe("GET /api/health", () => {
  it("refuses anonymous callers", async () => {
    const res = await healthGET(new NextRequest("https://www.robodeebo.online/health"));
    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.ok).toBe(false);
    expect(JSON.stringify(body)).not.toContain("deebo-engine");
  });

  it("reports engine and backend to an internal bearer caller", async () => {
    process.env.CRON_SECRET = "test-cron-secret-0123456789abcdef";
    try {
      const res = await healthGET(
        new NextRequest("https://www.robodeebo.online/health", {
          headers: { authorization: "Bearer test-cron-secret-0123456789abcdef" },
        }),
      );
      expect(res.status).toBe(200);
      const d = await res.json();
      expect(d.ok).toBe(true);
      expect(d.engine).toMatch(/^deebo-engine/);
    } finally {
      delete process.env.CRON_SECRET;
    }
  });

  it("rejects a wrong bearer token", async () => {
    process.env.CRON_SECRET = "test-cron-secret-0123456789abcdef";
    try {
      const res = await healthGET(
        new NextRequest("https://www.robodeebo.online/health", { headers: { authorization: "Bearer nope" } }),
      );
      expect(res.status).toBe(401);
    } finally {
      delete process.env.CRON_SECRET;
    }
  });
});

describe("public status view", () => {
  it("maps the surfaces to website, server and assistant only", () => {
    const view = publicStatusView([
      { key: "robodeebo-front", ok: true },
      { key: "robodeebo-vercel", ok: false },
      { key: "robodeebo-copilot", ok: true },
    ]);
    expect(view).toEqual({ website: "up", server: "down", assistant: "up" });
    expect(Object.keys(view).sort()).toEqual(["assistant", "server", "website"]);
  });

  it("never carries surface names, hostnames, health URLs or latency", () => {
    const raw = JSON.stringify(publicStatusView([{ key: "robodeebo-copilot", ok: true }]));
    expect(raw).not.toMatch(/robodeebo|vercel|health|latency|copilot|front/i);
  });
});

describe("GET /api/security/state for anonymous callers", () => {
  it("returns the overall state and counts but no request paths or client keys", async () => {
    const cookies = await signUp();
    __resetMemoryForTests();
    await inspectPOST(authedReq("/api/inspect", { path: "/secret-admin", body: { user: "' OR '1'='1' --" } }, cookies));
    const data = await (await stateGET(new NextRequest("http://localhost/api/security/state"))).json();
    expect(data.totals.inspected).toBe(1);
    expect(data.recent).toEqual([]);

    const raw = JSON.stringify(data);
    expect(raw).not.toContain("/secret-admin");
    expect(raw).not.toContain("clientKey");
  });
});

describe("unified env validation", () => {
  it("requires MESH_SHARED_SECRET when Convex is configured", () => {
    expect(envSchema.safeParse({ NEXT_PUBLIC_CONVEX_URL: "https://x.convex.cloud" }).success).toBe(false);
  });
  it("rejects short secrets", () => {
    expect(envSchema.safeParse({ NEXT_PUBLIC_CONVEX_URL: "https://x.convex.cloud", MESH_SHARED_SECRET: "short" }).success).toBe(false);
  });
  it("does not block production on a missing salt, since it is derived from the mesh secret", () => {
    expect(productionIssues(envSchema.parse({ VERCEL_ENV: "production" }))).toHaveLength(0);
    expect(productionIssues(envSchema.parse({ VERCEL_ENV: "production", CLIENT_KEY_SALT: "a-unique-production-salt" }))).toHaveLength(0);
  });
  it("treats empty strings as unset", () => {
    expect(envSchema.safeParse({ CREAO_RUN_URL: "", INVITE_WEBHOOK_URL: "" }).success).toBe(true);
  });
});
