import { beforeEach, describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { GET as breachGET, POST as breachPOST } from "@/app/api/security/breach/route";
import { POST as scamPOST } from "@/app/api/security/scam/route";
import { POST as attachmentPOST } from "@/app/api/security/attachment/route";
import { GET as rescanGET } from "@/app/api/security/breach-rescan/route";
import { GET as copilotGET } from "@/app/api/copilot/route";
import { __resetMemoryForTests } from "@/lib/mesh";
import { getStore } from "@/lib/workspace/store";

let counter = 0;

function post(path: string, body: unknown, cookies: Record<string, string> = {}) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": `198.19.${++counter % 200}.7`, cookie, "user-agent": "Mozilla/5.0 Chrome/131.0 Mac OS X" },
    body: JSON.stringify(body),
  });
}

function get(path: string, cookies: Record<string, string> = {}, headers: Record<string, string> = {}) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, { headers: { cookie, "x-real-ip": "198.19.9.9", ...headers } });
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

let cookies: Record<string, string> = {};
let userId = "";

beforeEach(async () => {
  __resetMemoryForTests();
  const res = await signupPOST(post("/api/auth/signup", { name: "Ada", email: `security${++counter}@example.com`, password: "correct horse battery" }));
  cookies = cookiesFrom(res);
  userId = ((await res.json()) as { account: { id: string } }).account.id;
});

describe("security API", () => {
  it("requires a session on every security route", async () => {
    expect((await breachGET(get("/api/security/breach"))).status).toBe(401);
    expect((await breachPOST(post("/api/security/breach", {}))).status).toBe(401);
    expect((await scamPOST(post("/api/security/scam", { text: "hello there" }))).status).toBe(401);
    expect((await attachmentPOST(post("/api/security/attachment", { name: "a.txt", size: 2 }))).status).toBe(401);
  });

  it("reports an unchecked breach state honestly when no key is configured", async () => {
    const res = await breachGET(get("/api/security/breach", cookies));
    const data = await res.json();
    expect(res.status).toBe(200);
    expect(data.report.verdict).toBe("unchecked");
    expect(data.report.reason).toMatch(/No breach-check API key/);
    expect(data.due).toBe(true);
  });

  it("flags a pasted scam message and logs the verdict without the message", async () => {
    const res = await scamPOST(post("/api/security/scam", { text: "Final notice: buy gift cards and act now or your account will be closed." }, cookies));
    const data = await res.json();
    expect(res.status).toBe(200);
    expect(data.verdict).toBe("flagged");
    expect(data.reason).toMatch(/^Flagged:/);
    const activity = await getStore().activityForUser(userId);
    const row = activity.find((a) => a.action === "security.scam_check");
    expect(row).toBeDefined();
    expect(row!.detail).toContain("flagged");
    expect(row!.detail).not.toContain("gift cards");
  });

  it("quarantines a flagged attachment and keeps it visible to the copilot", async () => {
    const res = await attachmentPOST(post("/api/security/attachment", { name: "invoice.pdf.exe", size: 120, mime: "application/pdf", text: "MZ" }, cookies));
    const data = await res.json();
    expect(res.status).toBe(200);
    expect(data.scan.verdict).toBe("flagged");
    expect(data.scan.quarantined).toBe(true);

    const state = await (await copilotGET(get("/api/copilot", cookies))).json();
    expect(state.files[0].name).toBe("invoice.pdf.exe");
    expect(state.files[0].danger).toBe("dangerous");
    const activity = await getStore().activityForUser(userId);
    expect(activity.some((a) => a.action === "security.attachment_scan")).toBe(true);
  });

  it("scans a clean file as safe", async () => {
    const res = await attachmentPOST(post("/api/security/attachment", { name: "notes.txt", size: 11, mime: "text/plain", text: "hello world" }, cookies));
    const data = await res.json();
    expect(data.scan.verdict).toBe("safe");
    expect(data.scan.quarantined).toBe(false);
  });

  it("refuses the scheduled rescan without its secret", async () => {
    const res = await rescanGET(get("/api/security/breach-rescan"));
    expect([503, 401]).toContain(res.status);
    const data = await res.json();
    expect(data.ok).toBe(false);
    expect(data.error).toMatch(/CRON_SECRET|unauthorized/);
  });

  it("rejects a message that is too short to check", async () => {
    expect((await scamPOST(post("/api/security/scam", { text: "hi" }, cookies))).status).toBe(400);
  });
});
