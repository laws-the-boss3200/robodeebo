import { beforeEach, describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { GET as copilotGET, POST as copilotPOST } from "@/app/api/copilot/route";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { __resetMemoryForTests } from "@/lib/mesh";
import { getStore } from "@/lib/workspace/store";

let counter = 0;

function req(path: string, body: unknown, cookies: Record<string, string> = {}) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": `198.18.${++counter % 200}.7`, cookie, "user-agent": "Mozilla/5.0 Chrome/131.0 Mac OS X" },
    body: JSON.stringify(body),
  });
}

function getReq(path: string, cookies: Record<string, string>) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, { headers: { cookie, "x-real-ip": "198.18.9.9" } });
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
  const res = await signupPOST(req("/api/auth/signup", { name: "Ada", email: `copilot${++counter}@example.com`, password: "correct horse battery" }));
  cookies = cookiesFrom(res);
  userId = ((await res.json()) as { account: { id: string } }).account.id;
});

describe("copilot API", () => {
  it("requires a session", async () => {
    expect((await copilotGET(getReq("/api/copilot", {}))).status).toBe(401);
    expect((await copilotPOST(req("/api/copilot", { op: "command", text: "help" }))).status).toBe(401);
  });

  it("answers a read-only command and logs it", async () => {
    const res = await copilotPOST(req("/api/copilot", { op: "command", text: "status" }, cookies));
    const data = await res.json();
    expect(res.status).toBe(200);
    expect(data.reply).toContain("message(s) stored");
    const activity = await getStore().activityForUser(userId);
    expect(activity.some((a) => a.action === "tool.system.status")).toBe(true);
  });

  it("returns an approval, then executes it only on approve", async () => {
    const first = await (await copilotPOST(req("/api/copilot", { op: "command", text: 'create event "Standup" 2026-11-05T09:00:00Z 2026-11-05T09:30:00Z' }, cookies))).json();
    expect(first.reply).toContain("needs your yes");
    expect(first.approvals).toHaveLength(1);
    expect(first.calendar).toHaveLength(0);

    const approvalId = first.approvals[0].id as string;
    const approved = await (await copilotPOST(req("/api/copilot", { op: "decide", approvalId, decision: "approve" }, cookies))).json();
    expect(approved.calendar).toHaveLength(1);
    expect(approved.reply).toContain("Done and verified");

    const activity = await getStore().activityForUser(userId);
    expect(activity.some((a) => a.action === "approval.approved")).toBe(true);
  });

  it("blocks a dangerous upload and keeps it out of the reader", async () => {
    const res = await copilotPOST(
      req("/api/copilot", { op: "upload", file: { name: "invoice.pdf.exe", size: 120, mime: "application/pdf", text: "MZ" } }, cookies),
    );
    const data = await res.json();
    expect(data.file.danger).toBe("dangerous");
    expect(data.reply).toContain("did not open it");
    const state = await (await copilotGET(getReq("/api/copilot", cookies))).json();
    expect(state.files[0].name).toBe("invoice.pdf.exe");
  });

  it("saves only the profile fields the user supplies", async () => {
    const res = await (await copilotPOST(req("/api/copilot", { op: "profile", profile: { fullName: "Ada Lovelace", ssn: "should not persist" } }, cookies))).json();
    expect(res.profile.fullName).toBe("Ada Lovelace");
    expect(JSON.stringify(res.profile)).not.toContain("should not persist");
  });

  it("rejects malformed requests", async () => {
    expect((await copilotPOST(req("/api/copilot", { op: "nope" }, cookies))).status).toBe(400);
    expect((await copilotPOST(req("/api/copilot", { op: "command" }, cookies))).status).toBe(400);
  });
});
