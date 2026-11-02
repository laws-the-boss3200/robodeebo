import { beforeEach, describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { POST as commandPOST } from "@/app/api/workspace/command/route";
import { GET as stateGET } from "@/app/api/workspace/state/route";
import { __resetMemoryForTests } from "@/lib/mesh";
import { parseCommand, releaseAuthorized, RELEASE_PHRASE } from "@/lib/workspace/copilot";
import { getStore } from "@/lib/workspace/store";
import type { StoredMessage } from "@/lib/mail/types";

let counter = 0;

function req(path: string, body: unknown, cookies: Record<string, string> = {}) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": `203.0.113.${++counter % 200}`, cookie },
    body: JSON.stringify(body),
  });
}

function getReq(path: string, cookies: Record<string, string>) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, { headers: { cookie, "x-real-ip": "203.0.113.9" } });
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

function quarantined(id: string): StoredMessage {
  return {
    id,
    fromName: "PayPal Support",
    fromAddress: "billing@paypa1-secure.example",
    fromDomain: "paypa1-secure.example",
    replyTo: null,
    subject: "Final notice: verify your account",
    snippet: "Your account will be suspended.",
    receivedAt: Date.now(),
    linkCount: 1,
    verdict: "flagged",
    quarantined: true,
    tactics: [{ id: "URG-001", label: "Urgency", evidence: "final notice" }],
    sender: { spf: "fail", dkim: "fail", dmarc: "fail", aligned: false, displayNameSpoof: true, newDomain: true, knownSender: false, reasons: ["SPF failed"] },
    links: [],
    reasons: ["Urgency"],
    scannedAt: Date.now(),
  };
}

let account: { id: string } | null = null;
let cookies: Record<string, string> = {};

beforeEach(async () => {
  __resetMemoryForTests();
  const res = await (await import("@/app/api/auth/signup/route")).POST(
    req("/api/auth/signup", { name: "Ada", email: `cmd${++counter}@example.com`, password: "correct horse battery" }),
  );
  cookies = cookiesFrom(res);
  const body = await res.json();
  account = { id: body.account.id };
});

describe("terminal parsing", () => {
  it("recognises the supported commands", () => {
    expect(parseCommand("help")).toEqual({ kind: "help" });
    expect(parseCommand("  SCAN  ")).toEqual({ kind: "scan" });
    expect(parseCommand("status")).toEqual({ kind: "status" });
    expect(parseCommand("revoke")).toEqual({ kind: "revoke" });
    expect(parseCommand("disconnect")).toEqual({ kind: "disconnect" });
    expect(parseCommand("open the pod bay doors")).toEqual({ kind: "unknown", input: "open the pod bay doors" });
  });

  it("parses a release with its quoted sign-off", () => {
    expect(parseCommand(`release msg_1 "${RELEASE_PHRASE}"`)).toEqual({ kind: "release", messageId: "msg_1", phrase: RELEASE_PHRASE, method: "terminal" });
  });

  it("only authorises the exact sign-off", () => {
    expect(releaseAuthorized(RELEASE_PHRASE).ok).toBe(true);
    expect(releaseAuthorized("yes").ok).toBe(false);
    expect(releaseAuthorized("").ok).toBe(false);
    expect(releaseAuthorized("BIOMETRIC CONFIRMED")).toMatchObject({ ok: true, method: "biometric" });
  });
});

describe("terminal commands", () => {
  it("answers help and status", async () => {
    const help = await (await commandPOST(req("/api/workspace/command", { command: "help" }, cookies))).json();
    expect(help.reply).toContain("release <id>");
    const status = await (await commandPOST(req("/api/workspace/command", { command: "status" }, cookies))).json();
    expect(status.reply).toContain("not connected");
  });

  it("refuses to release without the sign-off phrase", async () => {
    const store = getStore();
    await store.saveMessages(account!.id, [quarantined("msg_1")]);
    const res = await commandPOST(req("/api/workspace/command", { command: "release msg_1 yes" }, cookies));
    const data = await res.json();
    expect(data.reply).toContain("Sign-off required");
    const rows = await store.messagesForUser(account!.id);
    expect(rows[0]!.quarantined).toBe(true);
  });

  it("releases with a typed sign-off and logs it", async () => {
    const store = getStore();
    await store.saveMessages(account!.id, [quarantined("msg_2")]);
    const res = await commandPOST(req("/api/workspace/command", { command: `release msg_2 "${RELEASE_PHRASE}"` }, cookies));
    const data = await res.json();
    expect(data.reply).toContain("Released");
    const rows = await store.messagesForUser(account!.id);
    expect(rows[0]!.quarantined).toBe(false);
    const activity = await store.activityForUser(account!.id);
    expect(activity.some((a) => a.action === "quarantine.released")).toBe(true);
  });

  it("rejects unknown commands and unauthenticated use", async () => {
    const unknown = await (await commandPOST(req("/api/workspace/command", { command: "sudo rm -rf" }, cookies))).json();
    expect(unknown.reply).toContain("do not recognise");
    expect((await commandPOST(req("/api/workspace/command", { command: "status" }))).status).toBe(401);
  });

  it("serves inbox state to the signed-in account only", async () => {
    const store = getStore();
    await store.saveMessages(account!.id, [quarantined("msg_3")]);
    const data = await (await stateGET(getReq("/api/workspace/state", cookies))).json();
    expect(data.messages).toHaveLength(1);
    expect(data.messages[0].quarantined).toBe(true);
    expect(data.account.id).toBe(account!.id);
  });
});
