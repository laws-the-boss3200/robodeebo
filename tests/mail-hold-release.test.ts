import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { POST as releasePOST } from "@/app/api/mail/release/route";
import { extractLinks } from "@/lib/mail/gmail";
import { holdReason } from "@/lib/mail/hold";
import { scanMessage } from "@/lib/mail/scan";
import { isDoctypeUrl } from "@/lib/mail/urls";
import { __resetMemoryForTests } from "@/lib/mesh";
import { RELEASE_PHRASE } from "@/lib/workspace/copilot";
import { getStore } from "@/lib/workspace/store";
import type { IncomingMessage, StoredMessage } from "@/lib/mail/types";

let counter = 0;
const NOW = 1_800_000_000_000;

function req(path: string, body: unknown, cookies: Record<string, string> = {}) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": `203.0.118.${++counter % 200}`, cookie },
    body: JSON.stringify(body),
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

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

const cleanFetch = () =>
  vi.fn(async (input: RequestInfo | URL) => (String(input).includes("safebrowsing") ? jsonResponse({}) : jsonResponse({ query_status: "no_results" })));

function incoming(overrides: Partial<IncomingMessage> = {}): IncomingMessage {
  return {
    id: "m1",
    from: { name: "Ada Lovelace", address: "ada@example.com" },
    subject: "Invoice 4471",
    text: "Here is the invoice we discussed.",
    receivedAt: NOW,
    headers: {
      "authentication-results": "mx; spf=pass; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
      "received-spf": "pass",
      "dkim-signature": "v=1; d=example.com; s=sel",
    },
    links: ["https://example.com/invoices/4471"],
    ...overrides,
  };
}

const deps = {
  now: NOW,
  reputation: { safeBrowsingKey: "key", fetchImpl: cleanFetch() as unknown as typeof fetch },
  sender: { historyFor: () => ({ seen: 20, firstSeenAt: NOW - 500 * 86_400_000 }) },
};

const XHTML_DTD = "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd";

function quarantinedMessage(id: string): StoredMessage {
  return {
    id,
    fromName: "PayPal Support",
    fromAddress: "billing@paypa1-secure.example",
    fromDomain: "paypa1-secure.example",
    replyTo: null,
    subject: "Final notice: verify your account",
    snippet: "Your account will be suspended.",
    receivedAt: NOW,
    linkCount: 0,
    verdict: "flagged",
    quarantined: true,
    tactics: [{ id: "URG-001", label: "Urgency", evidence: "final notice" }],
    sender: { spf: "fail", dkim: "fail", dmarc: "fail", aligned: false, displayNameSpoof: false, newDomain: true, knownSender: false, reasons: ["SPF failed"] },
    links: [],
    reasons: ["Urgency: final notice"],
    scannedAt: NOW,
  };
}

let cookies: Record<string, string> = {};
let userId = "";

beforeEach(async () => {
  __resetMemoryForTests();
  const res = await signupPOST(req("/api/auth/signup", { name: "Ada", email: `hold${++counter}@example.com`, password: "correct horse battery" }));
  cookies = cookiesFrom(res);
  userId = ((await res.json()) as { account: { id: string } }).account.id;
});

describe("doctype and DTD URLs", () => {
  it("recognises declarations, DTD files and XML namespaces", () => {
    expect(isDoctypeUrl(XHTML_DTD)).toBe(true);
    expect(isDoctypeUrl("https://www.w3.org/TR/html4/loose.dtd")).toBe(true);
    expect(isDoctypeUrl("http://www.w3.org/1999/xhtml")).toBe(true);
    expect(isDoctypeUrl("<!DOCTYPE html>")).toBe(true);
    expect(isDoctypeUrl("https://example.com/invoices/4471")).toBe(false);
    expect(isDoctypeUrl("https://www.w3.org/TR/html52/")).toBe(false);
  });

  it("never extracts them from a mail body", () => {
    const html = `<html xmlns="http://www.w3.org/1999/xhtml"><head><link rel="stylesheet" href="${XHTML_DTD}"></head><body><a href="https://example.com/pay">Pay</a></body></html>`;
    const links = extractLinks("", html);
    expect(links).toContain("https://example.com/pay");
    expect(links.some((l) => isDoctypeUrl(l))).toBe(false);
  });

  it("never judges them or shows a verdict for them", async () => {
    const result = await scanMessage(incoming({ links: [XHTML_DTD] }), deps);
    expect(result.links).toHaveLength(0);
    expect(result.reasons.join(" ")).not.toMatch(/w3\.org/i);
    expect(result.quarantined).toBe(false);
  });
});

describe("hold reasons", () => {
  it("names the sender authentication failure in plain language", () => {
    expect(holdReason(quarantinedMessage("m"))).toBe("The sending domain failed authentication (DMARC).");
  });

  it("falls back to the manipulation tactic", () => {
    expect(holdReason({ tactics: [{ label: "Urgency" }] })).toBe("The wording uses urgency to rush you.");
  });

  it("explains a link-based hold", () => {
    expect(holdReason({ links: [{ verdict: "flagged" }] })).toBe("A link in it points to a known-unsafe site.");
  });

  it("always returns a sentence", () => {
    expect(holdReason({})).toMatch(/held at the door\.$/);
    expect(holdReason({ reasons: ["sender domain could not be parsed"] })).toBe("sender domain could not be parsed.");
  });
});

describe("release from the dashboard", () => {
  it("refuses without a session", async () => {
    const res = await releasePOST(req("/api/mail/release", { id: "m1", phrase: RELEASE_PHRASE }));
    expect(res.status).toBe(401);
  });

  it("refuses without the exact sign-off and leaves the message held", async () => {
    const store = getStore();
    await store.saveMessages(userId, [quarantinedMessage("msg_hold")]);
    const res = await releasePOST(req("/api/mail/release", { id: "msg_hold", phrase: "yes" }, cookies));
    expect(res.status).toBe(403);
    expect((await res.json()).signOffRequired).toBe(true);
    expect((await store.messagesForUser(userId))[0]!.quarantined).toBe(true);
  });

  it("requires the phrase even for a valid id", async () => {
    const store = getStore();
    await store.saveMessages(userId, [quarantinedMessage("msg_hold2")]);
    expect((await releasePOST(req("/api/mail/release", { id: "msg_hold2" }, cookies))).status).toBe(403);
    expect((await store.messagesForUser(userId))[0]!.quarantined).toBe(true);
  });

  it("releases with the sign-off, logs it, and refuses a second release", async () => {
    const store = getStore();
    await store.saveMessages(userId, [quarantinedMessage("msg_ok")]);
    const res = await releasePOST(req("/api/mail/release", { id: "msg_ok", phrase: RELEASE_PHRASE }, cookies));
    expect(res.status).toBe(200);
    expect((await res.json()).ok).toBe(true);
    const rows = await store.messagesForUser(userId);
    expect(rows[0]!.quarantined).toBe(false);
    const activity = await store.activityForUser(userId);
    expect(activity.some((a) => a.action === "quarantine.released" && a.detail.includes("dashboard"))).toBe(true);
    expect((await releasePOST(req("/api/mail/release", { id: "msg_ok", phrase: RELEASE_PHRASE }, cookies))).status).toBe(409);
  });

  it("does not touch another account's message", async () => {
    const other = await signupPOST(req("/api/auth/signup", { name: "Bob", email: `other${++counter}@example.com`, password: "correct horse battery" }));
    const otherId = ((await other.json()) as { account: { id: string } }).account.id;
    await getStore().saveMessages(otherId, [quarantinedMessage("msg_other")]);
    const res = await releasePOST(req("/api/mail/release", { id: "msg_other", phrase: RELEASE_PHRASE }, cookies));
    expect(res.status).toBe(404);
    expect((await getStore().messagesForUser(otherId))[0]!.quarantined).toBe(true);
  });
});
