import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { GET as overviewGET } from "@/app/api/security/overview/route";
import { GET as rangeGET } from "@/app/api/security/password/range/route";
import { POST as recordPOST } from "@/app/api/security/password/record/route";
import { GET as monitorsGET, POST as monitorsPOST } from "@/app/api/security/breach-monitors/route";
import { POST as verifyPOST } from "@/app/api/security/breach-monitors/verify/route";
import { POST as checkPOST } from "@/app/api/security/breach-monitors/check/route";
import { POST as removePOST } from "@/app/api/security/breach-monitors/remove/route";
import { POST as filePOST } from "@/app/api/security/file-hash/route";
import { POST as sitePOST } from "@/app/api/security/website-check/route";
import { POST as extPOST } from "@/app/api/extension/events/route";
import { GET as pushKeyGET } from "@/app/api/push/key/route";
import { POST as pushSubPOST } from "@/app/api/push/subscribe/route";
import { POST as pushUnsubPOST } from "@/app/api/push/unsubscribe/route";
import { POST as pushSendPOST } from "@/app/api/push/send/route";
import { __resetMemoryForTests } from "@/lib/mesh";
import { getStore } from "@/lib/workspace/store";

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

function cookieHeader(cookies: Record<string, string>): string {
  return Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
}

function post(path: string, body: unknown, cookies: Record<string, string> = {}, headers: Record<string, string> = {}) {
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": `198.19.${++counter % 200}.${(counter % 250) + 1}`, cookie: cookieHeader(cookies), ...headers },
    body: JSON.stringify(body),
  });
}

function get(path: string, cookies: Record<string, string> = {}, headers: Record<string, string> = {}) {
  return new NextRequest(`http://localhost${path}`, { headers: { cookie: cookieHeader(cookies), "x-real-ip": `198.19.${++counter % 200}.${(counter % 250) + 1}`, ...headers } });
}

async function signup(): Promise<{ cookies: Record<string, string>; userId: string; email: string }> {
  const email = `secapp${++counter}@example.com`;
  const res = await signupPOST(
    new NextRequest("http://localhost/api/auth/signup", {
      method: "POST",
      headers: { "content-type": "application/json", "x-real-ip": `203.0.${counter % 200}.${(counter % 250) + 1}`, "user-agent": "Mozilla/5.0 Chrome/131.0 Mac OS X" },
      body: JSON.stringify({ name: "Ada", email, password: "correct horse battery" }),
    }),
  );
  expect(res.status).toBe(201);
  const data = (await res.json()) as { account: { id: string } };
  return { cookies: cookiesFrom(res), userId: data.account.id, email };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

beforeEach(() => {
  __resetMemoryForTests();
  vi.stubEnv("HIBP_API_KEY", "");
  vi.stubEnv("VIRUSTOTAL_API_KEY", "");
  vi.stubEnv("RESEND_API_KEY", "");
  vi.stubEnv("DEVICE_CONFIRM_WEBHOOK_URL", "");
  vi.stubEnv("VAPID_PUBLIC_KEY", "");
  vi.stubEnv("VAPID_PRIVATE_KEY", "");
  vi.stubEnv("VAPID_SUBJECT", "");
  vi.stubEnv("CRON_SECRET", "");
  vi.stubEnv("GOOGLE_SAFE_BROWSING_API_KEY", "");
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const HASH = "a".repeat(64);

describe("GET /api/security/overview", () => {
  it("requires a session", async () => {
    expect((await overviewGET(get("/api/security/overview"))).status).toBe(401);
  });

  it("returns no fake score on an empty account, then scores real events", async () => {
    const { cookies, userId, email } = await signup();
    const empty = await (await overviewGET(get("/api/security/overview", cookies))).json();
    expect(empty.ok).toBe(true);
    expect(empty.account.email).toBe(email);
    expect(empty.score.score).toBeNull();
    expect(empty.score.grade).toBe("no_data");
    expect(empty.alerts).toEqual([]);
    expect(empty.timeline).toEqual([]);
    expect(empty.configured).toEqual({ hibp: false, virustotal: false, push: false });

    const store = getStore();
    await store.logSecurityEvent({ userId, at: Date.now(), kind: "link.scan.avoid", severity: "warn", title: "Caution link", detail: "One caution link." });
    await store.logSecurityEvent({ userId, at: Date.now(), kind: "gmail.flagged", severity: "danger", title: "Dangerous email held", detail: "A message was held." });
    const after = await (await overviewGET(get("/api/security/overview", cookies))).json();
    expect(after.score.factors.find((f: { id: string }) => f.id === "gmail").penalty).toBe(40);
    expect(after.score.factors.find((f: { id: string }) => f.id === "links").penalty).toBe(30);
    expect(after.score.score).toBe(30);
    expect(after.alerts).toHaveLength(2);
    expect(after.alerts.some((a: { title: string }) => a.title === "Dangerous email held")).toBe(true);
    expect(after.timeline).toHaveLength(2);
    expect(after.score.explanation.at(-1)).toContain("100 − 70 points");
  });
});

describe("GET /api/security/password/range", () => {
  it("validates the prefix and returns only the 5-character range", async () => {
    expect((await rangeGET(get("/api/security/password/range"))).status).toBe(400);
    expect((await rangeGET(get("/api/security/password/range?prefix=A94A"))).status).toBe(400);
    expect((await rangeGET(get("/api/security/password/range?prefix=ZZZZZ"))).status).toBe(400);

    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toBe("https://api.pwnedpasswords.com/range/5BAA6");
      expect((init?.headers as Record<string, string>)["Add-Padding"]).toBe("true");
      return new Response("1E4C9B93F3F0682250B6CF8331B7EE68FD8:123\r\n003D68EB55068C33ACE09247EE4C639306B:3", { status: 200 });
    });
    vi.stubGlobal("fetch", fetcher);
    const res = await rangeGET(get("/api/security/password/range?prefix=5baa6"));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.ok).toBe(true);
    expect(body.prefix).toBe("5BAA6");
    expect(body.range).toContain("1E4C9B93F3F0682250B6CF8331B7EE68FD8:123");
  });

  it("reports upstream rate limits and failures", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 429 })));
    const limited = await rangeGET(get("/api/security/password/range?prefix=5BAA6"));
    expect(limited.status).toBe(429);
    expect((await limited.json()).error).toMatch(/rate limiting/);
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 500 })));
    const failed = await rangeGET(get("/api/security/password/range?prefix=5BAA6"));
    expect(failed.status).toBe(502);
  });
});

describe("POST /api/security/password/record", () => {
  it("requires a session and records outcomes without ever storing a password", async () => {
    expect((await recordPOST(post("/api/security/password/record", { strength: 3, pwned: false, breachedCount: 0 }))).status).toBe(401);
    const { cookies, userId } = await signup();
    expect((await recordPOST(post("/api/security/password/record", { strength: 9, pwned: false, breachedCount: 0 }, cookies))).status).toBe(400);

    const secret = "ShouldNeverAppear123!";
    const compromised = await recordPOST(post("/api/security/password/record", { strength: 1, pwned: true, breachedCount: 4200, password: secret }, cookies));
    expect(compromised.status).toBe(200);
    expect((await compromised.json()).recorded).toBe("compromised");
    expect((await (await recordPOST(post("/api/security/password/record", { strength: 1, pwned: false, breachedCount: 0 }, cookies))).json()).recorded).toBe("weak");
    expect((await (await recordPOST(post("/api/security/password/record", { strength: 4, pwned: false, breachedCount: 0 }, cookies))).json()).recorded).toBe("strong");

    const events = await getStore().securityEventsForUser(userId, 50);
    expect(events.map((e) => e.kind).sort()).toEqual(["password.compromised", "password.strong", "password.weak"]);
    expect(JSON.stringify(events)).not.toContain(secret);
    expect(JSON.stringify(events)).not.toContain("password=");

    const overview = await (await overviewGET(get("/api/security/overview", cookies))).json();
    expect(overview.alerts.some((a: { kind: string }) => a.kind === "password.compromised")).toBe(true);
    expect(overview.score.factors.find((f: { id: string }) => f.id === "passwords").penalty).toBe(25);
    expect(overview.score.score).toBe(75);
  });
});

describe("breach monitor routes", () => {
  it("requires a session on every route", async () => {
    expect((await monitorsGET(get("/api/security/breach-monitors"))).status).toBe(401);
    expect((await monitorsPOST(post("/api/security/breach-monitors", { email: "a@b.co" }))).status).toBe(401);
    expect((await verifyPOST(post("/api/security/breach-monitors/verify", { email: "a@b.co", code: "123456" }))).status).toBe(401);
    expect((await checkPOST(post("/api/security/breach-monitors/check", { id: "x" }))).status).toBe(401);
    expect((await removePOST(post("/api/security/breach-monitors/remove", { id: "x" }))).status).toBe(401);
  });

  it("reports not configured without HIBP_API_KEY and validates emails", async () => {
    const { cookies, userId } = await signup();
    const list = await (await monitorsGET(get("/api/security/breach-monitors", cookies))).json();
    expect(list.ok).toBe(true);
    expect(list.configured).toBe(false);
    expect(list.mailConfigured).toBe(false);
    expect(list.monitors).toEqual([]);

    const bad = await monitorsPOST(post("/api/security/breach-monitors", { email: "not-an-email" }, cookies));
    expect(bad.status).toBe(400);

    const noMail = await monitorsPOST(post("/api/security/breach-monitors", { email: "other@example.com" }, cookies));
    expect(noMail.status).toBe(503);
    const noMailBody = await noMail.json();
    expect(noMailBody.code).toBe("mail_not_configured");
    expect(noMailBody.error).toMatch(/isn't configured/);
    expect(await getStore().breachMonitorsForUser(userId)).toEqual([]);
  });

  it("auto-verifies the signed-in email and flags real HIBP breaches", async () => {
    vi.stubEnv("HIBP_API_KEY", "hibp-key");
    const { cookies, userId, email } = await signup();
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toContain("https://haveibeenpwned.com/api/v3/breachedaccount/" + encodeURIComponent(email));
      expect((init?.headers as Record<string, string>)["hibp-api-key"]).toBe("hibp-key");
      return jsonResponse([{ Title: "Adobe", BreachDate: "2013-10-04", Domain: "adobe.com" }]);
    });
    vi.stubGlobal("fetch", fetcher);

    const res = await monitorsPOST(post("/api/security/breach-monitors", { email: email.toUpperCase() }, cookies));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.verified).toBe(true);
    expect(body.method).toBe("account");
    expect(body.monitor.verified).toBe(true);
    expect(body.monitor.verdict).toBe("flagged");
    expect(body.monitor.breaches).toEqual([{ name: "Adobe", date: "2013-10-04", domain: "adobe.com" }]);
    expect(body.report.verdict).toBe("flagged");
    expect(JSON.stringify(body.monitor)).not.toContain("codeHash");

    const list = await (await monitorsGET(get("/api/security/breach-monitors", cookies))).json();
    expect(list.configured).toBe(true);
    expect(list.monitors).toHaveLength(1);
    expect(list.monitors[0].email).toBe(email);

    const overview = await (await overviewGET(get("/api/security/overview", cookies))).json();
    expect(overview.alerts.some((a: { kind: string }) => a.kind === "breach.found")).toBe(true);
    expect(overview.score.factors.find((f: { id: string }) => f.id === "breaches").penalty).toBe(25);
    expect(overview.score.score).toBe(75);

    // Adding the same email again is idempotent.
    const again = await (await monitorsPOST(post("/api/security/breach-monitors", { email }, cookies))).json();
    expect(again.alreadyVerified).toBe(true);
    expect((await getStore().breachMonitorsForUser(userId)).length).toBe(1);
  });

  it("reports not configured on manual checks, then checks safely and removes", async () => {
    const { cookies, userId, email } = await signup();
    const added = await (await monitorsPOST(post("/api/security/breach-monitors", { email }, cookies))).json();
    expect(added.verified).toBe(true);
    expect(added.configured).toBe(false);
    expect(added.report).toBeNull();
    const id = added.monitor.id as string;

    const notConfigured = await checkPOST(post("/api/security/breach-monitors/check", { id }, cookies));
    expect(notConfigured.status).toBe(503);
    expect((await notConfigured.json()).code).toBe("hibp_not_configured");

    vi.stubEnv("HIBP_API_KEY", "hibp-key");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 404 })));
    const checked = await checkPOST(post("/api/security/breach-monitors/check", { id }, cookies));
    expect(checked.status).toBe(200);
    const checkedBody = await checked.json();
    expect(checkedBody.report.verdict).toBe("safe");
    expect(checkedBody.monitor.verdict).toBe("safe");
    expect(checkedBody.monitor.lastCheckedAt).toBeGreaterThan(0);
    expect(checkedBody.newBreaches).toEqual([]);

    const removed = await removePOST(post("/api/security/breach-monitors/remove", { id }, cookies));
    expect(removed.status).toBe(200);
    expect(await getStore().breachMonitorsForUser(userId)).toEqual([]);
    const events = await getStore().securityEventsForUser(userId, 50);
    expect(events.some((e) => e.kind === "breach.removed")).toBe(true);
  });

  it("emails a code for other addresses, verifies it, and rejects wrong or expired codes", async () => {
    const { cookies, userId } = await signup();
    vi.stubEnv("RESEND_API_KEY", "re_test_key");
    let sentCode = "";
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === "https://api.resend.com/emails") {
        const body = JSON.parse(String(init?.body)) as { text: string; to: string[] };
        const match = /code is (\d{6})/.exec(body.text);
        sentCode = match ? match[1]! : "";
        expect(body.to).toEqual(["owned@example.com"]);
        return jsonResponse({ id: "email_1" });
      }
      throw new Error("unexpected fetch " + String(input));
    });
    vi.stubGlobal("fetch", fetcher);

    const added = await monitorsPOST(post("/api/security/breach-monitors", { email: "owned@example.com" }, cookies));
    expect(added.status).toBe(200);
    const addedBody = await added.json();
    expect(addedBody.verification).toBe("code_sent");
    expect(addedBody.monitor.pending).toBe(true);
    expect(addedBody.monitor.verified).toBe(false);
    expect(sentCode).toMatch(/^\d{6}$/);
    const monitor = (await getStore().breachMonitorsForUser(userId))[0]!;
    // Only the hash of the code is stored, never the code itself.
    expect(monitor.codeHash).not.toBe(sentCode);
    expect(monitor.verified).toBe(false);

    const wrongCode = sentCode === "000000" ? "111111" : "000000";
    const wrong = await verifyPOST(post("/api/security/breach-monitors/verify", { email: "owned@example.com", code: wrongCode }, cookies));
    expect(wrong.status).toBe(400);
    expect((await wrong.json()).error).toMatch(/not correct/);
    expect((await getStore().breachMonitorsForUser(userId))[0]!.codeAttempts).toBe(1);

    // Expired code is refused.
    await getStore().updateBreachMonitor(userId, monitor.id, { codeExpiresAt: Date.now() - 1000 });
    const expired = await verifyPOST(post("/api/security/breach-monitors/verify", { email: "owned@example.com", code: sentCode }, cookies));
    expect(expired.status).toBe(400);
    expect((await expired.json()).error).toMatch(/expired/);

    // Fresh code verifies.
    await monitorsPOST(post("/api/security/breach-monitors", { email: "owned@example.com" }, cookies));
    const verified = await verifyPOST(post("/api/security/breach-monitors/verify", { email: "owned@example.com", code: sentCode }, cookies));
    expect(verified.status).toBe(200);
    const verifiedBody = await verified.json();
    expect(verifiedBody.verified).toBe(true);
    expect(verifiedBody.configured).toBe(false);
    const after = (await getStore().breachMonitorsForUser(userId))[0]!;
    expect(after.verified).toBe(true);
    expect(after.method).toBe("email_code");
    expect(after.codeHash).toBe("");
    const events = await getStore().securityEventsForUser(userId, 50);
    expect(events.some((e) => e.kind === "breach.verified")).toBe(true);
  });
});

describe("POST /api/security/file-hash", () => {
  it("requires a session and validates the hash", async () => {
    expect((await filePOST(post("/api/security/file-hash", { sha256: HASH }))).status).toBe(401);
    const { cookies } = await signup();
    expect((await filePOST(post("/api/security/file-hash", { sha256: "not-a-hash" }, cookies))).status).toBe(400);
    expect((await filePOST(post("/api/security/file-hash", { sha256: "A".repeat(64) }, cookies))).status).toBe(400);
  });

  it("reports not configured without VIRUSTOTAL_API_KEY, then looks the hash up", async () => {
    const { cookies, userId } = await signup();
    const notConfigured = await (await filePOST(post("/api/security/file-hash", { sha256: HASH }, cookies))).json();
    expect(notConfigured.ok).toBe(true);
    expect(notConfigured.configured).toBe(false);
    expect(notConfigured.result.status).toBe("not_configured");
    expect(notConfigured.result.detail).toMatch(/not configured/);
    expect(notConfigured.result.hash).toBe(HASH);

    vi.stubEnv("VIRUSTOTAL_API_KEY", "vt-key");
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toBe(`https://www.virustotal.com/api/v3/files/${HASH}`);
      expect((init?.headers as Record<string, string>)["x-apikey"]).toBe("vt-key");
      return jsonResponse({ data: { attributes: { last_analysis_stats: { malicious: 3, undetected: 7 } } } });
    });
    vi.stubGlobal("fetch", fetcher);
    const flagged = await (await filePOST(post("/api/security/file-hash", { sha256: HASH }, cookies))).json();
    expect(flagged.configured).toBe(true);
    expect(flagged.result.status).toBe("malicious");
    expect(flagged.result.malicious).toBe(3);
    expect(flagged.result.total).toBe(10);
    expect(flagged.result.detail).toContain("3 of 10 engines");

    const events = await getStore().securityEventsForUser(userId, 50);
    expect(events.some((e) => e.kind === "file.scan" && e.severity === "danger")).toBe(true);
    const overview = await (await overviewGET(get("/api/security/overview", cookies))).json();
    expect(overview.alerts.some((a: { title: string }) => a.title === "File hash flagged as malicious")).toBe(true);
  });
});

describe("POST /api/security/website-check", () => {
  it("requires a session and validates the domain", async () => {
    expect((await sitePOST(post("/api/security/website-check", { domain: "example.com" }))).status).toBe(401);
    const { cookies } = await signup();
    expect((await sitePOST(post("/api/security/website-check", { domain: "" }, cookies))).status).toBe(400);
    expect((await sitePOST(post("/api/security/website-check", { domain: "   " }, cookies))).status).toBe(400);
  });

  it("blocks private and local hosts before any network request", async () => {
    const { cookies, userId } = await signup();
    const fetcher = vi.fn(async () => {
      throw new Error("the SSRF guard must block before fetch");
    });
    vi.stubGlobal("fetch", fetcher);
    for (const domain of ["localhost", "127.0.0.1", "169.254.169.254", "printer.local", "http://10.0.0.5/", "not a domain", "user:pass@example.com"]) {
      const res = await sitePOST(post("/api/security/website-check", { domain }, cookies));
      // 400 from the domain/SSRF guard; 403 when the request-body guard rejects a metadata address first.
      expect([400, 403], domain).toContain(res.status);
      const body = await res.json();
      expect(body.ok).toBe(false);
      expect(body.error.length, domain).toBeGreaterThan(5);
    }
    expect(fetcher).not.toHaveBeenCalled();
    expect(await getStore().securityEventsForUser(userId, 10)).toEqual([]);
  });
});

describe("POST /api/extension/events", () => {
  it("requires a session and validates the batch", async () => {
    expect((await extPOST(post("/api/extension/events", { events: [{ type: "scan", host: "example.com" }] }))).status).toBe(401);
    const { cookies } = await signup();
    expect((await extPOST(post("/api/extension/events", { events: [] }, cookies))).status).toBe(400);
    expect((await extPOST(post("/api/extension/events", { events: [{ type: "nope", host: "example.com" }] }, cookies))).status).toBe(400);
  });

  it("records scans and blocks in history and alerts, and skips private hosts", async () => {
    const { cookies, userId } = await signup();
    const res = await extPOST(
      post(
        "/api/extension/events",
        {
          events: [
            { type: "scan", verdict: "safe", host: "example.com" },
            { type: "scan", verdict: "avoid", host: "evil.example" },
            { type: "block", verdict: "avoid", host: "phish.example" },
            { type: "warning", verdict: "avoid", host: "warned.example" },
            { type: "scan", verdict: "safe", host: "localhost" },
            { type: "scan", verdict: "safe", host: "192.168.1.1" },
          ],
        },
        cookies,
      ),
    );
    expect(res.status).toBe(200);
    expect((await res.json()).recorded).toBe(4);

    const events = await getStore().securityEventsForUser(userId, 50);
    expect(events.map((e) => e.kind).sort()).toEqual(["extension.block", "extension.block", "extension.scan.avoid", "extension.scan.safe"]);
    expect(events.find((e) => e.kind === "extension.block" && e.title.includes("Blocked"))?.title).toBe("Blocked phish.example");

    const overview = await (await overviewGET(get("/api/security/overview", cookies))).json();
    expect(overview.timeline.length).toBe(4);
    expect(overview.alerts.some((a: { title: string }) => a.title === "Blocked phish.example")).toBe(true);
    expect(overview.alerts.some((a: { title: string }) => a.title === "Extension flagged evil.example")).toBe(true);
    // scans = 2 (safe + avoid), blocked = 2 (block + warning) -> round(30 * 2 / 4) = 15
    expect(overview.score.factors.find((f: { id: string }) => f.id === "extension").penalty).toBe(15);
    expect(overview.score.score).toBe(85);
  });
});

describe("push routes", () => {
  it("serves the public VAPID key only when configured", async () => {
    const off = await (await pushKeyGET(get("/api/push/key"))).json();
    expect(off).toEqual({ ok: true, configured: false, publicKey: null });
    vi.stubEnv("VAPID_PUBLIC_KEY", "public-vapid-key");
    vi.stubEnv("VAPID_PRIVATE_KEY", "private-vapid-key");
    const on = await (await pushKeyGET(get("/api/push/key"))).json();
    expect(on).toEqual({ ok: true, configured: true, publicKey: "public-vapid-key" });
    expect(JSON.stringify(on)).not.toContain("private-vapid-key");
  });

  it("validates, stores and removes subscriptions for the signed-in user", async () => {
    const { cookies, userId } = await signup();
    const sub = { endpoint: "https://push.example/abc", keys: { p256dh: "k".repeat(64), auth: "a".repeat(20) } };
    expect((await pushSubPOST(post("/api/push/subscribe", sub))).status).toBe(401);
    const notConfigured = await pushSubPOST(post("/api/push/subscribe", sub, cookies));
    expect(notConfigured.status).toBe(503);
    expect((await notConfigured.json()).code).toBe("push_not_configured");

    vi.stubEnv("VAPID_PUBLIC_KEY", "public-vapid-key");
    vi.stubEnv("VAPID_PRIVATE_KEY", "private-vapid-key");
    expect((await pushSubPOST(post("/api/push/subscribe", { ...sub, endpoint: "http://insecure.example/x" }, cookies))).status).toBe(400);
    expect((await pushSubPOST(post("/api/push/subscribe", { ...sub, keys: { p256dh: "short", auth: "a".repeat(20) } }, cookies))).status).toBe(400);
    expect((await pushSubPOST(post("/api/push/subscribe", sub, cookies))).status).toBe(200);
    expect((await pushSubPOST(post("/api/push/subscribe", sub, cookies))).status).toBe(200);
    expect(await getStore().pushSubscriptionsForUser(userId)).toHaveLength(1);

    expect((await pushUnsubPOST(post("/api/push/unsubscribe", { endpoint: "https://push.example/other" }, cookies))).status).toBe(200);
    expect(await getStore().pushSubscriptionsForUser(userId)).toHaveLength(1);
    expect((await pushUnsubPOST(post("/api/push/unsubscribe", { endpoint: sub.endpoint }, cookies))).status).toBe(200);
    expect(await getStore().pushSubscriptionsForUser(userId)).toHaveLength(0);
  });

  it("guards /api/push/send with CRON_SECRET and sends to the requested user only", async () => {
    const { userId } = await signup();
    const payload = { userId, payload: { title: "New breach found", body: "Adobe", url: "/security/breach", kind: "breach" } };
    expect((await pushSendPOST(post("/api/push/send", payload))).status).toBe(503);
    vi.stubEnv("CRON_SECRET", "cron-secret-value");
    expect((await pushSendPOST(post("/api/push/send", payload, {}, { authorization: "Bearer wrong" }))).status).toBe(401);
    vi.stubEnv("VAPID_PUBLIC_KEY", "public-vapid-key");
    vi.stubEnv("VAPID_PRIVATE_KEY", "private-vapid-key");
    expect((await pushSendPOST(post("/api/push/send", { userId, payload: { title: "", body: "" } }, {}, { authorization: "Bearer cron-secret-value" }))).status).toBe(400);
    const ok = await pushSendPOST(post("/api/push/send", payload, {}, { authorization: "Bearer cron-secret-value" }));
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ ok: true, configured: true, sent: 0, removed: 0, failed: 0 });
  });
});
