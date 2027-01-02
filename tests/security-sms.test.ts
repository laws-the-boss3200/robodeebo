import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { __resetMemoryForTests } from "@/lib/mesh";
import {
  SMS_CONSENT_TEXT,
  SMS_CONSENT_VERSION,
  SMS_MAX_CODE_ATTEMPTS,
  SMS_OPT_OUT_KEYWORDS,
  generateSmsCode,
  hashSmsCode,
  maskPhone,
  normalizePhone,
  parseSmsKeyword,
  publicSmsSettings,
  smsAlertParameters,
  smsCodeExpired,
  smsCodeMatches,
  smsConfigFromEnv,
  smsConfigured,
  smsTemplateId,
} from "@/lib/security/sms";
import { sendSmsAlertToUser } from "@/lib/security/sms-send";
import { __resetWebhookDedupeForTests, signSentWebhook, verifySentWebhookSignature } from "@/lib/security/sms-webhook";
import { getStore, type SmsSettingsRow } from "@/lib/workspace/store";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { GET as smsSettingsGET } from "@/app/api/sms/settings/route";
import { POST as smsPhonePOST } from "@/app/api/sms/phone/route";
import { POST as smsVerifyPOST } from "@/app/api/sms/verify/route";
import { POST as smsConsentPOST } from "@/app/api/sms/consent/route";
import { POST as smsSendPOST } from "@/app/api/sms/send/route";
import { POST as smsWebhookPOST } from "@/app/api/sms/webhook/route";
import { POST as extPOST } from "@/app/api/extension/events/route";

interface SentCall {
  to: string[];
  channel: string[];
  template: { id: string; parameters: Record<string, string> };
}

const sentMock = vi.hoisted(() => {
  const state = { calls: [] as SentCall[], mode: "ok" as "ok" | "fail" };
  const client = {
    messages: {
      send: vi.fn(async (params: SentCall) => {
        state.calls.push(params);
        if (state.mode === "fail") throw new Error("sent.dm unavailable");
        return { success: true, data: { recipients: [{ message_id: `msg_${state.calls.length}` }] } };
      }),
    },
  };
  return { state, client };
});

vi.mock("@/lib/security/sent", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/security/sent")>();
  return { ...actual, createSentClient: vi.fn(() => sentMock.client) };
});

const WEBHOOK_SECRET = `whsec_${Buffer.from("robodeebo-test-webhook-secret-32").toString("base64")}`;
const SENT_ENV = {
  SENT_DM_API_KEY: "sk_test_sentdm",
  SENT_DM_TEMPLATE_BREACH: "tpl_breach",
  SENT_DM_TEMPLATE_THREAT: "tpl_threat",
  SENT_DM_TEMPLATE_VERIFY: "tpl_verify",
  SENT_DM_WEBHOOK_SECRET: WEBHOOK_SECRET,
};

let counter = 0;
function ip(): string {
  counter += 1;
  return `198.18.${counter % 200}.${(counter % 250) + 1}`;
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

function cookieHeader(cookies: Record<string, string>): string {
  return Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
}

function post(path: string, body: unknown, cookies: Record<string, string> = {}, headers: Record<string, string> = {}) {
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": ip(), cookie: cookieHeader(cookies), ...headers },
    body: JSON.stringify(body),
  });
}

function get(path: string, cookies: Record<string, string> = {}) {
  return new NextRequest(`http://localhost${path}`, { headers: { cookie: cookieHeader(cookies), "x-real-ip": ip() } });
}

async function signup(): Promise<{ cookies: Record<string, string>; userId: string; email: string }> {
  const email = `sms${++counter}@example.com`;
  const res = await signupPOST(
    new NextRequest("http://localhost/api/auth/signup", {
      method: "POST",
      headers: { "content-type": "application/json", "x-real-ip": ip(), "user-agent": "Mozilla/5.0 Chrome/131.0 Mac OS X" },
      body: JSON.stringify({ name: "Ada", email, password: "correct horse battery" }),
    }),
  );
  expect(res.status, await res.clone().text()).toBe(201);
  const data = (await res.json()) as { account: { id: string } };
  return { cookies: cookiesFrom(res), userId: data.account.id, email };
}

function smsRow(userId: string, overrides: Partial<SmsSettingsRow> = {}): SmsSettingsRow {
  return {
    userId,
    phone: "+14155551234",
    verified: true,
    verifiedAt: 1,
    optIn: true,
    optInAt: 1,
    consentVersion: SMS_CONSENT_VERSION,
    alertBreach: true,
    alertGmail: true,
    alertBlocked: true,
    codeHash: "",
    codeExpiresAt: 0,
    codeAttempts: 0,
    lastSentAt: 0,
    lastMessageId: "",
    lastDeliveryStatus: "",
    lastKeyword: "",
    lastKeywordAt: 0,
    updatedAt: 1,
    ...overrides,
  };
}

async function optInUser(overrides: Partial<SmsSettingsRow> = {}): Promise<{ userId: string; cookies: Record<string, string> }> {
  const { cookies, userId } = await signup();
  await getStore().saveSmsSettings(smsRow(userId, overrides));
  return { userId, cookies };
}

function webhookReq(rawBody: string, opts: { id?: string; ts?: number; secret?: string; signature?: string } = {}) {
  const id = opts.id ?? `evt_${++counter}`;
  const ts = opts.ts ?? Math.floor(Date.now() / 1000);
  const secret = opts.secret ?? WEBHOOK_SECRET;
  const signature = opts.signature ?? signSentWebhook({ id, timestamp: ts, rawBody, secret });
  return new NextRequest("http://localhost/api/sms/webhook", {
    method: "POST",
    headers: { "content-type": "application/json", "webhook-id": id, "webhook-timestamp": String(ts), "webhook-signature": signature, "x-real-ip": ip() },
    body: rawBody,
  });
}

beforeEach(() => {
  __resetMemoryForTests();
  __resetWebhookDedupeForTests();
  sentMock.state.calls.length = 0;
  sentMock.state.mode = "ok";
  vi.stubEnv("SENT_DM_API_KEY", "");
  vi.stubEnv("SENT_DM_TEMPLATE_BREACH", "");
  vi.stubEnv("SENT_DM_TEMPLATE_THREAT", "");
  vi.stubEnv("SENT_DM_TEMPLATE_VERIFY", "");
  vi.stubEnv("SENT_DM_WEBHOOK_SECRET", "");
  vi.stubEnv("SENT_DM_VERIFY_PARAM", "");
  vi.stubEnv("SENT_DM_CHANNELS", "");
  vi.stubEnv("CRON_SECRET", "");
  vi.stubEnv("VAPID_PUBLIC_KEY", "");
  vi.stubEnv("VAPID_PRIVATE_KEY", "");
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("Sent.dm configuration and templates", () => {
  it("is not configured until every needed Sent.dm value is set", () => {
    expect(smsConfigured({})).toBe(false);
    expect(smsConfigFromEnv(SENT_ENV)).toMatchObject({ templateBreach: "tpl_breach", templateThreat: "tpl_threat", templateVerify: "tpl_verify", verifyParam: "code", channels: ["sms"] });
    for (const key of Object.keys(SENT_ENV)) {
      expect(smsConfigured({ ...SENT_ENV, [key]: "" }), key).toBe(false);
    }
    expect(smsConfigFromEnv({ ...SENT_ENV, SENT_DM_VERIFY_PARAM: "var_1" })?.verifyParam).toBe("var_1");
    expect(smsConfigFromEnv({ ...SENT_ENV, SENT_DM_VERIFY_PARAM: "bad key!" })?.verifyParam).toBe("code");
    expect(smsConfigFromEnv({ ...SENT_ENV, SENT_DM_CHANNELS: "sms,whatsapp" })?.channels).toEqual(["sms", "whatsapp"]);
    expect(smsConfigFromEnv({ ...SENT_ENV, SENT_DM_CHANNELS: "whatsapp" })?.channels).toEqual(["whatsapp"]);
    expect(smsConfigFromEnv({ ...SENT_ENV, SENT_DM_CHANNELS: "bogus" })?.channels).toEqual(["sms"]);
  });

  it("sends breach alerts with the breach template and Gmail/blocked alerts with the threat template, count only", () => {
    const config = smsConfigFromEnv(SENT_ENV)!;
    expect(smsTemplateId("breach", config)).toBe("tpl_breach");
    expect(smsTemplateId("gmail", config)).toBe("tpl_threat");
    expect(smsTemplateId("blocked", config)).toBe("tpl_threat");
    expect(smsAlertParameters(3)).toEqual({ count: "3" });
    expect(smsAlertParameters(0)).toEqual({ count: "1" });
    expect(smsAlertParameters(500)).toEqual({ count: "99" });
    expect(smsAlertParameters("2")).toEqual({ count: "2" });
    expect(JSON.stringify(smsAlertParameters(4))).not.toContain("@");
  });
});

describe("phone, consent and verification helpers", () => {
  it("normalizes international phone numbers and masks all but the last 4 digits", () => {
    expect(normalizePhone("+1 (415) 555-1234")).toBe("+14155551234");
    expect(normalizePhone(" +44 7700 900123 ")).toBe("+447700900123");
    expect(normalizePhone("0014155551234")).toBe("+14155551234");
    for (const bad of ["555-1234", "abc", "+1234", "+0123456789", "+1234567890123456", "", null, undefined, 12345]) {
      expect(normalizePhone(bad), String(bad)).toBeNull();
    }
    expect(maskPhone("+14155551234")).toBe("+••••1234");
    expect(maskPhone("+14155551234")).not.toContain("415");
    expect(maskPhone("+14155551234")).not.toContain("555");
  });

  it("carries clear consent wording with STOP opt-out", () => {
    expect(SMS_CONSENT_TEXT).toContain("I agree to receive automated security alert text messages from Robo Deebo");
    expect(SMS_CONSENT_TEXT).toContain("Reply STOP to opt out");
    expect(SMS_CONSENT_TEXT).toContain("Message frequency varies");
    expect(SMS_CONSENT_TEXT).toContain("Message and data rates may apply");
    expect(SMS_OPT_OUT_KEYWORDS.has("STOP")).toBe(true);
  });

  it("generates 6-digit codes, stores only hashes and checks expiry", async () => {
    const code = generateSmsCode();
    expect(code).toMatch(/^\d{6}$/);
    const hash = await hashSmsCode(code, "u1", "+14155551234");
    expect(hash).not.toBe(code);
    expect(hash).toHaveLength(64);
    expect(await smsCodeMatches(code, "u1", "+14155551234", hash)).toBe(true);
    expect(await smsCodeMatches(code, "u2", "+14155551234", hash)).toBe(false);
    expect(await smsCodeMatches(code, "u1", "+14155559999", hash)).toBe(false);
    expect(await smsCodeMatches("000000", "u1", "+14155551234", hash)).toBe(false);
    expect(await smsCodeMatches(code, "u1", "+14155551234", "")).toBe(false);
    expect(smsCodeExpired(1000, 1000)).toBe(true);
    expect(smsCodeExpired(2000, 1000)).toBe(false);
    expect(SMS_MAX_CODE_ATTEMPTS).toBe(5);
  });

  it("matches whole STOP-style keywords only", () => {
    expect(parseSmsKeyword(" stop ")).toEqual({ keyword: "opt_out", matched: "STOP" });
    expect(parseSmsKeyword("Unsubscribe")).toEqual({ keyword: "opt_out", matched: "UNSUBSCRIBE" });
    expect(parseSmsKeyword("START")).toEqual({ keyword: "opt_in", matched: "START" });
    expect(parseSmsKeyword("help")).toEqual({ keyword: "help", matched: "HELP" });
    expect(parseSmsKeyword("please stop texting me")).toEqual({ keyword: null, matched: "" });
    expect(parseSmsKeyword("")).toEqual({ keyword: null, matched: "" });
    expect(parseSmsKeyword(null)).toEqual({ keyword: null, matched: "" });
  });

  it("returns a masked public view with no code hash or attempts", () => {
    const view = publicSmsSettings(smsRow("u1", { codeHash: "secret-hash", codeAttempts: 3 }));
    expect(view).not.toBeNull();
    expect(view!.phone).toBe("+••••1234");
    expect(view).toMatchObject({ verified: true, pending: false, optIn: true, alertBreach: true, alertGmail: true, alertBlocked: true });
    expect(JSON.stringify(view)).not.toContain("secret-hash");
    expect(JSON.stringify(view)).not.toContain("14155551234");
    expect(publicSmsSettings(null)).toBeNull();
    expect(publicSmsSettings(smsRow("u1", { phone: "" }))).toBeNull();
  });
});

describe("Sent.dm webhook signature verification", () => {
  const body = JSON.stringify({ field: "message", event: "message.delivered", payload: { message_status: "DELIVERED" } });
  const now = 1_800_000_000_000;
  const ts = String(Math.floor(now / 1000));

  it("accepts a valid Standard Webhooks signature and rejects tampering or a stale timestamp", () => {
    const signature = signSentWebhook({ id: "evt_1", timestamp: ts, rawBody: body, secret: WEBHOOK_SECRET });
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_1", timestamp: ts, signature }, secret: WEBHOOK_SECRET, now }).ok).toBe(true);
    expect(verifySentWebhookSignature({ rawBody: body + " ", headers: { id: "evt_1", timestamp: ts, signature }, secret: WEBHOOK_SECRET, now }).reason).toBe("bad_signature");
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_2", timestamp: ts, signature }, secret: WEBHOOK_SECRET, now }).reason).toBe("bad_signature");
    const otherSecret = `whsec_${Buffer.from("another-secret-value-for-tests-32").toString("base64")}`;
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_1", timestamp: ts, signature }, secret: otherSecret, now }).ok).toBe(false);
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_1", timestamp: ts, signature }, secret: WEBHOOK_SECRET, now: now + 301_000 }).reason).toBe("stale_timestamp");
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_1", timestamp: "soon", signature }, secret: WEBHOOK_SECRET, now }).reason).toBe("bad_timestamp");
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "", timestamp: ts, signature }, secret: WEBHOOK_SECRET, now }).reason).toBe("missing_headers");
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_1", timestamp: ts, signature: "" }, secret: WEBHOOK_SECRET, now }).reason).toBe("missing_headers");
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_1", timestamp: ts, signature }, secret: "", now }).reason).toBe("missing_secret");
  });

  it("accepts any matching signature during secret rotation", () => {
    const oldSecret = `whsec_${Buffer.from("old-secret-value-for-rotation-32").toString("base64")}`;
    const oldSig = signSentWebhook({ id: "evt_r", timestamp: ts, rawBody: body, secret: oldSecret });
    const newSig = signSentWebhook({ id: "evt_r", timestamp: ts, rawBody: body, secret: WEBHOOK_SECRET });
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_r", timestamp: ts, signature: `${oldSig} ${newSig}` }, secret: WEBHOOK_SECRET, now }).ok).toBe(true);
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_r", timestamp: ts, signature: `v2,abc ${newSig}` }, secret: WEBHOOK_SECRET, now }).ok).toBe(true);
    expect(verifySentWebhookSignature({ rawBody: body, headers: { id: "evt_r", timestamp: ts, signature: `${oldSig} garbage` }, secret: WEBHOOK_SECRET, now }).ok).toBe(false);
  });
});

describe("sendSmsAlertToUser with a mocked Sent client", () => {
  beforeEach(() => {
    for (const [k, v] of Object.entries(SENT_ENV)) vi.stubEnv(k, v);
  });

  it("does nothing when Sent.dm is not configured", async () => {
    const store = getStore();
    await store.saveSmsSettings(smsRow("u1"));
    const result = await sendSmsAlertToUser({ store, userId: "u1", kind: "breach", count: 2, config: null, client: sentMock.client });
    expect(result).toEqual({ configured: false, sent: false, reason: "not_configured" });
    expect(sentMock.state.calls).toHaveLength(0);
  });

  it("only sends to a verified, opted-in phone with that alert type switched on", async () => {
    const store = getStore();
    await store.saveSmsSettings(smsRow("u_none", { phone: "" }));
    expect((await sendSmsAlertToUser({ store, userId: "u_none", kind: "breach", client: sentMock.client })).reason).toBe("no_phone");
    await store.saveSmsSettings(smsRow("u_unverified", { verified: false }));
    expect((await sendSmsAlertToUser({ store, userId: "u_unverified", kind: "breach", client: sentMock.client })).reason).toBe("not_verified");
    await store.saveSmsSettings(smsRow("u_off", { optIn: false }));
    expect((await sendSmsAlertToUser({ store, userId: "u_off", kind: "breach", client: sentMock.client })).reason).toBe("not_opted_in");
    await store.saveSmsSettings(smsRow("u_toggle", { alertGmail: false }));
    expect((await sendSmsAlertToUser({ store, userId: "u_toggle", kind: "gmail", client: sentMock.client })).reason).toBe("type_off");
    expect((await sendSmsAlertToUser({ store, userId: "u_missing", kind: "breach", client: sentMock.client })).reason).toBe("no_phone");
    expect(sentMock.state.calls).toHaveLength(0);
  });

  it("sends a breach template with only a count: no email, host, phone or secret in the template data", async () => {
    const store = getStore();
    await store.saveSmsSettings(smsRow("u_breach"));
    const result = await sendSmsAlertToUser({ store, userId: "u_breach", kind: "breach", count: 2, client: sentMock.client });
    expect(result).toEqual({ configured: true, sent: true, reason: "sent" });
    expect(sentMock.state.calls).toHaveLength(1);
    const call = sentMock.state.calls[0]!;
    expect(call).toEqual({ to: ["+14155551234"], channel: ["sms"], template: { id: "tpl_breach", parameters: { count: "2" } } });
    expect(JSON.stringify(call.template)).not.toContain("@");
    expect(JSON.stringify(call.template)).not.toContain("14155551234");
    expect(JSON.stringify(call.template)).not.toContain("sk_test_sentdm");
    const saved = (await store.smsSettingsForUser("u_breach"))!;
    expect(saved.lastSentAt).toBeGreaterThan(0);
    expect(saved.lastMessageId).toBe("msg_1");
  });

  it("uses the threat template for Gmail findings and blocked threats, and honours WhatsApp channels", async () => {
    const store = getStore();
    await store.saveSmsSettings(smsRow("u_gmail"));
    expect((await sendSmsAlertToUser({ store, userId: "u_gmail", kind: "gmail", count: 1, client: sentMock.client })).reason).toBe("sent");
    expect((await sendSmsAlertToUser({ store, userId: "u_gmail", kind: "blocked", count: 3, client: sentMock.client })).reason).toBe("sent");
    expect(sentMock.state.calls.map((c) => c.template)).toEqual([
      { id: "tpl_threat", parameters: { count: "1" } },
      { id: "tpl_threat", parameters: { count: "3" } },
    ]);

    const config = smsConfigFromEnv({ ...SENT_ENV, SENT_DM_CHANNELS: "sms,whatsapp" })!;
    await store.saveSmsSettings(smsRow("u_wa"));
    await sendSmsAlertToUser({ store, userId: "u_wa", kind: "blocked", count: 1, config, client: sentMock.client });
    expect(sentMock.state.calls[2]!.channel).toEqual(["sms", "whatsapp"]);
  });

  it("rate-limits sends per user at 5 per burst and leaves other users alone", async () => {
    const store = getStore();
    await store.saveSmsSettings(smsRow("u_a"));
    await store.saveSmsSettings(smsRow("u_b"));
    const now = 1_800_000_000_000;
    for (let i = 0; i < 5; i++) {
      expect((await sendSmsAlertToUser({ store, userId: "u_a", kind: "breach", count: 1, client: sentMock.client, now })).reason).toBe("sent");
    }
    const limited = await sendSmsAlertToUser({ store, userId: "u_a", kind: "breach", count: 1, client: sentMock.client, now });
    expect(limited).toEqual({ configured: true, sent: false, reason: "rate_limited" });
    expect(sentMock.state.calls).toHaveLength(5);
    // A second user still gets their alert.
    expect((await sendSmsAlertToUser({ store, userId: "u_b", kind: "breach", count: 1, client: sentMock.client, now })).reason).toBe("sent");
    expect(sentMock.state.calls).toHaveLength(6);
  });

  it("reports a Sent.dm failure without throwing and does not record a send", async () => {
    const store = getStore();
    await store.saveSmsSettings(smsRow("u_fail"));
    sentMock.state.mode = "fail";
    const result = await sendSmsAlertToUser({ store, userId: "u_fail", kind: "blocked", count: 1, client: sentMock.client });
    expect(result).toEqual({ configured: true, sent: false, reason: "send_failed" });
    const saved = (await store.smsSettingsForUser("u_fail"))!;
    expect(saved.lastSentAt).toBe(0);
    expect(saved.lastMessageId).toBe("");
  });
});

describe("text alert API routes", () => {
  it("reports configured false and settings null without Sent.dm keys, and requires a session for changes", async () => {
    const anon = await (await smsSettingsGET(get("/api/sms/settings"))).json();
    expect(anon).toEqual({ ok: true, configured: false, settings: null });
    for (const [k, v] of Object.entries(SENT_ENV)) vi.stubEnv(k, v);
    const configured = await (await smsSettingsGET(get("/api/sms/settings"))).json();
    expect(configured).toEqual({ ok: true, configured: true, settings: null });

    expect((await smsPhonePOST(post("/api/sms/phone", { phone: "+14155551234" }))).status).toBe(401);
    expect((await smsVerifyPOST(post("/api/sms/verify", { code: "123456" }))).status).toBe(401);
    expect((await smsConsentPOST(post("/api/sms/consent", { optIn: true, breach: true, gmail: true, blocked: false, consent: true }))).status).toBe(401);
  });

  it("refuses phone, verify, consent and send with honest not-configured / auth responses", async () => {
    const { cookies } = await signup();
    const phoneOff = await smsPhonePOST(post("/api/sms/phone", { phone: "+14155551234" }, cookies));
    expect(phoneOff.status).toBe(503);
    expect((await phoneOff.json()).code).toBe("sms_not_configured");
    const verifyOff = await smsVerifyPOST(post("/api/sms/verify", { code: "123456" }, cookies));
    expect(verifyOff.status).toBe(503);
    const consentOff = await smsConsentPOST(post("/api/sms/consent", { optIn: false, breach: true, gmail: true, blocked: true, consent: false }, cookies));
    expect(consentOff.status).toBe(503);
    const sendOff = await smsSendPOST(post("/api/sms/send", { userId: "u1", kind: "breach" }));
    expect(sendOff.status).toBe(503);
    expect(sentMock.state.calls).toHaveLength(0);
  });

  it("verifies a phone, requires explicit consent and toggles, and never returns the full number", async () => {
    for (const [k, v] of Object.entries(SENT_ENV)) vi.stubEnv(k, v);
    const { cookies, userId } = await signup();

    const initial = await (await smsSettingsGET(get("/api/sms/settings", cookies))).json();
    expect(initial).toMatchObject({ ok: true, configured: true, settings: null });

    expect((await smsPhonePOST(post("/api/sms/phone", { phone: "555-1234" }, cookies))).status).toBe(400);
    const fullPhone = "+1 (415) 555-0101";
    const added = await smsPhonePOST(post("/api/sms/phone", { phone: fullPhone }, cookies));
    expect(added.status).toBe(200);
    const addedText = await added.clone().text();
    const addedBody = JSON.parse(addedText);
    expect(addedBody.ok).toBe(true);
    expect(addedBody.verification).toBe("code_sent");
    expect(addedBody.settings).toMatchObject({ phone: "+••••0101", verified: false, pending: true, optIn: false });
    expect(addedText).not.toContain("4155550101");
    expect(addedText).not.toContain("codeHash");
    expect(sentMock.state.calls).toHaveLength(1);
    const verifyCall = sentMock.state.calls[0]!;
    expect(verifyCall.to).toEqual(["+14155550101"]);
    expect(verifyCall.channel).toEqual(["sms"]);
    expect(verifyCall.template.id).toBe("tpl_verify");
    const code = verifyCall.template.parameters.code!;
    expect(code).toMatch(/^\d{6}$/);
    expect(Object.keys(verifyCall.template.parameters)).toEqual(["code"]);
    const stored = (await getStore().smsSettingsForUser(userId))!;
    expect(stored.phone).toBe("+14155550101");
    expect(stored.codeHash).not.toBe(code);
    expect(stored.verified).toBe(false);

    // Consent cannot be saved before verification.
    const early = await smsConsentPOST(post("/api/sms/consent", { optIn: true, breach: true, gmail: true, blocked: true, consent: true }, cookies));
    expect(early.status).toBe(400);
    expect((await early.json()).error).toMatch(/Verify your phone/);

    const wrongCode = code === "000000" ? "111111" : "000000";
    const wrong = await smsVerifyPOST(post("/api/sms/verify", { code: wrongCode }, cookies));
    expect(wrong.status).toBe(400);
    expect((await wrong.json()).error).toMatch(/not correct/);
    expect((await getStore().smsSettingsForUser(userId))!.codeAttempts).toBe(1);
    expect((await smsVerifyPOST(post("/api/sms/verify", { code: "12345" }, cookies))).status).toBe(400);

    const verified = await smsVerifyPOST(post("/api/sms/verify", { code }, cookies));
    expect(verified.status).toBe(200);
    expect((await verified.json()).settings).toMatchObject({ verified: true, optIn: false });
    const verifiedRow = (await getStore().smsSettingsForUser(userId))!;
    expect(verifiedRow.verified).toBe(true);
    expect(verifiedRow.codeHash).toBe("");
    // Verifying the phone is not consent.
    expect(verifiedRow.optIn).toBe(false);

    // Explicit consent is required, with at least one alert type.
    const noConsent = await smsConsentPOST(post("/api/sms/consent", { optIn: true, breach: true, gmail: true, blocked: true, consent: false }, cookies));
    expect(noConsent.status).toBe(400);
    expect((await noConsent.json()).error).toMatch(/consent box/);
    const noTypes = await smsConsentPOST(post("/api/sms/consent", { optIn: true, breach: false, gmail: false, blocked: false, consent: true }, cookies));
    expect(noTypes.status).toBe(400);
    expect((await noTypes.json()).error).toMatch(/at least one alert type/);
    expect((await getStore().smsSettingsForUser(userId))!.optIn).toBe(false);

    const on = await smsConsentPOST(post("/api/sms/consent", { optIn: true, breach: true, gmail: false, blocked: true, consent: true }, cookies));
    expect(on.status).toBe(200);
    const onText = await on.clone().text();
    expect(onText).not.toContain("4155550101");
    const onBody = JSON.parse(onText);
    expect(onBody.settings).toMatchObject({ phone: "+••••0101", verified: true, optIn: true, alertBreach: true, alertGmail: false, alertBlocked: true });
    const opted = (await getStore().smsSettingsForUser(userId))!;
    expect(opted.optIn).toBe(true);
    expect(opted.optInAt).toBeGreaterThan(0);
    expect(opted.consentVersion).toBe(SMS_CONSENT_VERSION);

    const listed = await (await smsSettingsGET(get("/api/sms/settings", cookies))).json();
    expect(listed.settings).toMatchObject({ phone: "+••••0101", verified: true, optIn: true, alertGmail: false });
    expect(JSON.stringify(listed)).not.toContain("4155550101");

    const events = await getStore().securityEventsForUser(userId, 50);
    expect(events.map((e) => e.kind)).toContain("sms.verified");
    expect(events.map((e) => e.kind)).toContain("sms.consent.on");
    expect(JSON.stringify(events)).not.toContain("4155550101");

    // Changing the number drops verification and consent until proven again.
    sentMock.state.calls.length = 0;
    const changed = await smsPhonePOST(post("/api/sms/phone", { phone: "+44 7700 900222" }, cookies));
    expect(changed.status).toBe(200);
    const changedBody = await changed.json();
    expect(changedBody.settings).toMatchObject({ phone: "+••••0222", verified: false, optIn: false });
    const afterChange = (await getStore().smsSettingsForUser(userId))!;
    expect(afterChange.verified).toBe(false);
    expect(afterChange.optIn).toBe(false);
    expect(afterChange.consentVersion).toBe("");
    expect(afterChange.phone).toBe("+447700900222");
    expect(sentMock.state.calls[0]!.to).toEqual(["+447700900222"]);
  });

  it("sends alerts from extension events and the internal route, respecting toggles, opt-out and CRON_SECRET", async () => {
    for (const [k, v] of Object.entries(SENT_ENV)) vi.stubEnv(k, v);
    const { cookies, userId } = await optInUser({ alertBreach: true, alertGmail: true, alertBlocked: true });

    const ext = await extPOST(post("/api/extension/events", { events: [{ type: "block", host: "phish.example" }] }, cookies));
    expect(ext.status).toBe(200);
    expect(sentMock.state.calls).toHaveLength(1);
    expect(sentMock.state.calls[0]!.template).toEqual({ id: "tpl_threat", parameters: { count: "1" } });
    const body = JSON.stringify(sentMock.state.calls[0]!.template);
    expect(body).not.toContain("phish.example");
    expect(body).not.toContain("@");

    // Internal route: guarded by CRON_SECRET, sends breach template with count only.
    const payload = { userId, kind: "breach", count: 3 };
    expect((await smsSendPOST(post("/api/sms/send", payload, {}, { authorization: "Bearer wrong" }))).status).toBe(503);
    vi.stubEnv("CRON_SECRET", "cron-secret-sms");
    expect((await smsSendPOST(post("/api/sms/send", payload, {}, { authorization: "Bearer wrong" }))).status).toBe(401);
    expect((await smsSendPOST(post("/api/sms/send", { userId, kind: "nope" }, {}, { authorization: "Bearer cron-secret-sms" }))).status).toBe(400);
    const sent = await smsSendPOST(post("/api/sms/send", payload, {}, { authorization: "Bearer cron-secret-sms" }));
    expect(sent.status).toBe(200);
    expect(await sent.json()).toEqual({ ok: true, configured: true, sent: true, reason: "sent" });
    expect(sentMock.state.calls[1]!.template).toEqual({ id: "tpl_breach", parameters: { count: "3" } });

    // Toggle off an alert type: that type is skipped.
    const toggled = await smsConsentPOST(post("/api/sms/consent", { optIn: true, breach: true, gmail: false, blocked: false, consent: true }, cookies));
    expect(toggled.status).toBe(200);
    sentMock.state.calls.length = 0;
    await extPOST(post("/api/extension/events", { events: [{ type: "block", host: "phish.example" }] }, cookies));
    expect(sentMock.state.calls).toHaveLength(0);

    // Turn consent off: nothing sends.
    const off = await smsConsentPOST(post("/api/sms/consent", { optIn: false, breach: true, gmail: true, blocked: true, consent: false }, cookies));
    expect(off.status).toBe(200);
    expect((await off.json()).settings.optIn).toBe(false);
    const skipped = await smsSendPOST(post("/api/sms/send", payload, {}, { authorization: "Bearer cron-secret-sms" }));
    expect(await skipped.json()).toEqual({ ok: true, configured: true, sent: false, reason: "not_opted_in" });
    expect(sentMock.state.calls).toHaveLength(0);
  });
});

describe("POST /api/sms/webhook", () => {
  it("rejects an oversized content-length before reading the body", async () => {
    const req = new NextRequest("http://localhost/api/sms/webhook", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": String(64 * 1024 + 1), "x-real-ip": ip() },
      body: "{}",
    });
    const textSpy = vi.spyOn(req, "text");
    const res = await smsWebhookPOST(req);
    expect(res.status).toBe(413);
    expect(await res.json()).toEqual({ ok: false, error: "payload too large" });
    expect(textSpy).not.toHaveBeenCalled();
  });

  it("rejects a body whose real byte length is over the limit even when content-length is not", async () => {
    // Each "é" is 2 UTF-8 bytes: 33_000 chars fit under 64 KiB as characters but not as bytes.
    const raw = "é".repeat(33_000);
    expect(raw.length).toBeLessThanOrEqual(64 * 1024);
    expect(Buffer.byteLength(raw, "utf8")).toBeGreaterThan(64 * 1024);
    const req = new NextRequest("http://localhost/api/sms/webhook", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": "10", "x-real-ip": ip() },
      body: raw,
    });
    const res = await smsWebhookPOST(req);
    expect(res.status).toBe(413);
    expect(await res.json()).toEqual({ ok: false, error: "payload too large" });
  });

  it("refuses unsigned or invalid requests and never trusts the body", async () => {
    const raw = JSON.stringify({ event: "message.delivered", payload: { outbound_number: "+14155551234", message_status: "DELIVERED" } });
    expect((await smsWebhookPOST(webhookReq(raw))).status).toBe(503);
    for (const [k, v] of Object.entries(SENT_ENV)) vi.stubEnv(k, v);
    const now = Math.floor(Date.now() / 1000);
    expect((await smsWebhookPOST(webhookReq(raw, { signature: "v1,AAAA" }))).status).toBe(401);
    // A signature made for the original body must fail once the body changes.
    const tamperId = "evt_tamper";
    const tamperSig = signSentWebhook({ id: tamperId, timestamp: String(now), rawBody: raw, secret: WEBHOOK_SECRET });
    expect((await smsWebhookPOST(webhookReq(raw + "x", { id: tamperId, ts: now, signature: tamperSig }))).status).toBe(401);
    expect((await smsWebhookPOST(webhookReq(raw, { ts: now - 3600 }))).status).toBe(401);
    expect((await smsWebhookPOST(webhookReq(raw, { secret: `whsec_${Buffer.from("wrong-secret-value-for-tests-32").toString("base64")}` }))).status).toBe(401);
  });

  it("stores delivery status idempotently by webhook-id", async () => {
    for (const [k, v] of Object.entries(SENT_ENV)) vi.stubEnv(k, v);
    const { userId } = await optInUser();
    const raw = JSON.stringify({ field: "message", event: "message.delivered", timestamp: "2026-01-01T00:00:00Z", payload: { outbound_number: "+14155551234", message_status: "DELIVERED", message_id: "msg_1", channel: "sms" } });
    const first = await smsWebhookPOST(webhookReq(raw, { id: "evt_delivered_1" }));
    expect(first.status).toBe(204);
    expect((await getStore().smsSettingsForUser(userId))!.lastDeliveryStatus).toBe("DELIVERED");

    // Same webhook-id again: acknowledged, nothing re-applied.
    const store = getStore();
    const row = (await store.smsSettingsForUser(userId))!;
    await store.saveSmsSettings({ ...row, lastDeliveryStatus: "SENT" });
    const duplicate = await smsWebhookPOST(webhookReq(raw, { id: "evt_delivered_1" }));
    expect(duplicate.status).toBe(204);
    expect((await getStore().smsSettingsForUser(userId))!.lastDeliveryStatus).toBe("SENT");

    const failed = JSON.stringify({ field: "message", event: "message.failed", payload: { outbound_number: "+14155551234", message_status: "FAILED" } });
    expect((await smsWebhookPOST(webhookReq(failed, { id: "evt_failed_1" }))).status).toBe(204);
    expect((await getStore().smsSettingsForUser(userId))!.lastDeliveryStatus).toBe("FAILED");
  });

  it("STOP opts out, START does not opt back in, and unrelated text is ignored", async () => {
    for (const [k, v] of Object.entries(SENT_ENV)) vi.stubEnv(k, v);
    const { userId } = await optInUser();
    const store = getStore();

    const chatter = JSON.stringify({ field: "message", event: "message.received", payload: { inbound_number: "+14155551234", text: "please stop sending" } });
    expect((await smsWebhookPOST(webhookReq(chatter, { id: "evt_chatter" }))).status).toBe(204);
    expect((await store.smsSettingsForUser(userId))!.optIn).toBe(true);

    const unknown = JSON.stringify({ field: "message", event: "message.received", payload: { inbound_number: "+14155550000", text: "STOP" } });
    expect((await smsWebhookPOST(webhookReq(unknown, { id: "evt_unknown" }))).status).toBe(204);

    const stop = JSON.stringify({ field: "message", event: "message.received", payload: { inbound_number: "+14155551234", text: "  stop " } });
    expect((await smsWebhookPOST(webhookReq(stop, { id: "evt_stop" }))).status).toBe(204);
    const stopped = (await store.smsSettingsForUser(userId))!;
    expect(stopped.optIn).toBe(false);
    expect(stopped.optInAt).toBe(0);
    expect(stopped.consentVersion).toBe("");
    expect(stopped.lastKeyword).toBe("STOP");
    expect(stopped.lastKeywordAt).toBeGreaterThan(0);
    const events = await store.securityEventsForUser(userId, 50);
    expect(events.some((e) => e.kind === "sms.opted_out")).toBe(true);
    expect(JSON.stringify(events)).not.toContain("14155551234");
    // Watermark for this webhook id is stored so Sent's retries are idempotent.
    expect((await smsWebhookPOST(webhookReq(stop, { id: "evt_stop" }))).status).toBe(204);

    // START arrives, but consent must be given again in settings: texts stay off.
    const start = JSON.stringify({ field: "message", event: "message.received", payload: { inbound_number: "+14155551234", text: "START" } });
    expect((await smsWebhookPOST(webhookReq(start, { id: "evt_start" }))).status).toBe(204);
    const started = (await store.smsSettingsForUser(userId))!;
    expect(started.optIn).toBe(false);
    expect(started.lastKeyword).toBe("START");
    const result = await sendSmsAlertToUser({ store, userId, kind: "breach", client: sentMock.client });
    expect(result.reason).toBe("not_opted_in");
    expect(sentMock.state.calls).toHaveLength(0);
  });
});
