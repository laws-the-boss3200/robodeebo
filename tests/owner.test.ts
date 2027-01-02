import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { NextRequest } from "next/server";
import { ADMIN_ROLE, OWNER_EMAIL, isOwnerEmail, normalizeEmail, ownerAlertEmail, ownerAlerts, roleForEmail, withRole } from "@/lib/owner";
import { parseStrategy } from "@/lib/agi/config";
import { __resetMemoryForTests } from "@/lib/mesh";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { GET as sessionGET } from "@/app/api/auth/session/route";
import { GET as stateGET } from "@/app/api/workspace/state/route";
import { GET as overviewGET } from "@/app/api/security/overview/route";

const root = join(__dirname, "..");

let counter = 0;
function ip(): string {
  counter += 1;
  return `203.0.113.${(counter % 200) + 10}`;
}

function get(path: string, cookies: Record<string, string> = {}) {
  const cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; ");
  return new NextRequest(`http://localhost${path}`, { headers: { cookie, "x-real-ip": ip() } });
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

async function signup(email: string): Promise<Record<string, string>> {
  const res = await signupPOST(
    new NextRequest("http://localhost/api/auth/signup", {
      method: "POST",
      headers: { "content-type": "application/json", "x-real-ip": ip(), "user-agent": "Mozilla/5.0 Chrome/131.0 Mac OS X" },
      body: JSON.stringify({ name: "Owner Test", email, password: "correct horse battery" }),
    }),
  );
  expect(res.status, await res.clone().text()).toBe(201);
  return cookiesFrom(res);
}

let cachedOwnerCookies: Record<string, string> | null = null;
async function ownerCookies(): Promise<Record<string, string>> {
  if (!cachedOwnerCookies) cachedOwnerCookies = await signup("3TwoBuilder@Gmail.com");
  return cachedOwnerCookies;
}

const ALL_OWNER_ENV = {
  HIBP_API_KEY: "hibp",
  VIRUSTOTAL_API_KEY: "vt",
  VAPID_PUBLIC_KEY: "pub",
  VAPID_PRIVATE_KEY: "priv",
  CRON_SECRET: "cron",
  RESEND_API_KEY: "re",
  SENT_DM_API_KEY: "sent",
  SENT_DM_TEMPLATE_BREACH: "tpl_b",
  SENT_DM_TEMPLATE_THREAT: "tpl_t",
  SENT_DM_TEMPLATE_VERIFY: "tpl_v",
  SENT_DM_WEBHOOK_SECRET: "whsec_test",
};

beforeEach(() => {
  __resetMemoryForTests();
  for (const key of ["HIBP_API_KEY", "VIRUSTOTAL_API_KEY", "VAPID_PUBLIC_KEY", "VAPID_PRIVATE_KEY", "CRON_SECRET", "RESEND_API_KEY", "DEVICE_CONFIRM_WEBHOOK_URL", "AGI_ALERT_EMAIL", "GOOGLE_SAFE_BROWSING_API_KEY", "SENT_DM_API_KEY", "SENT_DM_TEMPLATE_BREACH", "SENT_DM_TEMPLATE_THREAT", "SENT_DM_TEMPLATE_VERIFY", "SENT_DM_WEBHOOK_SECRET"]) {
    vi.stubEnv(key, "");
  }
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("owner identity and admin role", () => {
  it("names 3twobuilder@gmail.com as the owner and admin", () => {
    expect(OWNER_EMAIL).toBe("3twobuilder@gmail.com");
    expect(ADMIN_ROLE).toBe("admin");
  });

  it("matches only the exact owner address", () => {
    expect(isOwnerEmail("3twobuilder@gmail.com")).toBe(true);
    expect(isOwnerEmail("  3TwoBuilder@Gmail.COM ")).toBe(true);
    expect(normalizeEmail("  3TwoBuilder@Gmail.COM ")).toBe(OWNER_EMAIL);
    for (const other of [
      "3twobuilder@gmail.com.evil.example",
      "x3twobuilder@gmail.com",
      "3twobuilder+tag@gmail.com",
      "3twobuilder@googlemail.com",
      "someone@example.com",
      "owner@robodeebo.online",
      "",
      null,
      undefined,
      42,
    ]) {
      expect(isOwnerEmail(other), String(other)).toBe(false);
    }
  });

  it("gives the admin role only to the owner and leaves other accounts as users", () => {
    expect(roleForEmail("3Twobuilder@Gmail.com")).toBe("admin");
    expect(roleForEmail("someone@example.com")).toBe("user");
    const owner = withRole({ id: "a1", email: "3twobuilder@gmail.com", name: "Owner" });
    expect(owner).toEqual({ id: "a1", email: "3twobuilder@gmail.com", name: "Owner", role: "admin", admin: true });
    const user = withRole({ id: "a2", email: "someone@example.com", name: "Sam" });
    expect(user).toEqual({ id: "a2", email: "someone@example.com", name: "Sam", role: "user", admin: false });
  });
});

describe("owner alerts", () => {
  it("sends owner alerts to the owner address unless a valid AGI_ALERT_EMAIL override is set", () => {
    expect(ownerAlertEmail({})).toBe("3twobuilder@gmail.com");
    expect(ownerAlertEmail({ AGI_ALERT_EMAIL: "" })).toBe("3twobuilder@gmail.com");
    expect(ownerAlertEmail({ AGI_ALERT_EMAIL: "not an email" })).toBe("3twobuilder@gmail.com");
    expect(ownerAlertEmail({ AGI_ALERT_EMAIL: " Ops@RoboDeebo.Online " })).toBe("ops@robodeebo.online");
  });

  it("lists the real missing settings that need the owner, and clears when they are set", () => {
    const missing = ownerAlerts({});
    expect(missing.map((a) => a.id)).toEqual(["hibp", "virustotal", "push", "cron", "mail", "sms"]);
    expect(missing.find((a) => a.id === "hibp")?.message).toContain("HIBP_API_KEY");
    expect(missing.find((a) => a.id === "virustotal")?.message).toContain("VIRUSTOTAL_API_KEY");
    expect(missing.find((a) => a.id === "push")?.message).toContain("VAPID_PUBLIC_KEY");
    expect(missing.find((a) => a.id === "cron")?.message).toContain("CRON_SECRET");
    expect(missing.find((a) => a.id === "cron")?.severity).toBe("danger");
    expect(missing.find((a) => a.id === "mail")?.message).toContain("RESEND_API_KEY");
    expect(missing.find((a) => a.id === "sms")?.message).toContain("SENT_DM_API_KEY");
    expect(missing.find((a) => a.id === "sms")?.message).toContain("Text alerts coming soon");
    expect(ownerAlerts({ ...ALL_OWNER_ENV, VAPID_PRIVATE_KEY: "" }).map((a) => a.id)).toContain("push");
    const webhookOnly = ownerAlerts({ ...ALL_OWNER_ENV, RESEND_API_KEY: "", DEVICE_CONFIRM_WEBHOOK_URL: "https://hook.example/owner" });
    expect(webhookOnly).toEqual([]);
    expect(ownerAlerts({ ...ALL_OWNER_ENV, RESEND_API_KEY: "", DEVICE_CONFIRM_WEBHOOK_URL: "" }).map((a) => a.id)).toEqual(["mail"]);
    expect(ownerAlerts(ALL_OWNER_ENV)).toEqual([]);
  });

  it("points the strategy owner-email channel at the owner address by default", () => {
    const strategy = parseStrategy(readFileSync(join(root, "config/agi.strategy.json"), "utf8"));
    const channel = strategy.routing.channels.find((c) => c.id === "owner-email");
    expect(channel).toMatchObject({ kind: "email", targetEnv: "AGI_ALERT_EMAIL", defaultTo: "3twobuilder@gmail.com" });
    expect(channel?.defaultTo).toBe(OWNER_EMAIL);
  });
});

describe("owner role in API responses", () => {
  it("returns role user for a normal account and role admin for the owner in session and workspace state", async () => {
    const userCookies = await signup("regular-owner-test@example.com");
    const userSession = (await (await sessionGET(get("/api/auth/session", userCookies))).json()) as { account: { role: string; admin: boolean } };
    expect(userSession.account.role).toBe("user");
    expect(userSession.account.admin).toBe(false);
    const userState = (await (await stateGET(get("/api/workspace/state", userCookies))).json()) as { account: { role: string; admin: boolean } };
    expect(userState.account.role).toBe("user");
    expect(userState.account.admin).toBe(false);

    // Mixed case still resolves to the owner account (stored lowercase) and gets the admin role.
    const owner = await ownerCookies();
    const ownerSession = (await (await sessionGET(get("/api/auth/session", owner))).json()) as { account: { email: string; role: string; admin: boolean } };
    expect(ownerSession.account.email).toBe(OWNER_EMAIL);
    expect(ownerSession.account.role).toBe("admin");
    expect(ownerSession.account.admin).toBe(true);
    const ownerState = (await (await stateGET(get("/api/workspace/state", owner))).json()) as { account: { email: string; role: string; admin: boolean } };
    expect(ownerState.account.email).toBe(OWNER_EMAIL);
    expect(ownerState.account.role).toBe("admin");
    expect(ownerState.account.admin).toBe(true);
  });

  it("shows owner alerts and the owner address only to the owner account", async () => {
    const regular = await signup("not-owner@example.com");
    const regularOverview = await (await overviewGET(get("/api/security/overview", regular))).json();
    expect(regularOverview.account).toEqual({ email: "not-owner@example.com", role: "user", admin: false });
    expect(regularOverview.owner).toBeNull();
    expect(JSON.stringify(regularOverview)).not.toContain(OWNER_EMAIL);

    const owner = await ownerCookies();
    const ownerOverview = await (await overviewGET(get("/api/security/overview", owner))).json();
    expect(ownerOverview.account).toEqual({ email: OWNER_EMAIL, role: "admin", admin: true });
    expect(ownerOverview.owner.email).toBe(OWNER_EMAIL);
    expect(ownerOverview.owner.role).toBe("admin");
    expect(ownerOverview.owner.alertEmail).toBe(OWNER_EMAIL);
    expect(ownerOverview.owner.alerts.map((a: { id: string }) => a.id)).toEqual(["hibp", "virustotal", "push", "cron", "mail", "sms"]);

    // With every key set and an explicit owner alert override, the list clears and the override wins.
    vi.stubEnv("AGI_ALERT_EMAIL", "ops@robodeebo.online");
    for (const [k, v] of Object.entries(ALL_OWNER_ENV)) vi.stubEnv(k, v);
    const configured = await (await overviewGET(get("/api/security/overview", owner))).json();
    expect(configured.owner.alertEmail).toBe("ops@robodeebo.online");
    expect(configured.owner.alerts).toEqual([]);
  });
});
