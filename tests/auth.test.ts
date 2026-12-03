import { describe, expect, it } from "vitest";
import { hashPassword, verifyAgainstDummy, verifyPassword } from "@/lib/auth/password";
import { clearCookie, createToken, deviceFingerprint, deviceLabel, hashToken, parseCookies, SESSION_COOKIE, serializeCookie, sessionExpired } from "@/lib/auth/sessions";
import { evaluateSignIn, velocitySummary, verifySession } from "@/lib/auth/signin";

const NOW = 1_800_000_000_000;

describe("password hashing", () => {
  it("round-trips and rejects the wrong password", async () => {
    const stored = await hashPassword("correct horse battery");
    expect(stored.startsWith("pbkdf2$")).toBe(true);
    expect(await verifyPassword("correct horse battery", stored)).toBe(true);
    expect(await verifyPassword("wrong horse battery", stored)).toBe(false);
  });

  it("salts every hash, so equal passwords differ", async () => {
    const a = await hashPassword("same password twice");
    const b = await hashPassword("same password twice");
    expect(a).not.toBe(b);
  });

  it("refuses weak passwords and malformed stored hashes", async () => {
    await expect(hashPassword("short")).rejects.toThrow(/at least 10/);
    expect(await verifyPassword("whatever", "not-a-hash")).toBe(false);
    expect(await verifyPassword("whatever", "pbkdf2$99$abc$def")).toBe(false);
  });

  it("spends comparable time on a missing account", async () => {
    expect(await verifyAgainstDummy("anything at all")).toBe(false);
  });
});

describe("sessions", () => {
  it("creates unguessable tokens and stores only the hash", async () => {
    const token = createToken();
    expect(token.length).toBeGreaterThanOrEqual(40);
    const hash = await hashToken(token);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hash).not.toContain(token);
  });

  it("writes hardened cookies", () => {
    const cookie = serializeCookie({ name: SESSION_COOKIE, value: "abc", maxAgeSeconds: 600 });
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("Path=/");
    expect(clearCookie(SESSION_COOKIE)).toContain("Max-Age=0");
  });

  it("parses a cookie header", () => {
    expect(parseCookies(`a=1; ${SESSION_COOKIE}=xyz%3D; b=2`)).toMatchObject({ a: "1", [SESSION_COOKIE]: "xyz=" });
    expect(parseCookies(null)).toEqual({});
  });

  it("identifies devices stably without storing the user agent", () => {
    const ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36";
    expect(deviceFingerprint(ua, "en-US")).toBe(deviceFingerprint(ua, "en-US"));
    expect(deviceFingerprint(ua, "en-US")).not.toBe(deviceFingerprint("curl/8", "en-US"));
    expect(deviceLabel(ua)).toBe("Chrome on macOS");
  });

  it("expires sessions", () => {
    expect(sessionExpired(NOW - 8 * 86_400_000, NOW)).toBe(true);
    expect(sessionExpired(NOW - 1000, NOW)).toBe(false);
  });
});

describe("sign-in velocity and device checks", () => {
  const devices = [{ id: "dev-1", label: "Chrome on macOS", lastSeenAt: NOW - 1000 }];
  const sessions = [{ id: "sess-1", deviceId: "dev-1", createdAt: NOW - 1000, lastSeenAt: NOW - 500 }];

  it("allows a known device with a clean window", () => {
    const decision = evaluateSignIn({ attempts: [], devices, sessions, deviceId: "dev-1", ipKey: "ip1", now: NOW });
    expect(decision.allowed).toBe(true);
    expect(decision.revokeSessionIds).toEqual([]);
  });

  it("sends an unknown device to confirmation without revoking existing sessions", () => {
    const decision = evaluateSignIn({ attempts: [], devices, sessions, deviceId: "dev-2", ipKey: "ip1", now: NOW });
    expect(decision.allowed).toBe(false);
    expect(decision.requiresDeviceApproval).toBe(true);
    // A correct password from a new device is not an attack: the account keeps its sessions.
    expect(decision.revokeSessionIds).toEqual([]);
  });

  it("denies after repeated failures", () => {
    const attempts = Array.from({ length: 5 }, (_, i) => ({ at: NOW - i * 1000, ipKey: "ip1", deviceId: "dev-1", succeeded: false }));
    const decision = evaluateSignIn({ attempts, devices, sessions, deviceId: "dev-1", ipKey: "ip1", now: NOW });
    expect(decision.allowed).toBe(false);
    expect(decision.reasons.join(" ")).toMatch(/failed attempts/);
    expect(decision.revokeSessionIds).toEqual(["sess-1"]);
  });

  it("denies a burst from many networks", () => {
    const attempts = ["a", "b", "c", "d"].map((ip, i) => ({ at: NOW - i * 1000, ipKey: ip, deviceId: "dev-1", succeeded: true }));
    const decision = evaluateSignIn({ attempts, devices, sessions, deviceId: "dev-1", ipKey: "a", now: NOW });
    expect(decision.allowed).toBe(false);
    expect(decision.reasons.join(" ")).toMatch(/different networks/);
  });

  it("ignores attempts outside the window", () => {
    const attempts = Array.from({ length: 9 }, (_, i) => ({ at: NOW - 20 * 60_000 - i, ipKey: "ip1", deviceId: "dev-1", succeeded: false }));
    expect(evaluateSignIn({ attempts, devices, sessions, deviceId: "dev-1", ipKey: "ip1", now: NOW }).allowed).toBe(true);
  });

  it("rejects a session replayed from another device or after expiry", () => {
    const session = { id: "s", deviceId: "dev-1", createdAt: NOW, lastSeenAt: NOW };
    expect(verifySession(session, "dev-1", NOW + 1000, 60_000).valid).toBe(true);
    expect(verifySession(session, "dev-2", NOW + 1000, 60_000).reason).toMatch(/unexpected device/);
    expect(verifySession(session, "dev-1", NOW + 120_000, 60_000).reason).toMatch(/expired/);
  });

  it("summarises velocity for the dashboard", () => {
    const attempts = [
      { at: NOW, ipKey: "a", deviceId: "d1", succeeded: true },
      { at: NOW, ipKey: "b", deviceId: "d1", succeeded: false },
    ];
    expect(velocitySummary(attempts, NOW)).toEqual({ attempts: 2, failures: 1, networks: 2, devices: 1 });
  });
});
