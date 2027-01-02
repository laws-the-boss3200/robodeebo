import { beforeAll, describe, expect, it } from "vitest";
import "../extension/lib/core.js";

interface ScanRecord { verdict: string; reasons: string[]; summary: string; destination: string; checkedAt: number; retryAfterMs?: number }
interface CoreApi {
  TTL_MS: Record<string, number>;
  RATE: { capacity: number; refillPerSec: number };
  isPrivateHost(host: string): boolean;
  normalizeUrl(raw: unknown, base?: string): string | null;
  linkToCheck(href: string, pageUrl: string, apiHost: string): string | null;
  mapScanResponse(status: number, body: unknown, now?: number): ScanRecord;
  badgeView(record: ScanRecord | null): { verdict: string; label: string; color: string; symbol: string; title: string };
  createCache(entries?: Record<string, ScanRecord>, options?: { max?: number }): {
    get(url: string, now: number): ScanRecord | null;
    set(url: string, rec: ScanRecord): void;
    prune(now: number): void;
    toJSON(): Record<string, ScanRecord>;
    readonly size: number;
  };
  createBucket(config: { capacity: number; refillPerSec: number }, now?: number): { take(at?: number): { ok: boolean; waitMs: number } };
  parseProStatus(status: number, body: unknown): boolean;
  autoBlockActive(settingOn: unknown, pro: unknown): boolean;
}

let Core: CoreApi;
beforeAll(() => {
  Core = (globalThis as unknown as { RoboDeeboCore: CoreApi }).RoboDeeboCore;
});

const API = "www.robodeebo.online";
const rec = (verdict: string, checkedAt: number): ScanRecord => ({ verdict, reasons: [], summary: "", destination: "", checkedAt });

describe("extension: which links get a badge", () => {
  it("normalizes to http(s), drops the #fragment and credentials", () => {
    expect(Core.normalizeUrl("https://user:pw@example.com/a?b=1#secret")).toBe("https://example.com/a?b=1");
    expect(Core.normalizeUrl("/relative", "https://news.example.org/x")).toBe("https://news.example.org/relative");
    for (const bad of ["javascript:alert(1)", "mailto:a@b.com", "data:text/html,hi", "ftp://example.com", "", "   ", "not a url"]) {
      expect(Core.normalizeUrl(bad), bad).toBeNull();
    }
    expect(Core.normalizeUrl(42)).toBeNull();
    expect(Core.normalizeUrl("https://example.com/" + "a".repeat(2100))).toBeNull();
  });

  it("never sends private or local addresses", () => {
    for (const host of ["localhost", "127.0.0.1", "10.1.2.3", "192.168.0.10", "172.20.1.1", "169.254.1.1", "100.64.0.1", "intranet", "printer.local", "[::1]", "fe80::1"]) {
      expect(Core.isPrivateHost(host), host).toBe(true);
    }
    for (const host of ["example.com", "8.8.8.8", "172.32.0.1", "testsafebrowsing.appspot.com"]) {
      expect(Core.isPrivateHost(host), host).toBe(false);
    }
    expect(Core.normalizeUrl("http://192.168.1.1/admin")).toBeNull();
  });

  it("unwraps Google's click-through redirector used by Gmail", () => {
    expect(Core.normalizeUrl("https://www.google.com/url?q=https://evil.example/login&sa=D")).toBe("https://evil.example/login");
    expect(Core.normalizeUrl("https://www.google.com/url?q=javascript:alert(1)")?.startsWith("https://www.google.com/url?")).toBe(true);
  });

  it("skips links to the same site, to Robo Deebo, and Gmail's own account pages", () => {
    expect(Core.linkToCheck("https://news.example.org/story", "https://www.news.example.org/", API)).toBeNull();
    expect(Core.linkToCheck("https://www.robodeebo.online/scan", "https://example.com/", API)).toBeNull();
    expect(Core.linkToCheck("https://accounts.google.com/SignOutOptions", "https://mail.google.com/mail/u/0/#inbox", API)).toBeNull();
    expect(Core.linkToCheck("https://docs.google.com/forms/d/x", "https://mail.google.com/mail/u/0/#inbox", API)).toBe("https://docs.google.com/forms/d/x");
    expect(Core.linkToCheck("https://www.google.com/", "http://127.0.0.1:4599/test.html", API)).toBe("https://www.google.com/");
    expect(Core.linkToCheck("http://testsafebrowsing.appspot.com/s/malware.html", "https://mail.google.com/mail/u/0/", API)).toBe("http://testsafebrowsing.appspot.com/s/malware.html");
  });
});

describe("extension: verdict mapping", () => {
  const body = (verdict: string, extra: Record<string, unknown> = {}) => ({ ok: true, verdict, redFlags: [], notes: [], confidence: "c", destination: "https://d.example/", ...extra });

  it("maps the three scanner verdicts and keeps red flags as the reasons", () => {
    expect(Core.mapScanResponse(200, body("safe"), 5)).toEqual({ verdict: "safe", reasons: ["c"], summary: "c", destination: "https://d.example/", checkedAt: 5 });
    const avoid = Core.mapScanResponse(200, body("avoid", { redFlags: ["Google Safe Browsing lists this URL as MALWARE"], notes: ["x"] }), 1);
    expect(avoid.verdict).toBe("avoid");
    expect(avoid.reasons).toEqual(["Google Safe Browsing lists this URL as MALWARE"]);
    const caution = Core.mapScanResponse(200, body("caution", { notes: ["WHOIS signals: no answer"] }), 1);
    expect(caution.reasons).toEqual(["WHOIS signals: no answer"]);
  });

  it("never turns an error, a bad body or an unknown verdict into Safe", () => {
    expect(Core.mapScanResponse(200, { ok: true, verdict: "great" }).verdict).toBe("unknown");
    expect(Core.mapScanResponse(500, null).verdict).toBe("unknown");
    expect(Core.mapScanResponse(400, { ok: false, error: "Paste a link to scan." }).reasons).toEqual(["Paste a link to scan."]);
    expect(Core.mapScanResponse(0, "garbage").verdict).toBe("unknown");
  });

  it("carries the retry delay on a 429 so the queue can back off", () => {
    const r = Core.mapScanResponse(429, { ok: false, retryAfterMs: 4200 });
    expect(r.verdict).toBe("unknown");
    expect(r.retryAfterMs).toBe(4200);
    expect(Core.mapScanResponse(429, {}).retryAfterMs).toBe(60000);
  });
});

describe("extension: badge logic", () => {
  it("shows green Safe, yellow Caution, red Avoid, and grey while checking or on failure", () => {
    const safe = Core.badgeView(rec("safe", 0));
    const caution = Core.badgeView(rec("caution", 0));
    const avoid = Core.badgeView(rec("avoid", 0));
    expect([safe.label, caution.label, avoid.label]).toEqual(["Safe", "Caution", "Avoid"]);
    expect(new Set([safe.color, caution.color, avoid.color]).size).toBe(3);
    expect(Core.badgeView(null)).toMatchObject({ verdict: "pending", label: "Checking" });
    expect(Core.badgeView(rec("unknown", 0))).toMatchObject({ verdict: "unknown", label: "Not checked" });
  });

  it("puts the reasons and the real destination in the hover text", () => {
    const view = Core.badgeView({ verdict: "avoid", reasons: ["a", "b", "c", "d", "e"], summary: "", destination: "https://x.example/", checkedAt: 0 });
    expect(view.title).toContain("Robo Deebo: Avoid");
    expect(view.title).toContain("• a");
    expect(view.title).toContain("• d");
    expect(view.title).not.toContain("• e");
    expect(view.title).toContain("Goes to: https://x.example/");
  });
});

describe("extension: caching", () => {
  it("expires each verdict on its own schedule", () => {
    const cache = Core.createCache();
    cache.set("s", rec("safe", 0));
    cache.set("c", rec("caution", 0));
    cache.set("a", rec("avoid", 0));
    cache.set("u", rec("unknown", 0));
    const hour = 3600_000;
    expect(cache.get("u", 2 * 60_000)).toBeNull();
    expect(cache.get("c", hour - 1)).not.toBeNull();
    expect(cache.get("c", hour)).toBeNull();
    expect(cache.get("s", 6 * hour - 1)).not.toBeNull();
    expect(cache.get("s", 6 * hour)).toBeNull();
    expect(cache.get("a", 24 * hour - 1)).not.toBeNull();
    expect(cache.get("a", 24 * hour)).toBeNull();
  });

  it("caps its size, evicting the oldest entries first", () => {
    const cache = Core.createCache(undefined, { max: 3 });
    for (const k of ["1", "2", "3", "4"]) cache.set(k, rec("safe", 0));
    expect(cache.size).toBe(3);
    expect(cache.get("1", 0)).toBeNull();
    expect(cache.get("4", 0)).not.toBeNull();
  });

  it("survives a round trip through storage and drops malformed rows", () => {
    const cache = Core.createCache();
    cache.set("https://a.example/", rec("avoid", 10));
    const restored = Core.createCache({ ...cache.toJSON(), bad: { nope: true } as unknown as ScanRecord });
    expect(restored.size).toBe(1);
    expect(restored.get("https://a.example/", 20)?.verdict).toBe("avoid");
    restored.prune(10 + 24 * 3600_000);
    expect(restored.size).toBe(0);
  });
});

describe("extension: rate limiting", () => {
  it("stays under the scanner's 20-a-minute limit", () => {
    expect(Core.RATE.capacity).toBeLessThan(20);
    const bucket = Core.createBucket(Core.RATE, 0);
    let sent = 0;
    for (let i = 0; i < 50; i++) if (bucket.take(0).ok) sent++;
    expect(sent).toBe(Core.RATE.capacity);
    const next = bucket.take(0);
    expect(next.ok).toBe(false);
    expect(next.waitMs).toBe(4000);
    // The server's bucket allows a burst of 20 plus 20 a minute (40 in the first minute); the extension stays well under it.
    let minute = sent;
    for (let t = 0; t <= 60_000; t += 250) if (bucket.take(t).ok) minute++;
    expect(minute).toBeLessThan(40);
    expect(minute - sent).toBeLessThanOrEqual(16);
  });
});

describe("extension: Pro gate", () => {
  it("is Pro only for a signed-in session that says pro: true", () => {
    expect(Core.parseProStatus(200, { ok: true, signedIn: true, pro: true })).toBe(true);
    expect(Core.parseProStatus(200, { ok: true, signedIn: true, pro: false })).toBe(false);
    expect(Core.parseProStatus(200, { ok: true, signedIn: true })).toBe(false);
    expect(Core.parseProStatus(401, { ok: false, signedIn: false })).toBe(false);
    expect(Core.parseProStatus(200, { ok: true, signedIn: true, pro: "true" })).toBe(false);
    expect(Core.parseProStatus(500, null)).toBe(false);
  });

  it("auto-blocks only with the setting on and Pro active", () => {
    expect(Core.autoBlockActive(true, true)).toBe(true);
    expect(Core.autoBlockActive(true, false)).toBe(false);
    expect(Core.autoBlockActive(false, true)).toBe(false);
  });
});
