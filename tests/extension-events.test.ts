import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import "../extension/lib/core.js";

interface CoreEventsApi {
  eventForScan(record: unknown, pageUrl?: string): { type: string; verdict?: string; host: string; at: number } | null;
  blockEvent(url: string, at?: number, blocked?: boolean): { type: string; verdict?: string; host: string; at: number } | null;
}

let Core: CoreEventsApi;
beforeAll(() => {
  Core = (globalThis as unknown as { RoboDeeboCore: CoreEventsApi }).RoboDeeboCore;
});

describe("extension: dashboard event reporting", () => {
  it("reports only the hostname and verdict for a fresh scan", () => {
    const event = Core.eventForScan({ verdict: "avoid", destination: "https://evil.example/login?token=secret#frag", checkedAt: 1234 }, "https://evil.example/login?token=secret");
    expect(event).toEqual({ type: "scan", verdict: "avoid", host: "evil.example", at: 1234 });
    expect(JSON.stringify(event)).not.toContain("secret");
    expect(JSON.stringify(event)).not.toContain("/login");
  });

  it("falls back to the scanned page host when the destination is missing", () => {
    expect(Core.eventForScan({ verdict: "safe", destination: "", checkedAt: 9 }, "https://www.example.org/page")).toEqual({
      type: "scan",
      verdict: "safe",
      host: "www.example.org",
      at: 9,
    });
  });

  it("drops unknown verdicts and private hosts", () => {
    expect(Core.eventForScan({ verdict: "unknown", destination: "https://example.com/", checkedAt: 1 })).toBeNull();
    expect(Core.eventForScan(null)).toBeNull();
    expect(Core.eventForScan({ verdict: "avoid", destination: "http://127.0.0.1/admin", checkedAt: 1 })).toBeNull();
    expect(Core.eventForScan({ verdict: "avoid", destination: "http://printer.local/", checkedAt: 1 })).toBeNull();
  });

  it("reports block and warning events with the host only", () => {
    expect(Core.blockEvent("https://phish.example/steal?user=a@b.com", 55, true)).toEqual({ type: "block", verdict: "avoid", host: "phish.example", at: 55 });
    expect(Core.blockEvent("https://phish.example/steal", 55, false)).toEqual({ type: "warning", verdict: "avoid", host: "phish.example", at: 55 });
    expect(Core.blockEvent("http://localhost:3000/", 55, true)).toBeNull();
    expect(Core.blockEvent("", 55, true)).toBeNull();
  });
});

describe("extension wiring", () => {
  const root = join(__dirname, "..");

  it("posts events to /api/extension/events with cookies and never page text", () => {
    const bg = readFileSync(join(root, "extension/background.js"), "utf8");
    expect(bg).toContain('API_BASE + "/api/extension/events"');
    expect(bg).toContain('credentials: "include"');
    expect(bg).toContain("JSON.stringify({ events: list })");
    expect(bg).toContain("Core.eventForScan(clean, job.url)");
    expect(bg).toContain("Core.blockEvent(url, Date.now(), autoBlocked)");
    // The scan endpoint still receives the URL and nothing else.
    expect(bg).toContain("body: JSON.stringify({ url })");
    const content = readFileSync(join(root, "extension/content.js"), "utf8");
    expect(content).not.toMatch(/\bfetch\(/);
  });
});
