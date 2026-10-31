import { describe, expect, it } from "vitest";
import { analyzeTraffic, clientKey, consumeToken, RATE_LIMITS } from "@/lib/security/traffic";

describe("token bucket rate limiting", () => {
  it("allows a burst up to capacity, then rejects", () => {
    const cfg = { capacity: 5, refillPerSec: 1 };
    let state = null;
    const t = 1_000_000;
    for (let i = 0; i < 5; i++) {
      const d = consumeToken(state, cfg, t);
      expect(d.allowed).toBe(true);
      state = d.state;
    }
    const denied = consumeToken(state, cfg, t);
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfterMs).toBe(1000);
  });
  it("refills over time but never above capacity", () => {
    const cfg = { capacity: 3, refillPerSec: 1 };
    const d = consumeToken({ tokens: 0, updatedAt: 0 }, cfg, 60_000);
    expect(d.allowed).toBe(true);
    expect(d.state.tokens).toBe(2);
  });
  it("invite limit is strict (5/hour)", () => {
    let s = null;
    let allowed = 0;
    for (let i = 0; i < 20; i++) { const d = consumeToken(s, RATE_LIMITS.invite, 0); s = d.state; if (d.allowed) allowed++; }
    expect(allowed).toBe(5);
  });
});

describe("traffic anomaly detection", () => {
  const now = 10_000_000;
  it("detects bursts", () => {
    const events = Array.from({ length: 120 }, (_, i) => ({ at: now - i * 100, path: "/", verdict: "allow" as const }));
    expect(analyzeTraffic(events, now).signals.map((s) => s.id)).toContain("TRAFFIC-BURST");
  });
  it("detects path enumeration", () => {
    const events = Array.from({ length: 40 }, (_, i) => ({ at: now - i * 500, path: `/admin${i}`, verdict: "allow" as const }));
    expect(analyzeTraffic(events, now).signals.map((s) => s.id)).toContain("TRAFFIC-ENUM");
  });
  it("detects hostile payload ratio", () => {
    const events = Array.from({ length: 10 }, (_, i) => ({ at: now - i * 1000, path: "/login", verdict: (i % 2 ? "block" : "allow") as "block" | "allow" }));
    expect(analyzeTraffic(events, now).signals.map((s) => s.id)).toContain("TRAFFIC-HOSTILE");
  });
  it("ignores events outside the window and normal traffic", () => {
    const events = Array.from({ length: 200 }, (_, i) => ({ at: now - 120_000 - i, path: "/x" + i, verdict: "block" as const }));
    events.push({ at: now - 1000, path: "/", verdict: "allow" as const } as never);
    expect(analyzeTraffic(events, now).anomalous).toBe(false);
  });
});

describe("client key", () => {
  it("is stable, salted and does not contain the IP", async () => {
    const a = await clientKey("203.0.113.9", "salt-one");
    expect(a).toBe(await clientKey("203.0.113.9", "salt-one"));
    expect(a).not.toBe(await clientKey("203.0.113.9", "salt-two"));
    expect(a).not.toContain("203");
    expect(a).toHaveLength(24);
  });
});
