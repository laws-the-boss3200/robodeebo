import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const scanUrlMock = vi.fn();
const scanFeedMock = vi.fn();

vi.mock("@/lib/scan/engine", () => ({
  scanUrl: (...args: unknown[]) => scanUrlMock(...args),
  scanFeed: () => scanFeedMock(),
}));

import { GET, POST } from "@/app/api/scan/route";
import { __resetMemoryForTests } from "@/lib/mesh";

function post(body: unknown, ip = "203.0.113.10") {
  return new NextRequest("http://localhost/api/scan", {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": ip },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

beforeEach(() => {
  __resetMemoryForTests();
  scanUrlMock.mockReset();
  scanFeedMock.mockReset();
  scanUrlMock.mockResolvedValue({
    input: "https://example.com",
    verdict: "caution",
    destination: "https://example.com/",
    checks: [],
    redFlags: [],
    notes: ["Reputation: URLhaus could not check: needs an Auth-Key (HTTP 401)"],
    confidence: "A source could not answer, so this link is not cleared.",
    cached: false,
    elapsedMs: 120,
  });
  scanFeedMock.mockReturnValue({ recent: ["caution"], counts: { safe: 0, caution: 1, avoid: 0 }, total: 1 });
});

describe("POST /api/scan", () => {
  it("scans a pasted link and returns the verdict, checks and notes", async () => {
    const res = await POST(post({ url: "https://example.com" }));
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.ok).toBe(true);
    expect(data.verdict).toBe("caution");
    expect(data.notes.join(" ")).toContain("URLhaus could not check");
    expect(scanUrlMock).toHaveBeenCalledTimes(1);
    expect(scanUrlMock.mock.calls[0]![0]).toBe("https://example.com");
  });

  it("rejects an empty body, a missing link and a non-string link", async () => {
    for (const body of [{}, { url: "" }, { url: "   " }, { url: 42 }, "not json"]) {
      const res = await POST(post(body, "203.0.113.11"));
      expect(res.status, JSON.stringify(body)).toBe(400);
      const data = await res.json();
      expect(data.ok).toBe(false);
      expect(typeof data.error).toBe("string");
    }
    expect(scanUrlMock).not.toHaveBeenCalled();
  });

  it("rejects an over-long link", async () => {
    const res = await POST(post({ url: `https://example.com/${"a".repeat(3000)}` }, "203.0.113.12"));
    expect(res.status).toBe(400);
    expect((await res.json()).error).toMatch(/too long/i);
  });

  it("rate limits at 20 scans a minute per IP with a clear slow-down message", async () => {
    const ip = "203.0.113.13";
    for (let i = 0; i < 20; i++) {
      const res = await POST(post({ url: `https://example.com/${i}` }, ip));
      expect(res.status).toBe(200);
    }
    const blocked = await POST(post({ url: "https://example.com/21" }, ip));
    expect(blocked.status).toBe(429);
    const data = await blocked.json();
    expect(data.ok).toBe(false);
    expect(data.error).toMatch(/slow down/i);
    expect(data.error).toMatch(/20 links a minute/i);
    expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);
  });

  it("never passes the raw URL into the inspection store", async () => {
    await POST(post({ url: "https://example.com/secret-token-123" }, "203.0.113.14"));
    const { securityState } = await import("@/lib/mesh");
    const state = await securityState(null);
    const raw = JSON.stringify(state);
    expect(raw).not.toContain("secret-token-123");
    expect(raw).not.toContain("example.com");
  });
});

describe("GET /api/scan", () => {
  it("returns the anonymized verdict feed", async () => {
    const res = await GET();
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.ok).toBe(true);
    expect(data.total).toBe(1);
    expect(data.recent).toEqual(["caution"]);
  });
});
