import { describe, expect, it } from "vitest";
import { BREACH_TTL_MS, checkBreaches, dueForCheck } from "@/lib/security/breach";

const NOW = 1_800_000_000_000;

function fake(status: number, body?: unknown): typeof fetch {
  return (async () => new Response(body === undefined ? null : JSON.stringify(body), { status })) as unknown as typeof fetch;
}

function offline(): typeof fetch {
  return (async () => {
    throw new Error("network down");
  }) as unknown as typeof fetch;
}

describe("breach monitoring", () => {
  it("reports unchecked, not safe, when no key is configured", async () => {
    const report = await checkBreaches({ email: "ada@example.com", now: NOW });
    expect(report.verdict).toBe("unchecked");
    expect(report.reason).toMatch(/No breach-check API key/);
    expect(report.breaches).toEqual([]);
  });

  it("flags breaches with their name and date", async () => {
    const report = await checkBreaches({
      email: "Ada@Example.com",
      apiKey: "k",
      now: NOW,
      fetcher: fake(200, [
        { Title: "Adobe", BreachDate: "2013-10-04", Domain: "adobe.com" },
        { Name: "Collection1", BreachDate: "2019-01-07" },
      ]),
    });
    expect(report.verdict).toBe("flagged");
    expect(report.email).toBe("ada@example.com");
    expect(report.breaches).toEqual([
      { name: "Adobe", date: "2013-10-04", domain: "adobe.com" },
      { name: "Collection1", date: "2019-01-07", domain: undefined },
    ]);
    expect(report.reason).toContain("Adobe (2013-10-04)");
    expect(report.reason).toMatch(/Change that password/);
  });

  it("clears an address on a 404", async () => {
    const report = await checkBreaches({ email: "ada@example.com", apiKey: "k", now: NOW, fetcher: fake(404) });
    expect(report.verdict).toBe("safe");
    expect(report.breaches).toEqual([]);
  });

  it("fails closed on rejected keys, rate limits, errors and network failures", async () => {
    const rejected = await checkBreaches({ email: "ada@example.com", apiKey: "bad", now: NOW, fetcher: fake(401) });
    expect(rejected.verdict).toBe("unchecked");
    expect(rejected.reason).toMatch(/rejected the API key/);

    expect((await checkBreaches({ email: "ada@example.com", apiKey: "k", now: NOW, fetcher: fake(429) })).verdict).toBe("unchecked");
    expect((await checkBreaches({ email: "ada@example.com", apiKey: "k", now: NOW, fetcher: fake(500) })).verdict).toBe("unchecked");
    expect((await checkBreaches({ email: "ada@example.com", apiKey: "k", now: NOW, fetcher: offline() })).verdict).toBe("unchecked");
    expect((await checkBreaches({ email: "ada@example.com", apiKey: "k", now: NOW, fetcher: fake(200, { nope: true }) })).verdict).toBe("unchecked");
  });

  it("treats an empty array as no breaches on record", async () => {
    const report = await checkBreaches({ email: "ada@example.com", apiKey: "k", now: NOW, fetcher: fake(200, []) });
    expect(report.verdict).toBe("safe");
  });

  it("knows when an answer is stale", () => {
    const fresh = { email: "a@b.co", checkedAt: NOW, verdict: "safe" as const, breaches: [], reason: "" };
    expect(dueForCheck(null, NOW)).toBe(true);
    expect(dueForCheck(fresh, NOW + 1000)).toBe(false);
    expect(dueForCheck(fresh, NOW + BREACH_TTL_MS + 1)).toBe(true);
    expect(dueForCheck({ ...fresh, verdict: "unchecked" }, NOW + 1000)).toBe(true);
  });
});
