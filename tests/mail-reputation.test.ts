import { describe, expect, it, vi } from "vitest";
import { checkSafeBrowsing, checkUrl, checkUrlhaus, combineReport } from "@/lib/mail/reputation";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

describe("Google Safe Browsing", () => {
  it("flags a threat match", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ matches: [{ threatType: "SOCIAL_ENGINEERING" }] }));
    const result = await checkSafeBrowsing(["https://evil.example"], "key", { fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(result.verdict).toBe("flagged");
    expect(result.detail).toContain("SOCIAL_ENGINEERING");
  });

  it("clears a URL with no match", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({}));
    expect((await checkSafeBrowsing(["https://ok.example"], "key", { fetchImpl: fetchImpl as unknown as typeof fetch })).verdict).toBe("safe");
  });

  it("is unverified without a key and on HTTP errors", async () => {
    expect((await checkSafeBrowsing(["https://ok.example"], "")).verdict).toBe("unknown");
    const fetchImpl = vi.fn(async () => jsonResponse({}, 503));
    expect((await checkSafeBrowsing(["https://ok.example"], "key", { fetchImpl: fetchImpl as unknown as typeof fetch })).verdict).toBe("unknown");
  });

  it("is unverified when the request throws", async () => {
    const fetchImpl = vi.fn(async () => {
      throw new Error("network down");
    });
    const result = await checkSafeBrowsing(["https://ok.example"], "key", { fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(result.verdict).toBe("unknown");
    expect(result.detail).toBe("network down");
  });
});

describe("URLhaus", () => {
  it("flags a listed URL", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ query_status: "ok", threat: "malware_download", url_status: "online" }));
    const result = await checkUrlhaus("https://evil.example/x", { fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(result.verdict).toBe("flagged");
    expect(result.detail).toContain("malware_download");
  });

  it("clears a URL that is not listed", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ query_status: "no_results" }));
    expect((await checkUrlhaus("https://ok.example", { fetchImpl: fetchImpl as unknown as typeof fetch })).verdict).toBe("safe");
  });

  it("is unverified on any other answer", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ query_status: "is_blacklisted" }));
    expect((await checkUrlhaus("https://ok.example", { fetchImpl: fetchImpl as unknown as typeof fetch })).verdict).toBe("unknown");
  });
});

describe("verdict combination", () => {
  it("returns only safe, flagged or unverified", () => {
    const flagged = combineReport(
      [
        { source: "Google Safe Browsing", verdict: "safe", detail: "no threat match" },
        { source: "URLhaus", verdict: "flagged", detail: "malware" },
      ],
      true,
    );
    expect(flagged.verdict).toBe("flagged");

    const safe = combineReport(
      [
        { source: "Google Safe Browsing", verdict: "safe", detail: "no threat match" },
        { source: "URLhaus", verdict: "safe", detail: "not listed" },
      ],
      true,
    );
    expect(safe.verdict).toBe("safe");
    expect(JSON.stringify(safe)).not.toMatch(/score/i);
  });

  it("fails closed when a source cannot answer", () => {
    const report = combineReport(
      [
        { source: "Google Safe Browsing", verdict: "safe", detail: "no threat match" },
        { source: "URLhaus", verdict: "unknown", detail: "HTTP 500" },
      ],
      true,
    );
    expect(report.verdict).toBe("unverified");
  });

  it("will not claim Safe Browsing when it was not consulted", () => {
    const report = combineReport([{ source: "URLhaus", verdict: "safe", detail: "not listed" }], true);
    expect(report.verdict).toBe("unverified");
  });
});

describe("checkUrl", () => {
  it("queries both sources and clears only when both answer", async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("safebrowsing")) return jsonResponse({});
      return jsonResponse({ query_status: "no_results" });
    });
    const report = await checkUrl("https://ok.example", { safeBrowsingKey: "key", fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(report.verdict).toBe("safe");
    expect(report.sources.map((s) => s.source)).toEqual(["Google Safe Browsing", "URLhaus"]);
  });

  it("is unverified with no key configured", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ query_status: "no_results" }));
    const report = await checkUrl("https://ok.example", { fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(report.verdict).toBe("unverified");
  });
});
