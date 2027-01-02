import { describe, expect, it, vi } from "vitest";
import {
  matchPwnedRange,
  normalizePwnedPrefix,
  parsePwnedRange,
  passwordStrength,
  pwnedPrefix,
  pwnedSuffix,
  sha1Hex,
} from "@/lib/security/password";
import { fetchPwnedRange, PWNED_RANGE_ENDPOINT } from "@/lib/security/pwned";

describe("password strength", () => {
  it("labels empty, common and strong passwords", () => {
    expect(passwordStrength("").score).toBe(0);
    expect(passwordStrength("").label).toBe("Very weak");
    expect(passwordStrength("password").score).toBeLessThanOrEqual(1);
    expect(passwordStrength("password").checks.find((c) => c.id === "common")?.pass).toBe(false);
    const strong = passwordStrength("Correct-Horse-9-Battery!");
    expect(strong.score).toBe(4);
    expect(strong.label).toBe("Very strong");
    expect(strong.checks.every((c) => c.pass)).toBe(true);
    expect(strong.suggestions[0]).toMatch(/Good length/);
  });

  it("caps short, repeated and common passwords", () => {
    expect(passwordStrength("Ab1!").score).toBeLessThanOrEqual(1);
    expect(passwordStrength("aaaaaaaaaaaa").score).toBeLessThanOrEqual(1);
    expect(passwordStrength("aaaaaaaaaaaa").checks.find((c) => c.id === "repeat")?.pass).toBe(false);
    expect(passwordStrength("Abcdefgh1234!").score).toBeGreaterThanOrEqual(3);
    expect(passwordStrength("abcdefgh").suggestions.join(" ")).toMatch(/12 characters/);
  });
});

describe("k-anonymity hashing", () => {
  it("hashes SHA-1 in uppercase hex and sends only the first 5 characters", async () => {
    const hash = await sha1Hex("password");
    expect(hash).toBe("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    expect(pwnedPrefix(hash)).toBe("5BAA6");
    expect(pwnedPrefix(hash)).toHaveLength(5);
    expect(pwnedSuffix(hash)).toHaveLength(35);
    expect(pwnedPrefix(hash) + pwnedSuffix(hash)).toBe(hash);
  });

  it("validates a 5-character hex prefix", () => {
    expect(normalizePwnedPrefix("a94a3")).toBe("A94A3");
    expect(normalizePwnedPrefix(" A94A3 ")).toBe("A94A3");
    for (const bad of ["", "A94A", "A94A3B", "ZZZZZ", "A94A-", null, undefined, 12345]) {
      expect(normalizePwnedPrefix(bad as unknown), String(bad)).toBeNull();
    }
  });

  it("parses the range response, compares suffixes locally and ignores padding", () => {
    const sha1 = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
    const body = [
      "1E4C9B93F3F0682250B6CF8331B7EE68FD8:123",
      "003D68EB55068C33ACE09247EE4C639306B:3",
      "00000000000000000000000000000000000:0",
      "garbage line",
      "1E4C9B93F3F0682250B6CF8331B7EE68FD8:0",
    ].join("\r\n");
    const range = parsePwnedRange(body);
    expect(range.get("1E4C9B93F3F0682250B6CF8331B7EE68FD8")).toBe(123);
    expect(range.has("00000000000000000000000000000000000")).toBe(false);
    expect(matchPwnedRange(sha1, body)).toBe(123);
    expect(matchPwnedRange("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", body)).toBe(0);
    expect(matchPwnedRange("not-a-hash", body)).toBe(0);
    const padded = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:0";
    expect(matchPwnedRange(sha1, padded)).toBe(0);
  });
});

describe("server-side range lookup", () => {
  it("sends only the prefix with Add-Padding on and returns the range body", async () => {
    const fetcher = vi.fn(async () => new Response("1E4C9B93F3F0682250B6CF8331B7EE68FD8:123", { status: 200 }));
    const result = await fetchPwnedRange("5baa6", { fetcher: fetcher as unknown as typeof fetch });
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.body).toContain(":123");
    const [url, init] = fetcher.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(PWNED_RANGE_ENDPOINT + "5BAA6");
    expect((init.headers as Record<string, string>)["Add-Padding"]).toBe("true");
    // Only the 5-character prefix leaves the server: the hash suffix never does.
    expect(String(url)).not.toContain("1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    expect(String(url)).toMatch(/\/range\/5BAA6$/);
  });

  it("rejects bad prefixes before any network call", async () => {
    const fetcher = vi.fn();
    const result = await fetchPwnedRange("XYZ", { fetcher: fetcher as unknown as typeof fetch });
    expect(result.ok).toBe(false);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("reports upstream failures honestly", async () => {
    const limited = await fetchPwnedRange("5BAA6", { fetcher: (async () => new Response("", { status: 429 })) as unknown as typeof fetch });
    expect(limited).toMatchObject({ ok: false, status: 429 });
    const failed = await fetchPwnedRange("5BAA6", { fetcher: (async () => new Response("", { status: 500 })) as unknown as typeof fetch });
    expect(failed).toMatchObject({ ok: false, status: 502 });
    const offline = await fetchPwnedRange("5BAA6", {
      fetcher: (async () => {
        throw new Error("down");
      }) as unknown as typeof fetch,
    });
    expect(offline.ok).toBe(false);
    if (!offline.ok) expect(offline.error).toMatch(/did not answer/);
  });
});
