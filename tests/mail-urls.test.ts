import { describe, expect, it } from "vitest";
import {
  domainOf,
  followRedirects,
  hostOf,
  repairProtocol,
  stripTracking,
  unwindUrl,
  type HeadFetcher,
} from "@/lib/mail/urls";

describe("protocol repair", () => {
  it("adds https to a bare domain", () => {
    expect(repairProtocol("example.com/path")).toEqual({ url: "https://example.com/path", added: true });
  });
  it("adds https to a protocol-relative link", () => {
    expect(repairProtocol("//example.com/login")).toEqual({ url: "https://example.com/login", added: true });
  });
  it("leaves a complete URL alone", () => {
    expect(repairProtocol("http://example.com")).toEqual({ url: "http://example.com", added: false });
  });
  it("does not pretend javascript: is http", () => {
    expect(repairProtocol("javascript:alert(1)").added).toBe(false);
  });
});

describe("unwinding", () => {
  it("unwraps a URL carried inside a redirect parameter", () => {
    const result = unwindUrl("https://t.co/redirect?url=https%3A%2F%2Fevil.example%2Flogin");
    expect(result.nested).toBe(true);
    expect(result.url).toBe("https://evil.example/login");
  });

  it("unwraps a base64-encoded destination", () => {
    const encoded = Buffer.from("https://evil.example/payload").toString("base64");
    const result = unwindUrl(`https://click.example/r?u=${encodeURIComponent(encoded)}`);
    expect(result.url).toBe("https://evil.example/payload");
  });

  it("decodes double-encoded input", () => {
    const result = unwindUrl("https://example.com/%252e%252e/%252e%252e/etc/passwd");
    expect(result.url).toContain("/../../etc/passwd");
  });

  it("blocks javascript: and data: schemes outright", () => {
    expect(unwindUrl("javascript:fetch('//evil')").blocked).toBe(true);
    expect(unwindUrl("data:text/html;base64,PHNjcmlwdD4=").blocked).toBe(true);
  });

  it("fails closed on malformed input", () => {
    expect(unwindUrl("http://[not-a-host").blocked).toBe(true);
    expect(unwindUrl("").blocked).toBe(true);
  });

  it("flags punycode hostnames as possible homographs", () => {
    const result = unwindUrl("https://xn--pypal-4ve.example/login");
    expect(result.punycode).toBe(true);
  });

  it("strips tracking parameters but keeps meaningful ones", () => {
    const cleaned = stripTracking("https://example.com/a?utm_source=x&id=42&fbclid=y&b=2");
    expect(cleaned).toBe("https://example.com/a?b=2&id=42");
  });
});

describe("redirect chains", () => {
  const table: Record<string, { status: number; location: string | null }> = {
    "https://short.example/a": { status: 301, location: "https://mid.example/b" },
    "https://mid.example/b": { status: 302, location: "/c" },
    "https://mid.example/c": { status: 200, location: null },
  };
  const fetcher: HeadFetcher = async (url) => table[url] ?? { status: 404, location: null };

  it("follows to the end and counts hops", async () => {
    const result = await followRedirects("https://short.example/a", fetcher);
    expect(result.finalUrl).toBe("https://mid.example/c");
    expect(result.hops).toBe(2);
    expect(result.chain).toHaveLength(3);
    expect(result.error).toBeNull();
  });

  it("detects a redirect loop", async () => {
    const loop: HeadFetcher = async (url) =>
      url === "https://a.example/" ? { status: 302, location: "https://b.example/" } : { status: 302, location: "https://a.example/" };
    const result = await followRedirects("https://a.example/", loop);
    expect(result.loop).toBe(true);
  });

  it("stops at the hop limit", async () => {
    let n = 0;
    const endless: HeadFetcher = async () => ({ status: 302, location: `https://x.example/${++n}` });
    const result = await followRedirects("https://x.example/0", endless, 3);
    expect(result.hops).toBe(3);
    expect(result.error).toBe("redirect limit reached");
  });

  it("reports a network failure instead of guessing", async () => {
    const failing: HeadFetcher = async () => {
      throw new Error("timeout");
    };
    const result = await followRedirects("https://x.example/", failing);
    expect(result.error).toBe("timeout");
  });
});

describe("domain helpers", () => {
  it("handles two-part suffixes", () => {
    expect(domainOf("https://mail.example.co.uk/x")).toBe("example.co.uk");
    expect(domainOf("https://a.b.example.com")).toBe("example.com");
  });
  it("returns null for garbage", () => {
    expect(hostOf("not a url")).toBeNull();
    expect(domainOf("nope")).toBeNull();
  });
});
