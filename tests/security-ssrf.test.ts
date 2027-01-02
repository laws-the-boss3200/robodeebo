import { describe, expect, it, vi } from "vitest";
import { isBlockedIp, isPublicHostname, resolvePublicHost, normalizeHost, type DnsLookup } from "@/lib/security/ssrf";
import { checkWebsite, normalizeDomainInput, SiteCheckError } from "@/lib/security/site-check";

const NOW = 1_800_000_000_000;

function lookupFrom(map: Record<string, string[]>): DnsLookup {
  return async (host: string) => {
    const found = map[host];
    if (!found) throw new Error("ENOTFOUND");
    return found.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
  };
}

describe("SSRF guard: IP classification", () => {
  it("blocks private, loopback, link-local, metadata and reserved IPv4", () => {
    for (const ip of [
      "127.0.0.1", "127.255.255.254", "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255",
      "192.168.0.1", "192.168.255.255", "169.254.169.254", "169.254.170.2", "100.100.100.200", "100.64.0.1",
      "0.0.0.0", "0.1.2.3", "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
      "192.0.0.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
    ]) {
      expect(isBlockedIp(ip), ip).toBe(true);
    }
  });

  it("allows public IPv4", () => {
    for (const ip of ["8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "100.63.255.255", "100.128.0.1"]) {
      expect(isBlockedIp(ip), ip).toBe(false);
    }
  });

  it("blocks loopback, link-local, unique-local, multicast, mapped and malformed IPv6", () => {
    for (const ip of [
      "::1", "::", "fe80::1", "febf::1", "fc00::1", "fd12:3456:789a::1", "ff02::1", "ff00::",
      "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:a9fe:a9fe",
      "2001:db8::1", "2002::1", "2001::1", "64:ff9b::7f00:1", "fe80::1%eth0", "not:an:ip", "[::1]",
    ]) {
      expect(isBlockedIp(ip), ip).toBe(true);
    }
  });

  it("allows public IPv6 and IPv4-mapped public addresses", () => {
    for (const ip of ["2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"]) {
      expect(isBlockedIp(ip), ip).toBe(false);
    }
  });
});

describe("SSRF guard: hostnames and DNS resolution", () => {
  it("rejects local names, single labels, IP literals and malformed hosts", async () => {
    for (const host of ["localhost", "foo.localhost", "printer.local", "db.internal", "router.home.arpa", "intranet", "", "a b.com", "user@example.com", "https://example.com", "127.0.0.1", "[::1]"]) {
      expect(isPublicHostname(host), host).toBe(false);
    }
    for (const host of ["example.com", "www.example.co.uk", "sub.domain.example.org", "8.8.8.8"]) {
      expect(isPublicHostname(host), host).toBe(true);
    }
    expect(normalizeHost(" Example.COM. ")).toBe("example.com");
  });

  it("resolves public hosts and refuses any private answer", async () => {
    const ok = await resolvePublicHost("example.com", lookupFrom({ "example.com": ["93.184.216.34"] }));
    expect(ok).toEqual({ ok: true, host: "example.com", addresses: ["93.184.216.34"] });

    const priv = await resolvePublicHost("evil.example", lookupFrom({ "evil.example": ["127.0.0.1"] }));
    expect(priv.ok).toBe(false);

    const metadata = await resolvePublicHost("meta.example", lookupFrom({ "meta.example": ["169.254.169.254"] }));
    expect(metadata.ok).toBe(false);

    const mixed = await resolvePublicHost("mixed.example", lookupFrom({ "mixed.example": ["93.184.216.34", "192.168.1.10"] }));
    expect(mixed.ok).toBe(false);

    const v6 = await resolvePublicHost("v6.example", lookupFrom({ "v6.example": ["::1"] }));
    expect(v6.ok).toBe(false);

    const empty = await resolvePublicHost("missing.example", lookupFrom({}));
    expect(empty.ok).toBe(false);
  });

  it("refuses localhost before DNS is ever asked", async () => {
    const lookup = vi.fn();
    const result = await resolvePublicHost("localhost", lookup as unknown as DnsLookup);
    expect(result.ok).toBe(false);
    expect(lookup).not.toHaveBeenCalled();
  });
});

describe("website check SSRF protection", () => {
  it("rejects IP literals and invalid domains before any fetch", async () => {
    expect(normalizeDomainInput("127.0.0.1")).toBeNull();
    expect(normalizeDomainInput("http://169.254.169.254/latest/meta-data")).toBeNull();
    expect(normalizeDomainInput("javascript:alert(1)")).toBeNull();
    expect(normalizeDomainInput("user:pass@example.com")).toBeNull();
    expect(normalizeDomainInput("EXAMPLE.com")).toEqual({ host: "example.com", startUrl: "https://example.com/" });

    const fetchImpl = vi.fn();
    for (const input of ["localhost", "127.0.0.1", "printer.local", "bad host"]) {
      await expect(checkWebsite(input, { fetchImpl: fetchImpl as unknown as typeof fetch })).rejects.toMatchObject({ code: expect.stringMatching(/invalid_domain|blocked_host/) });
    }
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("refuses a hostname that resolves to a private address", async () => {
    const fetchImpl = vi.fn();
    const lookup = lookupFrom({ "internal.example": ["10.1.2.3"] });
    await expect(checkWebsite("internal.example", { fetchImpl: fetchImpl as unknown as typeof fetch, lookup })).rejects.toMatchObject({ code: "blocked_host" });
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("blocks a redirect to a private or loopback address before following it", async () => {
    const fetchImpl = vi.fn(async () => new Response(null, { status: 302, headers: { location: "http://127.0.0.1/admin" } }));
    const lookup = lookupFrom({ "public.example": ["93.184.216.34"] });
    const error = await checkWebsite("public.example", { fetchImpl: fetchImpl as unknown as typeof fetch, lookup }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(SiteCheckError);
    expect((error as SiteCheckError).code).toBe("redirect_blocked");
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(String((fetchImpl.mock.calls[0] as unknown[])[0])).toBe("https://public.example/");
  });

  it("blocks a redirect to a hostname that resolves privately", async () => {
    const fetchImpl = vi.fn(async () => new Response(null, { status: 302, headers: { location: "https://rebind.example/x" } }));
    const lookup = lookupFrom({ "public.example": ["93.184.216.34"], "rebind.example": ["169.254.169.254"] });
    await expect(checkWebsite("public.example", { fetchImpl: fetchImpl as unknown as typeof fetch, lookup })).rejects.toMatchObject({ code: "redirect_blocked" });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("blocks a redirect to a non-public hostname", async () => {
    const fetchImpl = vi.fn(async () => new Response(null, { status: 302, headers: { location: "http://localhost:8080/secret" } }));
    const lookup = lookupFrom({ "public.example": ["93.184.216.34"] });
    await expect(checkWebsite("public.example", { fetchImpl: fetchImpl as unknown as typeof fetch, lookup })).rejects.toMatchObject({ code: "redirect_blocked" });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("enforces the redirect cap and timeout", async () => {
    let n = 0;
    const fetchRedirects = vi.fn(async () => new Response(null, { status: 302, headers: { location: `/hop${++n}` } }));
    const lookup = lookupFrom({ "public.example": ["93.184.216.34"] });
    await expect(
      checkWebsite("public.example", { fetchImpl: fetchRedirects as unknown as typeof fetch, lookup, maxRedirects: 2 }),
    ).rejects.toMatchObject({ code: "too_many_redirects" });
    expect(fetchRedirects).toHaveBeenCalledTimes(3);

    const hanging = vi.fn(async () => {
      const err = new Error("aborted");
      err.name = "TimeoutError";
      throw err;
    });
    await expect(checkWebsite("public.example", { fetchImpl: hanging as unknown as typeof fetch, lookup })).rejects.toMatchObject({ code: "timeout" });
  });

  it("returns a full report from real checks and honest not-configured states", async () => {
    const fetchImpl = vi.fn(async () =>
      new Response("", {
        status: 200,
        headers: {
          "content-type": "text/html",
          "strict-transport-security": "max-age=31536000; includeSubDomains",
          "content-security-policy": "default-src 'self'",
          "x-frame-options": "DENY",
          "x-content-type-options": "nosniff",
          "referrer-policy": "strict-origin-when-cross-origin",
        },
      }),
    );
    const lookup = lookupFrom({ "example.com": ["93.184.216.34"] });
    const tlsCheck = vi.fn(async () => ({ ok: true, issuer: "Let's Encrypt", validTo: "2027-06-01T00:00:00.000Z", daysLeft: 90, detail: "valid certificate" }));
    const whoisLookup = vi.fn(async (domain: string) => ({
      domain,
      source: "rdap" as const,
      createdAt: "1995-08-14T04:00:00Z",
      ageDays: 11000,
      registrar: "RESERVED-Internet Assigned Numbers Authority",
      registrantRedacted: true,
      registrarCountry: null,
      transferAt: null,
      transferDaysAgo: null,
      detail: "registered 11000 days ago",
    }));
    const report = await checkWebsite("example.com", {
      fetchImpl: fetchImpl as unknown as typeof fetch,
      lookup,
      tlsCheck: tlsCheck as unknown as typeof import("@/lib/scan/tls").checkTls,
      whoisLookup: whoisLookup as unknown as typeof import("@/lib/scan/whois").lookupWhois,
      safeBrowsingKey: "",
      now: NOW,
    });
    expect(report.ok).toBe(true);
    expect(report.domain).toBe("example.com");
    expect(report.https.usesHttps).toBe(true);
    expect(report.https.certificate?.ok).toBe(true);
    expect(report.headers.grade).toBe("A");
    expect(report.domainAge.ageDays).toBe(11000);
    expect(report.domainAge.young).toBe(false);
    expect(report.safeBrowsing.status).toBe("not_configured");
    expect(report.safeBrowsing.detail).toMatch(/not configured/i);
    expect(report.fixes).toEqual([]);
    expect(report.summary).toMatch(/valid certificate/);
    // The certificate host was verified only after DNS produced a public address.
    expect(tlsCheck).toHaveBeenCalledWith("example.com", expect.objectContaining({ now: NOW }));
  });

  it("reports header fixes, flagged Safe Browsing and a young domain in plain words", async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("https://safebrowsing.googleapis.com/")) {
        return new Response(JSON.stringify({ matches: [{ threatType: "MALWARE" }] }), { status: 200 });
      }
      return new Response("", { status: 200, headers: { "content-type": "text/html" } });
    });
    const lookup = lookupFrom({ "shady.example": ["93.184.216.34"] });
    const report = await checkWebsite("shady.example", {
      fetchImpl: fetchImpl as unknown as typeof fetch,
      lookup,
      tlsCheck: (async () => ({ ok: true, issuer: "X", validTo: "2027-01-01T00:00:00.000Z", daysLeft: 5, detail: "valid certificate" })) as unknown as typeof import("@/lib/scan/tls").checkTls,
      whoisLookup: (async (domain: string) => ({
        domain,
        source: "rdap" as const,
        createdAt: "2026-12-20T00:00:00Z",
        ageDays: 12,
        registrar: "Test Registrar",
        registrantRedacted: true,
        registrarCountry: null,
        transferAt: null,
        transferDaysAgo: null,
        detail: "registered 12 days ago",
      })) as unknown as typeof import("@/lib/scan/whois").lookupWhois,
      safeBrowsingKey: "gsb-key",
      now: NOW,
    });
    expect(report.domainAge.young).toBe(true);
    expect(report.safeBrowsing.status).toBe("flagged");
    expect(report.headers.grade).toBe("F");
    expect(report.fixes.length).toBeGreaterThanOrEqual(7);
    expect(report.fixes.join(" ")).toMatch(/Strict-Transport-Security/);
    expect(report.fixes.join(" ")).toMatch(/expires in 5 day/);
    expect(report.fixes.join(" ")).toMatch(/Safe Browsing/);
    expect(report.summary).toMatch(/header issue/);
  });
});
