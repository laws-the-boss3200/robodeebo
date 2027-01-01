import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  __resetScanState,
  describeUnknownSource,
  foldLeet,
  isPrivateHost,
  levenshtein,
  lookalikeOf,
  scanFeed,
  scanUrl,
  verdictFromChecks,
  type ScanCheck,
} from "@/lib/scan/engine";
import { __resetRdapBootstrapForTests, lookupWhois, rdapBaseFrom, type WhoisInfo } from "@/lib/scan/whois";
import type { TlsInfo } from "@/lib/scan/tls";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function check(id: ScanCheck["id"], state: ScanCheck["state"], detail = ""): ScanCheck {
  const labels: Record<ScanCheck["id"], string> = {
    destination: "Real destination",
    domain_age: "Domain age",
    whois: "WHOIS signals",
    reputation: "Reputation",
    lookalike: "Lookalike check",
    connection: "Connection",
  };
  return { id, label: labels[id], state, detail };
}

const allPass: ScanCheck[] = [
  check("destination", "pass", "No redirects"),
  check("domain_age", "pass", "Domain registered 4000 days ago"),
  check("whois", "pass", "Registrar Example Registrar"),
  check("reputation", "pass", "Not listed"),
  check("lookalike", "pass", "No brand lookalike found"),
  check("connection", "pass", "Valid certificate"),
];

const NOW = Date.parse("2026-12-21T00:00:00Z");

const cleanWhois: WhoisInfo = {
  domain: "example.com",
  source: "rdap",
  createdAt: "2016-01-01T00:00:00Z",
  ageDays: 3942,
  registrar: "Example Registrar",
  registrantRedacted: true,
  registrarCountry: null,
  transferAt: null,
  transferDaysAgo: null,
  detail: "registered 3942 days ago, registrar Example Registrar, registrant details hidden",
};

const cleanTls: TlsInfo = { ok: true, issuer: "Example CA", validTo: "2027-06-01T00:00:00Z", daysLeft: 162, detail: "valid certificate" };

function cleanFetch() {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "HEAD") return new Response(null, { status: 200 });
    const url = String(input);
    if (url.includes("safebrowsing")) return jsonResponse({});
    if (url.includes("urlhaus")) return jsonResponse({ query_status: "no_results" });
    if (url.includes("rdap")) return jsonResponse({});
    return jsonResponse({}, 404);
  });
}

/** URLhaus without an Auth-Key answers HTTP 401, as it does in production. */
function urlhaus401Fetch() {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "HEAD") return new Response(null, { status: 200 });
    const url = String(input);
    if (url.includes("safebrowsing")) return jsonResponse({});
    if (url.includes("urlhaus")) return jsonResponse({ error: "Unauthorized" }, 401);
    return jsonResponse({}, 404);
  });
}

function deps(over: Partial<Parameters<typeof scanUrl>[1]> = {}) {
  return {
    fetchImpl: cleanFetch() as unknown as typeof fetch,
    safeBrowsingKey: "test-key",
    urlhausAuthKey: "uh-test-key",
    now: NOW,
    whoisLookup: vi.fn(async () => cleanWhois),
    tlsCheck: vi.fn(async () => cleanTls),
    ...over,
  };
}

beforeEach(() => __resetScanState());

describe("verdict logic (pure)", () => {
  it("Safe only when all six checks pass", () => {
    const outcome = verdictFromChecks(allPass);
    expect(outcome.verdict).toBe("safe");
    expect(outcome.notes).toEqual([]);
  });

  it("one weak signal gives Caution", () => {
    const checks = allPass.map((c) => (c.id === "domain_age" ? check("domain_age", "warn", "Domain registered 5 days ago") : c));
    const result = verdictFromChecks(checks);
    expect(result.verdict).toBe("caution");
    expect(result.redFlags).toContain("Domain registered 5 days ago");
  });

  it("a hard red flag gives Avoid", () => {
    const checks = allPass.map((c) => (c.id === "reputation" ? check("reputation", "fail", "URLhaus: malware") : c));
    const result = verdictFromChecks(checks);
    expect(result.verdict).toBe("avoid");
    expect(result.redFlags.join(" ")).toContain("URLhaus");
  });

  it("an unknown source blocks Safe and is listed under notes, not red flags", () => {
    const checks = allPass.map((c) => (c.id === "reputation" ? check("reputation", "unknown", "Google Safe Browsing could not check: not configured") : c));
    const result = verdictFromChecks(checks);
    expect(result.verdict).toBe("caution");
    expect(result.redFlags).toEqual([]);
    expect(result.notes.join(" ")).toContain("Google Safe Browsing");
    expect(result.notes.join(" ")).toMatch(/could not/);
    expect(result.confidence).toMatch(/never calls a link Safe/i);
  });

  it("a new domain with a brand lookalike gives Avoid", () => {
    const checks = allPass.map((c) => {
      if (c.id === "domain_age") return check("domain_age", "warn", "Domain registered 2 days ago");
      if (c.id === "lookalike") return check("lookalike", "warn", "Looks like paypal but runs on paypal-secure.top");
      return c;
    });
    expect(verdictFromChecks(checks).verdict).toBe("avoid");
  });

  it("a new domain alone gives Caution, not Avoid", () => {
    const checks = allPass.map((c) => (c.id === "domain_age" ? check("domain_age", "warn", "Domain registered 2 days ago") : c));
    expect(verdictFromChecks(checks).verdict).toBe("caution");
  });
});

describe("unanswered sources", () => {
  it("describes a URLhaus 401 as could not check, not as a threat", () => {
    const text = describeUnknownSource({ source: "URLhaus", verdict: "unknown", detail: "HTTP 401" });
    expect(text).toBe("URLhaus could not check: needs an Auth-Key (HTTP 401)");
    expect(text).not.toMatch(/malware|threat|flagged/i);
  });

  it("describes a missing Safe Browsing key as not configured", () => {
    expect(describeUnknownSource({ source: "Google Safe Browsing", verdict: "unknown", detail: "not configured" })).toBe(
      "Google Safe Browsing could not check: not configured",
    );
  });

  it("keeps other failures plain", () => {
    expect(describeUnknownSource({ source: "URLhaus", verdict: "unknown", detail: "HTTP 503" })).toBe("URLhaus could not check: HTTP 503");
  });
});

describe("lookalike check", () => {
  it("flags brand names on the wrong domain", () => {
    expect(lookalikeOf("paypal-secure.top")).toBe("paypal");
    expect(lookalikeOf("secure-paypal-login.com")).toBe("paypal");
    expect(lookalikeOf("paypal.evil.example")).toBe("paypal");
    expect(lookalikeOf("login.microsoft-verify.com")).toBe("microsoft");
  });

  it("flags typosquats and digit swaps", () => {
    expect(lookalikeOf("paypa1.com")).toBe("paypal");
    expect(lookalikeOf("paypall.com")).toBe("paypal");
    expect(lookalikeOf("faceb00k.com")).toBe("facebook");
    expect(foldLeet("paypa1")).toBe("paypal");
    expect(levenshtein("paypal", "paypall")).toBe(1);
  });

  it("does not flag the real brand domains or ordinary words", () => {
    expect(lookalikeOf("www.paypal.com")).toBeNull();
    expect(lookalikeOf("login.microsoft.com")).toBeNull();
    expect(lookalikeOf("pineapple.com")).toBeNull();
    expect(lookalikeOf("example.com")).toBeNull();
    expect(lookalikeOf("mybank.example")).toBeNull();
  });
});

describe("private address guard", () => {
  it("blocks local and private hosts", () => {
    for (const host of ["localhost", "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.169.254", "::1", "service.internal", "printer.local"]) {
      expect(isPrivateHost(host), host).toBe(true);
    }
  });
  it("allows public hosts", () => {
    for (const host of ["example.com", "8.8.8.8", "paypal.com"]) expect(isPrivateHost(host), host).toBe(false);
  });
});

describe("scanUrl", () => {
  it("returns Safe with reasons when every source answers clean", async () => {
    const result = await scanUrl("https://example.com", deps());
    expect(result.verdict).toBe("safe");
    expect(result.checks).toHaveLength(6);
    expect(result.checks.every((c) => c.state === "pass")).toBe(true);
    expect(result.destination).toBe("https://example.com/");
    expect(result.redFlags).toEqual([]);
    expect(result.notes).toEqual([]);
  });

  it("skips URLhaus when no Auth-Key is configured, so a clean link is Safe and the skip is stated", async () => {
    const fetchImpl = urlhaus401Fetch();
    const result = await scanUrl("https://example.com", deps({ fetchImpl: fetchImpl as unknown as typeof fetch, urlhausAuthKey: "" }));
    expect(result.verdict).toBe("safe");
    expect(result.redFlags).toEqual([]);
    expect(result.notes).toEqual([]);
    const rep = result.checks.find((c) => c.id === "reputation")!;
    expect(rep.state).toBe("pass");
    expect(rep.detail).toBe("Not listed by Google Safe Browsing. URLhaus not configured, skipped");
    expect(fetchImpl.mock.calls.some((c) => String(c[0]).includes("urlhaus"))).toBe(false);
  });

  it("is still Caution when URLhaus is skipped but Safe Browsing is not configured", async () => {
    const result = await scanUrl("https://example.com", deps({ urlhausAuthKey: "", safeBrowsingKey: "" }));
    expect(result.verdict).toBe("caution");
    expect(result.notes.join(" ")).toContain("Google Safe Browsing");
  });

  it("still gives Avoid on a Safe Browsing hit when URLhaus is skipped", async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "HEAD") return new Response(null, { status: 200 });
      const url = String(input);
      if (url.includes("safebrowsing")) return jsonResponse({ matches: [{ threatType: "MALWARE" }] });
      return jsonResponse({ error: "Unauthorized" }, 401);
    });
    const result = await scanUrl("http://testsafebrowsing.example/s/malware.html", deps({ fetchImpl: fetchImpl as unknown as typeof fetch, urlhausAuthKey: "" }));
    expect(result.verdict).toBe("avoid");
  });

  it("treats a URLhaus 401 as could not check: Caution, no red flag, reported in notes", async () => {
    const result = await scanUrl("https://example.com", deps({ fetchImpl: urlhaus401Fetch() as unknown as typeof fetch }));
    expect(result.verdict).toBe("caution");
    expect(result.redFlags).toEqual([]);
    expect(result.redFlags.join(" ")).not.toContain("URLhaus");
    expect(result.notes.join(" ")).toContain("URLhaus could not check");
    expect(result.notes.join(" ")).toContain("HTTP 401");
    expect(result.notes.join(" ")).toContain("Auth-Key");
    const rep = result.checks.find((c) => c.id === "reputation")!;
    expect(rep.state).toBe("unknown");
    expect(rep.detail).toContain("URLhaus could not check");
    expect(result.confidence).toMatch(/not cleared/i);
  });

  it("treats a failing URLhaus request as could not check, never Safe", async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "HEAD") return new Response(null, { status: 200 });
      const url = String(input);
      if (url.includes("safebrowsing")) return jsonResponse({});
      if (url.includes("urlhaus")) throw new Error("network down");
      return jsonResponse({}, 404);
    });
    const result = await scanUrl("https://example.com", deps({ fetchImpl: fetchImpl as unknown as typeof fetch }));
    expect(result.verdict).toBe("caution");
    expect(result.redFlags).toEqual([]);
    expect(result.notes.join(" ")).toContain("URLhaus could not check: network down");
  });

  it("still gives Avoid when a URL is flagged and URLhaus cannot answer", async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "HEAD") return new Response(null, { status: 200 });
      const url = String(input);
      if (url.includes("safebrowsing")) return jsonResponse({ matches: [{ threatType: "SOCIAL_ENGINEERING" }] });
      if (url.includes("urlhaus")) return jsonResponse({ error: "Unauthorized" }, 401);
      return jsonResponse({}, 404);
    });
    const result = await scanUrl("https://phish.example/login", deps({ fetchImpl: fetchImpl as unknown as typeof fetch }));
    expect(result.verdict).toBe("avoid");
    expect(result.redFlags.join(" ")).toContain("SOCIAL_ENGINEERING");
    expect(result.notes.join(" ")).toContain("URLhaus could not check");
  });

  it("is Caution, never Safe, when the Safe Browsing key is missing", async () => {
    const result = await scanUrl("https://example.com", deps({ safeBrowsingKey: "" }));
    expect(result.verdict).toBe("caution");
    const rep = result.checks.find((c) => c.id === "reputation")!;
    expect(rep.state).toBe("unknown");
    expect(rep.detail).toContain("Google Safe Browsing");
    expect(rep.detail).toContain("not configured");
    expect(result.redFlags).toEqual([]);
    expect(result.notes.join(" ")).toContain("Google Safe Browsing could not check");
  });

  it("gives Avoid on a URLhaus hit", async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "HEAD") return new Response(null, { status: 200 });
      const url = String(input);
      if (url.includes("safebrowsing")) return jsonResponse({});
      if (url.includes("urlhaus")) return jsonResponse({ query_status: "ok", threat: "malware_download", url_status: "online" });
      return jsonResponse({});
    });
    const result = await scanUrl("https://evil.example/file", deps({ fetchImpl: fetchImpl as unknown as typeof fetch }));
    expect(result.verdict).toBe("avoid");
    expect(result.redFlags.join(" ")).toContain("URLhaus");
  });

  it("gives Avoid on a Safe Browsing hit", async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "HEAD") return new Response(null, { status: 200 });
      const url = String(input);
      if (url.includes("safebrowsing")) return jsonResponse({ matches: [{ threatType: "SOCIAL_ENGINEERING" }] });
      if (url.includes("urlhaus")) return jsonResponse({ query_status: "no_results" });
      return jsonResponse({});
    });
    const result = await scanUrl("https://phish.example/login", deps({ fetchImpl: fetchImpl as unknown as typeof fetch }));
    expect(result.verdict).toBe("avoid");
    expect(result.redFlags.join(" ")).toContain("SOCIAL_ENGINEERING");
  });

  it("is Caution, never Safe, when RDAP cannot answer", async () => {
    const whoisLookup = vi.fn(async () => ({
      ...cleanWhois,
      source: "none" as const,
      ageDays: null,
      createdAt: null,
      registrar: null,
      detail: "RDAP lookup failed: timeout",
    }));
    const result = await scanUrl("https://example.com", deps({ whoisLookup }));
    expect(result.verdict).toBe("caution");
    expect(result.checks.find((c) => c.id === "domain_age")!.state).toBe("unknown");
    expect(result.checks.find((c) => c.id === "whois")!.state).toBe("unknown");
  });

  it("is Caution when the certificate cannot be verified", async () => {
    const tlsCheck = vi.fn(async () => ({ ok: null, issuer: null, validTo: null, daysLeft: null, detail: "TLS check timed out" }) as TlsInfo);
    const result = await scanUrl("https://example.com", deps({ tlsCheck }));
    expect(result.verdict).toBe("caution");
    expect(result.checks.find((c) => c.id === "connection")!.state).toBe("unknown");
  });

  it("gives Avoid for a new domain with a brand lookalike", async () => {
    const whoisLookup = vi.fn(async () => ({
      ...cleanWhois,
      domain: "paypal-secure.top",
      ageDays: 2,
      createdAt: "2026-12-19T00:00:00Z",
      registrar: "Cheap Registrar",
      detail: "registered 2 days ago, registrar Cheap Registrar, registrant details hidden",
    }));
    const result = await scanUrl("https://paypal-secure.top/login", deps({ whoisLookup }));
    expect(result.verdict).toBe("avoid");
    expect(result.redFlags.join(" ")).toMatch(/known brand/i);
  });

  it("gives Avoid for javascript: and data: links without any network call", async () => {
    const fetchImpl = cleanFetch();
    const result = await scanUrl("javascript:alert(1)", deps({ fetchImpl: fetchImpl as unknown as typeof fetch }));
    expect(result.verdict).toBe("avoid");
    expect(result.notes).toEqual([]);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("refuses private hosts without any network call", async () => {
    const fetchImpl = cleanFetch();
    const result = await scanUrl("http://127.0.0.1/admin", deps({ fetchImpl: fetchImpl as unknown as typeof fetch }));
    expect(result.verdict).toBe("avoid");
    expect(result.checks[0]!.detail).toMatch(/private or local/i);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("unwinds a tinyurl-style chain when the final hop resets the HEAD request", async () => {
    const table: Record<string, { status: number; location: string | null }> = {
      "https://tinyurl.com/2p8x": { status: 301, location: "http://www.fannybatter.example/a.html" },
      "http://www.fannybatter.example/a.html": { status: 302, location: "https://ww38.fannybatter.example/a.html" },
    };
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === "HEAD" || init?.method === "GET") {
        if (url.startsWith("https://ww38.")) {
          if (init.method === "HEAD") throw new TypeError("fetch failed");
          return new Response(null, { status: 200 });
        }
        const hop = table[url] ?? { status: 200, location: null };
        return new Response(null, { status: hop.status, headers: hop.location ? { location: hop.location } : {} });
      }
      if (url.includes("safebrowsing")) return jsonResponse({});
      if (url.includes("urlhaus")) return jsonResponse({ query_status: "no_results" });
      return jsonResponse({});
    });
    const result = await scanUrl("https://tinyurl.com/2p8x", deps({ fetchImpl: fetchImpl as unknown as typeof fetch }));
    expect(result.destination).toBe("https://ww38.fannybatter.example/a.html");
    expect(result.checks.find((c) => c.id === "destination")!.detail).toContain("2 redirects to ww38.fannybatter.example");
  });

  it("keeps the redirects already followed when a later hop hangs past its timeout", async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === "HEAD" || init?.method === "GET") {
        if (url === "https://short.example/x") return new Response(null, { status: 301, headers: { location: "https://slow.example/landing" } });
        return new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => reject(Object.assign(new Error("This operation was aborted"), { name: "AbortError" })));
        });
      }
      if (url.includes("safebrowsing")) return jsonResponse({});
      if (url.includes("urlhaus")) return jsonResponse({ query_status: "no_results" });
      return jsonResponse({});
    });
    const result = await scanUrl("https://short.example/x", deps({ fetchImpl: fetchImpl as unknown as typeof fetch, timeoutMs: 150 }));
    expect(result.destination).toBe("https://slow.example/landing");
    expect(result.checks.find((c) => c.id === "destination")!.state).toBe("unknown");
  });

  it("stops at a redirect to a private address", async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "HEAD" || init?.method === "GET") {
        return new Response(null, { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data" } });
      }
      return jsonResponse({});
    });
    const result = await scanUrl("https://short.example/meta", deps({ fetchImpl: fetchImpl as unknown as typeof fetch }));
    expect(result.verdict).toBe("avoid");
    expect(result.checks[0]!.detail).toMatch(/private or local/i);
    expect(fetchImpl.mock.calls.some((c) => String(c[0]).includes("169.254"))).toBe(false);
  });

  it("flags a three-hop redirect chain as Caution and reports the real destination", async () => {
    const table: Record<string, { status: number; location: string | null }> = {
      "https://bit.ly/x": { status: 301, location: "https://hop1.example/a" },
      "https://hop1.example/a": { status: 302, location: "https://hop2.example/b" },
      "https://hop2.example/b": { status: 302, location: "https://final.example/landing" },
    };
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === "HEAD") {
        const hop = table[url] ?? { status: 200, location: null };
        return new Response(null, { status: hop.status, headers: hop.location ? { location: hop.location } : {} });
      }
      if (url.includes("safebrowsing")) return jsonResponse({});
      if (url.includes("urlhaus")) return jsonResponse({ query_status: "no_results" });
      return jsonResponse({});
    });
    const result = await scanUrl("https://bit.ly/x", deps({ fetchImpl: fetchImpl as unknown as typeof fetch }));
    expect(result.destination).toBe("https://final.example/landing");
    expect(result.checks.find((c) => c.id === "destination")!.detail).toContain("3 hops");
    expect(result.verdict).toBe("caution");
  });

  it("answers within the time budget when a source hangs", async () => {
    const hanging = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "HEAD") return Promise.resolve(new Response(null, { status: 200 }));
      const url = String(input);
      if (url.includes("safebrowsing")) return Promise.resolve(jsonResponse({}));
      if (url.includes("urlhaus")) return new Promise<Response>(() => undefined);
      return Promise.resolve(jsonResponse({}, 404));
    });
    const started = Date.now();
    const result = await scanUrl("https://example.com", deps({ fetchImpl: hanging as unknown as typeof fetch, timeoutMs: 120 }));
    expect(Date.now() - started).toBeLessThan(2000);
    expect(result.verdict).toBe("caution");
  });

  it("returns the original scan duration on a cached result", async () => {
    const slow = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      await new Promise((r) => setTimeout(r, 30));
      if (init?.method === "HEAD") return new Response(null, { status: 200 });
      const url = String(input);
      if (url.includes("urlhaus")) return jsonResponse({ query_status: "no_results" });
      return jsonResponse({});
    });
    const d = deps({ fetchImpl: slow as unknown as typeof fetch });
    const first = await scanUrl("https://example.com", d);
    const second = await scanUrl("https://example.com", d);
    expect(first.elapsedMs).toBeGreaterThanOrEqual(25);
    expect(second.cached).toBe(true);
    expect(second.elapsedMs).toBe(first.elapsedMs);
  });

  it("caches a result for the same link for an hour", async () => {
    const fetchImpl = cleanFetch();
    const d = deps({ fetchImpl: fetchImpl as unknown as typeof fetch });
    const first = await scanUrl("https://example.com", d);
    const second = await scanUrl("https://example.com", d);
    expect(first.cached).toBe(false);
    expect(second.cached).toBe(true);
    const callsAfterFirst = fetchImpl.mock.calls.length;
    await scanUrl("https://example.com", d);
    expect(fetchImpl.mock.calls.length).toBe(callsAfterFirst);
  });

  it("keeps only verdicts in the anonymized feed", async () => {
    await scanUrl("https://example.com", deps());
    await scanUrl("https://evil.example/x", deps({ safeBrowsingKey: "" }));
    const feed = scanFeed();
    expect(feed.total).toBe(2);
    expect(feed.recent).toEqual(["caution", "safe"]);
    expect(JSON.stringify(feed)).not.toContain("example.com");
    expect(JSON.stringify(feed)).not.toContain("evil");
  });
});

describe("RDAP WHOIS lookup", () => {
  const bootstrap = { services: [[["com"], ["https://rdap.example/"]]] };

  function mockRdap(domainResponse: () => Response) {
    return vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("data.iana.org")) return jsonResponse(bootstrap);
      return domainResponse();
    });
  }

  beforeEach(() => __resetRdapBootstrapForTests());

  it("picks the HTTPS registry base from the IANA bootstrap", () => {
    expect(rdapBaseFrom(bootstrap, "com")).toBe("https://rdap.example");
    expect(rdapBaseFrom({ services: [[["com"], ["http://plain.example/", "https://secure.example/"]]] }, "COM")).toBe("https://secure.example");
    expect(rdapBaseFrom(bootstrap, "zz")).toBeNull();
  });

  it("parses registration date, registrar and redaction", async () => {
    const fetchImpl = mockRdap(() =>
      jsonResponse({
        events: [{ eventAction: "registration", eventDate: "2026-12-18T00:00:00Z" }],
        entities: [
          { roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Namecheap"]]] },
          { roles: ["registrant"], vcardArray: ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]] },
        ],
      }),
    );
    const info = await lookupWhois("paypal-secure.com", { fetchImpl: fetchImpl as unknown as typeof fetch, now: NOW });
    expect(info.source).toBe("rdap");
    expect(info.ageDays).toBe(3);
    expect(info.registrar).toBe("Namecheap");
    expect(info.registrantRedacted).toBe(true);
  });

  it("returns unknown instead of guessing when the registry RDAP fails", async () => {
    const fetchImpl = mockRdap(() => jsonResponse({}, 503));
    const info = await lookupWhois("example.com", { fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(info.source).toBe("none");
    expect(info.ageDays).toBeNull();
    expect(info.detail).toContain("RDAP answered HTTP 503");
  });

  it("returns unknown when the RDAP bootstrap fails", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({}, 500));
    const info = await lookupWhois("example.com", { fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(info.source).toBe("none");
    expect(info.detail).toContain("RDAP bootstrap answered HTTP 500");
  });

  it("returns unknown for a TLD with no RDAP service", async () => {
    const fetchImpl = mockRdap(() => jsonResponse({}));
    const info = await lookupWhois("example.zz", { fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(info.source).toBe("none");
    expect(info.detail).toContain("No RDAP service");
  });

  it("returns unknown when the request throws", async () => {
    const fetchImpl = vi.fn(async () => {
      throw new Error("network down");
    });
    const info = await lookupWhois("example.com", { fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(info.source).toBe("none");
    expect(info.detail).toContain("network down");
  });
});
