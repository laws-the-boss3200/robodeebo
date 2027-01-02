import { beforeEach, describe, expect, it } from "vitest";
import { __resetRdapBootstrapForTests, lookupWhois, rdapBaseFrom } from "@/lib/scan/whois";

const NOW = Date.parse("2027-01-01T00:00:00Z");

const BOOTSTRAP = { services: [[["com", "net"], ["https://rdap.example-registry.test/rdap/"]], [["org"], ["http://legacy.example.test/"]]] };

const RDAP_RESPONSE = {
  events: [
    { eventAction: "registration", eventDate: "2020-01-01T00:00:00Z" },
    { eventAction: "transfer", eventDate: "2026-12-20T00:00:00Z" },
  ],
  entities: [
    {
      roles: ["registrar"],
      vcardArray: ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, Inc."]]],
      entities: [
        {
          roles: ["registrant"],
          vcardArray: ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"], ["adr", {}, "text", ["", "", "123 Main", "City", "ST", "12345", "US"]]]],
        },
      ],
    },
  ],
};

function fakeFetch(rdapStatus = 200, rdapBody: unknown = RDAP_RESPONSE, bootstrapBody: unknown = BOOTSTRAP) {
  const urls: string[] = [];
  const impl = async (input: RequestInfo | URL): Promise<Response> => {
    const url = String(input);
    urls.push(url);
    if (url === "https://data.iana.org/rdap/dns.json") {
      return new Response(JSON.stringify(bootstrapBody), { status: 200, headers: { "content-type": "application/json" } });
    }
    return new Response(JSON.stringify(rdapBody), { status: rdapStatus, headers: { "content-type": "application/rdap+json" } });
  };
  return { impl: impl as unknown as typeof fetch, urls };
}

beforeEach(() => {
  __resetRdapBootstrapForTests();
});

describe("RDAP bootstrap parsing", () => {
  it("picks the HTTPS base URL for a TLD", () => {
    expect(rdapBaseFrom(BOOTSTRAP, "com")).toBe("https://rdap.example-registry.test/rdap");
    expect(rdapBaseFrom(BOOTSTRAP, "COM")).toBe("https://rdap.example-registry.test/rdap");
    expect(rdapBaseFrom(BOOTSTRAP, "org")).toBe("http://legacy.example.test");
    expect(rdapBaseFrom(BOOTSTRAP, "xyz")).toBeNull();
    expect(rdapBaseFrom({}, "com")).toBeNull();
    expect(rdapBaseFrom({ services: [["bad"] as unknown as string[][]] }, "com")).toBeNull();
  });
});

describe("RDAP lookup parsing", () => {
  it("extracts registration age, registrar, country and redaction from vCards", async () => {
    const { impl, urls } = fakeFetch();
    const info = await lookupWhois("Example.COM", { fetchImpl: impl, now: NOW, timeoutMs: 2000 });
    expect(urls[0]).toBe("https://data.iana.org/rdap/dns.json");
    expect(urls[1]).toBe("https://rdap.example-registry.test/rdap/domain/example.com");
    expect(info.source).toBe("rdap");
    expect(info.domain).toBe("example.com");
    expect(info.createdAt).toBe("2020-01-01T00:00:00Z");
    expect(info.ageDays).toBe(Math.floor((NOW - Date.parse("2020-01-01T00:00:00Z")) / 86_400_000));
    expect(info.registrar).toBe("Example Registrar, Inc.");
    expect(info.registrarCountry).toBe("US");
    expect(info.registrantRedacted).toBe(true);
    expect(info.transferDaysAgo).toBe(12);
    expect(info.detail).toContain("registered");
    expect(info.detail).toContain("registrar Example Registrar, Inc.");
    expect(info.detail).toContain("registrant details hidden");
  });

  it("marks a visible registrant as not redacted", async () => {
    const body = {
      events: [{ eventAction: "registration", eventDate: "2026-12-01T00:00:00Z" }],
      entities: [
        { roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Reg"]]] },
        { roles: ["registrant"], vcardArray: ["vcard", [["fn", {}, "text", "Ada Lovelace"]]] },
      ],
    };
    const { impl } = fakeFetch(200, body);
    const info = await lookupWhois("ada.example.com", { fetchImpl: impl, now: NOW, timeoutMs: 2000 });
    expect(info.registrantRedacted).toBe(false);
    expect(info.ageDays).toBe(31);
    expect(info.registrar).toBe("Reg");
  });

  it("reports unknown on bad input, HTTP errors, bad JSON and missing TLD service", async () => {
    const fetch1 = fakeFetch(500);
    const failed = await lookupWhois("example.com", { fetchImpl: fetch1.impl, now: NOW, timeoutMs: 2000 });
    expect(failed.source).toBe("none");
    expect(failed.ageDays).toBeNull();
    expect(failed.detail).toContain("HTTP 500");

    __resetRdapBootstrapForTests();
    const noTld = await lookupWhois("example.zzz", { fetchImpl: fakeFetch().impl, now: NOW, timeoutMs: 2000 });
    expect(noTld.source).toBe("none");
    expect(noTld.detail).toMatch(/No RDAP service/);

    const invalid = await lookupWhois("bad domain!", { fetchImpl: fakeFetch().impl, now: NOW });
    expect(invalid.source).toBe("none");
    expect(invalid.detail).toBe("invalid domain");

    __resetRdapBootstrapForTests();
    const offline = await lookupWhois("example.com", {
      fetchImpl: (async () => {
        throw new Error("network down");
      }) as unknown as typeof fetch,
      now: NOW,
      timeoutMs: 100,
    });
    expect(offline.source).toBe("none");
    expect(offline.detail).toMatch(/RDAP lookup failed/);
  });
});
