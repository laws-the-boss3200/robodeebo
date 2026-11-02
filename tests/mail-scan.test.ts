import { describe, expect, it, vi } from "vitest";
import { linkLabel, messageLabel, scanLink, scanMessage } from "@/lib/mail/scan";
import { minimizeMessage, prune, RETENTION_DAYS } from "@/lib/mail/retention";
import type { IncomingMessage } from "@/lib/mail/types";

const NOW = 1_800_000_000_000;
const HISTORY = { seen: 20, firstSeenAt: NOW - 500 * 86_400_000 };

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

/** Both reputation sources answer "clean" unless a URL contains "evil". */
function cleanFetch() {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("safebrowsing")) return jsonResponse({});
    return jsonResponse({ query_status: "no_results" });
  });
}

const GOOD_AUTH = {
  "authentication-results": "mx; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
  "received-spf": "pass",
  "dkim-signature": "v=1; d=example.com; s=sel",
};

function message(overrides: Partial<IncomingMessage> = {}): IncomingMessage {
  return {
    id: "m1",
    from: { name: "Ada Lovelace", address: "ada@example.com" },
    subject: "Invoice 4471",
    text: "Here is the invoice we discussed. Let me know if anything is unclear.",
    receivedAt: NOW,
    headers: GOOD_AUTH,
    links: ["https://example.com/invoices/4471"],
    ...overrides,
  };
}

const deps = {
  now: NOW,
  reputation: { safeBrowsingKey: "key", fetchImpl: cleanFetch() as unknown as typeof fetch },
  sender: { historyFor: () => HISTORY },
};

describe("scanMessage", () => {
  it("clears a verified message with a clean link", async () => {
    const result = await scanMessage(message(), deps);
    expect(result.verdict).toBe("cleared");
    expect(result.quarantined).toBe(false);
    expect(result.tactics).toEqual([]);
    expect(result.links[0]!.verdict).toBe("safe");
  });

  it("flags and quarantines a phishing message that names the tactic", async () => {
    const result = await scanMessage(
      message({
        subject: "Final notice: verify your account",
        text: "Your account will be suspended. This is the IT department. Verify your account immediately.",
      }),
      deps,
    );
    expect(result.verdict).toBe("flagged");
    expect(result.quarantined).toBe(true);
    expect(new Set(result.tactics.map((t) => t.label))).toEqual(new Set(["Urgency", "Authority appeal", "Credential harvesting"]));
  });

  it("quarantines when a link cannot be verified", async () => {
    const failing = vi.fn(async () => {
      throw new Error("network unreachable");
    });
    const result = await scanMessage(message(), {
      now: NOW,
      reputation: { safeBrowsingKey: "key", fetchImpl: failing as unknown as typeof fetch },
      sender: { historyFor: () => HISTORY },
    });
    expect(result.links[0]!.verdict).toBe("unverified");
    expect(result.quarantined).toBe(true);
    expect(result.verdict).toBe("flagged");
  });

  it("quarantines a sender that fails authentication", async () => {
    const result = await scanMessage(
      message({ headers: { "authentication-results": "mx; spf=fail; dkim=fail; dmarc=fail header.from=example.com" } }),
      deps,
    );
    expect(result.verdict).toBe("flagged");
    expect(result.quarantined).toBe(true);
    expect(result.reasons).toEqual(expect.arrayContaining(["SPF failed", "DKIM failed", "DMARC failed"]));
  });

  it("never throws: a broken sender check becomes a quarantine", async () => {
    const result = await scanMessage(message(), {
      now: NOW,
      reputation: { safeBrowsingKey: "key", fetchImpl: cleanFetch() as unknown as typeof fetch },
      sender: {
        historyFor: () => {
          throw new Error("store offline");
        },
      },
    });
    expect(result.quarantined).toBe(true);
  });

  it("caps the number of links it scans", async () => {
    const links = Array.from({ length: 12 }, (_, i) => `https://example.com/${i}`);
    const result = await scanMessage(message({ links }), deps);
    expect(result.links).toHaveLength(5);
  });
});

describe("scanLink", () => {
  it("flags a blocked scheme without any network call", async () => {
    const result = await scanLink("javascript:alert(1)", deps);
    expect(result.verdict).toBe("flagged");
    expect(result.sources).toEqual([]);
  });

  it("follows redirects before judging the destination", async () => {
    const head = vi.fn(async (url: string) =>
      url === "https://short.example/x" ? { status: 302, location: "https://landing.example/y" } : { status: 200, location: null },
    );
    const result = await scanLink("https://short.example/x", { ...deps, head });
    expect(result.finalUrl).toBe("https://landing.example/y");
    expect(result.hops).toBe(1);
  });

  it("flags a punycode destination", async () => {
    const result = await scanLink("https://xn--pypal-4ve.example/login", deps);
    expect(result.verdict).toBe("flagged");
  });
});

describe("labels", () => {
  it("uses the two promised labels only", () => {
    expect(linkLabel({ verdict: "safe" } as never)).toBe("Cleared at the door");
    expect(linkLabel({ verdict: "flagged" } as never)).toBe("Not getting in");
    expect(linkLabel({ verdict: "unverified" } as never)).toBe("Not getting in");
    expect(messageLabel("cleared")).toBe("Cleared at the door");
    expect(messageLabel("flagged")).toBe("Not getting in");
  });
});

describe("retention", () => {
  it("stores metadata and a snippet, never the body or attachments", async () => {
    const long = `Body start. ${"x".repeat(5000)} secret tail`;
    const scan = await scanMessage(message({ text: long }), deps);
    const stored = minimizeMessage(message({ text: long }), scan, NOW);
    expect(stored.snippet.length).toBeLessThanOrEqual(280);
    expect(JSON.stringify(stored)).not.toContain("secret tail");
    expect(Object.keys(stored)).not.toContain("text");
    expect(stored.subject.length).toBeLessThanOrEqual(200);
  });

  it("prunes rows past the retention window", () => {
    const base = { scannedAt: NOW } as never;
    const rows = [base, { scannedAt: NOW - (RETENTION_DAYS + 1) * 86_400_000 } as never];
    expect(prune(rows, NOW)).toHaveLength(1);
  });
});
