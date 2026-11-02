import { describe, expect, it } from "vitest";
import { checkSender, describeSender, detectDisplayNameSpoof, domainsAlign, parseAddress, senderVerified } from "@/lib/mail/sender";

const FROM = { name: "Ada Lovelace", address: "ada@example.com" };
const GOOD_HEADERS = {
  "authentication-results": "mx.example.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
  "received-spf": "pass (example.com: domain of ada@example.com designates 203.0.113.9 as permitted sender)",
  "dkim-signature": "v=1; a=rsa-sha256; d=example.com; s=sel; bh=...; b=...",
};
const HISTORY = { seen: 12, firstSeenAt: Date.now() - 400 * 86_400_000 };

describe("address parsing", () => {
  it("handles display names, bare addresses and quotes", () => {
    expect(parseAddress("Ada Lovelace <ada@example.com>")).toEqual({ name: "Ada Lovelace", address: "ada@example.com" });
    expect(parseAddress("ada@example.com")).toEqual({ name: "", address: "ada@example.com" });
    expect(parseAddress('"Payroll" <payroll@example.com>').name).toBe("Payroll");
  });
});

describe("SPF, DKIM and DMARC", () => {
  it("passes a fully authenticated, aligned sender with history", async () => {
    const check = await checkSender(FROM, GOOD_HEADERS, { history: HISTORY });
    expect(check).toMatchObject({ spf: "pass", dkim: "pass", dmarc: "pass", aligned: true, knownSender: true });
    expect(senderVerified(check)).toBe(true);
  });

  it("fails closed when authentication results are missing", async () => {
    const check = await checkSender(FROM, {}, { history: HISTORY });
    expect(check.spf).toBe("unknown");
    expect(check.dkim).toBe("unknown");
    expect(check.dmarc).toBe("unknown");
    expect(senderVerified(check)).toBe(false);
  });

  it("records a DMARC failure", async () => {
    const check = await checkSender(FROM, { "authentication-results": "mx; dmarc=fail header.from=example.com; spf=pass; dkim=pass header.d=example.com" }, { history: HISTORY });
    expect(check.dmarc).toBe("fail");
    expect(check.reasons).toContain("DMARC failed");
  });

  it("notices a DKIM signature that does not align with From", async () => {
    const check = await checkSender(FROM, { "authentication-results": "mx; spf=pass; dkim=pass header.d=elsewhere.example; dmarc=pass header.from=example.com" }, { history: HISTORY });
    expect(check.aligned).toBe(false);
    expect(check.reasons.join(" ")).toMatch(/does not match/);
  });

  it("falls back to Received-SPF", async () => {
    const check = await checkSender(FROM, { "received-spf": "pass (ok)" }, { history: HISTORY });
    expect(check.spf).toBe("pass");
  });

  it("describes the result for the dashboard", () => {
    expect(describeSender({ spf: "pass", dkim: "pass", dmarc: "pass" } as never)).toBe("SPF pass · DKIM pass · DMARC pass");
  });
});

describe("impersonation", () => {
  it("catches a brand display name on someone else's domain", () => {
    expect(detectDisplayNameSpoof("PayPal Support", "billing@paypa1-secure.example", "paypa1-secure.example")).toBe(true);
    expect(detectDisplayNameSpoof("Microsoft 365", "admin@micros0ft.example", "micros0ft.example")).toBe(true);
  });

  it("allows the real brand domain", () => {
    expect(detectDisplayNameSpoof("PayPal", "service@paypal.com", "paypal.com")).toBe(false);
  });

  it("catches a display name that is a different email address", () => {
    expect(detectDisplayNameSpoof("ceo@example.com", "it@evil.example", "evil.example")).toBe(true);
  });
});

describe("domain history", () => {
  it("marks a freshly registered domain", async () => {
    const check = await checkSender(FROM, GOOD_HEADERS, { history: HISTORY, domainAgeDays: async () => 3 });
    expect(check.newDomain).toBe(true);
    expect(check.reasons).toContain("sending domain is newly registered");
  });

  it("treats an unknown domain age with no history as new", async () => {
    const check = await checkSender(FROM, GOOD_HEADERS, { history: { seen: 0, firstSeenAt: null } });
    expect(check.knownSender).toBe(false);
    expect(check.reasons).toContain("no prior mail from this domain");
  });

  it("survives a domain-age lookup failure", async () => {
    const check = await checkSender(FROM, GOOD_HEADERS, {
      history: HISTORY,
      domainAgeDays: async () => {
        throw new Error("rdap down");
      },
    });
    expect(check.spf).toBe("pass");
  });

  it("aligns subdomains in the same organisation", () => {
    expect(domainsAlign("mail.example.com", "example.com")).toBe(true);
    expect(domainsAlign("example.com", "example.net")).toBe(false);
    expect(domainsAlign(null, "example.com")).toBe(false);
  });
});
