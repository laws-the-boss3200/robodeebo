import { describe, expect, it } from "vitest";
import { checkScam } from "@/lib/security/scam";

const NOW = 1_800_000_000_000;

describe("scam message check", () => {
  it("flags a gift-card demand with urgency", () => {
    const result = checkScam("URGENT: pay the fine today with gift cards. Act now or your account will be closed.", NOW);
    expect(result.verdict).toBe("flagged");
    expect(result.reason.startsWith("Flagged:")).toBe(true);
    expect(result.signals.map((s) => s.id)).toContain("gift-card");
  });

  it("flags a bank or tax impersonation that asks for a password", () => {
    const result = checkScam("This is the IRS. Confirm your password at http://1.2.3.4/login within 24 hours.", NOW);
    expect(result.verdict).toBe("flagged");
    expect(result.signals.map((s) => s.id)).toEqual(expect.arrayContaining(["impersonation", "credentials"]));
  });

  it("clears an ordinary message", () => {
    const result = checkScam("Lunch at noon? I booked the table for 12:30.", NOW);
    expect(result.verdict).toBe("safe");
    expect(result.signals).toEqual([]);
    expect(result.reason).toMatch(/not a guarantee/);
  });

  it("flags guaranteed-return investment pitches", () => {
    const result = checkScam("Guaranteed profit, risk-free investment, double your money in a week.", NOW);
    expect(result.verdict).toBe("flagged");
    expect(result.signals.map((s) => s.id)).toContain("investment");
  });

  it("keeps a single minor signal safe but says what it saw", () => {
    const result = checkScam("Here is the page: http://example.com/notes", NOW);
    expect(result.verdict).toBe("safe");
    expect(result.signals.map((s) => s.id)).toContain("plain-http");
    expect(result.reason).toMatch(/minor signals/);
  });

  it("returns a one-line reason without echoing the message", () => {
    const secret = "my account number is 99887766";
    const result = checkScam(`Urgent: wire transfer only. ${secret}`, NOW);
    expect(result.verdict).toBe("flagged");
    expect(result.reason).not.toContain("99887766");
    expect(result.reason).not.toContain("\n");
  });
});
