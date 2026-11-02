import { describe, expect, it } from "vitest";
import { detectPhishing, isCoordinatedAttack } from "@/lib/mail/phishing";

describe("phishing pretext detection", () => {
  it("names urgency and credential harvesting, with evidence", () => {
    const tactics = detectPhishing(
      "Final notice: verify your account",
      "Your account will be suspended. Verify your account immediately or access is lost.",
    );
    const labels = tactics.map((t) => t.label);
    expect(labels).toContain("Urgency");
    expect(labels).toContain("Credential harvesting");
    expect(tactics.every((t) => t.evidence.length > 0)).toBe(true);
  });

  it("catches authority appeals from fake IT and executives", () => {
    const it = detectPhishing("Password reset", "This is the IT department. You must re-enter your password to continue.");
    expect(it.map((t) => t.label)).toContain("Authority appeal");
    const ceo = detectPhishing("Quick favour", "The CEO needs this paid today before close of business.");
    expect(ceo.map((t) => t.label)).toContain("Authority appeal");
  });

  it("leaves ordinary business mail alone", () => {
    expect(detectPhishing("Invoice 4471 attached", "Here is the invoice we discussed. Let me know if anything is unclear.")).toEqual([]);
    expect(detectPhishing("Lunch on Thursday?", "Booked the usual place for 12:30.")).toEqual([]);
  });

  it("deduplicates repeated tactics and flags coordinated attacks", () => {
    const tactics = detectPhishing(
      "Urgent",
      "Act now. This is the security team. Confirm your account immediately.",
    );
    const ids = tactics.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(isCoordinatedAttack(tactics)).toBe(true);
    expect(isCoordinatedAttack([{ id: "URG-001", label: "Urgency", evidence: "x" }])).toBe(false);
  });

  it("bounds evidence so a huge body cannot bloat a row", () => {
    const tactics = detectPhishing("x", `${"a".repeat(5000)} verify your account`);
    expect(tactics[0]!.evidence.length).toBeLessThanOrEqual(120);
  });
});
