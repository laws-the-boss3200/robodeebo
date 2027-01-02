import { describe, expect, it } from "vitest";
import { computeSecurityScore, emptyScoreInput, scoreInputFromEvents, scoreTone, totalSamples } from "@/lib/security/score";

describe("security score", () => {
  it("shows no score without real data", () => {
    const result = computeSecurityScore(emptyScoreInput());
    expect(result.score).toBeNull();
    expect(result.hasData).toBe(false);
    expect(result.grade).toBe("no_data");
    expect(result.gradeLabel).toBe("No data yet");
    expect(result.factors).toEqual([]);
    expect(result.explanation.length).toBeGreaterThanOrEqual(2);
  });

  it("scores clean activity at 100", () => {
    const result = computeSecurityScore({
      linkScans: { safe: 5, caution: 0, avoid: 0 },
      gmail: { cleared: 3, flagged: 0 },
      breaches: { monitored: 1, breached: 0 },
      passwordChecks: { strong: 2, weak: 0, compromised: 0 },
      extension: { scans: 4, blocked: 0 },
    });
    expect(result.score).toBe(100);
    expect(result.grade).toBe("strong");
    expect(result.gradeLabel).toBe("Strong");
    expect(result.factors).toHaveLength(5);
    expect(result.factors.every((f) => f.penalty === 0)).toBe(true);
    expect(result.explanation.at(-1)).toContain("100 − 0 points");
  });

  it("caps breach penalties so one area cannot hide the rest", () => {
    const result = computeSecurityScore({ ...emptyScoreInput(), breaches: { monitored: 4, breached: 3 } });
    expect(result.factors.find((f) => f.id === "breaches")?.penalty).toBe(50);
    expect(result.score).toBe(50);
    expect(result.factors[0]?.detail).toContain("3 of 4");
  });

  it("adds penalties across every area from real findings", () => {
    const result = computeSecurityScore({
      linkScans: { safe: 1, caution: 1, avoid: 2 }, // (60 + 10) / 4 = 17.5 -> 18
      gmail: { cleared: 1, flagged: 1 }, // 40 * 0.5 = 20
      breaches: { monitored: 1, breached: 1 }, // 25
      passwordChecks: { strong: 0, weak: 1, compromised: 1 }, // 5 + 20 = 25
      extension: { scans: 3, blocked: 1 }, // round(30 / 4) = 8
    });
    expect(result.factors.find((f) => f.id === "links")?.penalty).toBe(18);
    expect(result.factors.find((f) => f.id === "gmail")?.penalty).toBe(20);
    expect(result.factors.find((f) => f.id === "breaches")?.penalty).toBe(25);
    expect(result.factors.find((f) => f.id === "passwords")?.penalty).toBe(25);
    expect(result.factors.find((f) => f.id === "extension")?.penalty).toBe(8);
    expect(result.score).toBe(4);
    expect(result.grade).toBe("risk");
    expect(result.explanation.at(-1)).toBe("100 − 96 points from 5 area(s) = 4.");
  });

  it("never goes below 0 or above 100, and grades the bands", () => {
    const worst = computeSecurityScore({
      linkScans: { safe: 0, caution: 0, avoid: 100 },
      gmail: { cleared: 0, flagged: 100 },
      breaches: { monitored: 10, breached: 10 },
      passwordChecks: { strong: 0, weak: 10, compromised: 10 },
      extension: { scans: 100, blocked: 100 },
    });
    expect(worst.score).toBe(0);
    expect(worst.grade).toBe("risk");
    expect(worst.factors.reduce((n, f) => n + f.penalty, 0)).toBeGreaterThanOrEqual(100);
    expect(computeSecurityScore({ ...emptyScoreInput(), extension: { scans: 0, blocked: 0 }, passwordChecks: { strong: 1, weak: 0, compromised: 0 } }).score).toBe(100);
    expect(scoreTone(null)).toBe("dim");
    expect(scoreTone(100)).toBe("safe");
    expect(scoreTone(50)).toBe("warn");
    expect(scoreTone(10)).toBe("danger");
  });

  it("ignores negative or non-finite counts", () => {
    const result = computeSecurityScore({
      linkScans: { safe: -5, caution: Number.NaN, avoid: 0 },
      gmail: { cleared: 0, flagged: 0 },
      breaches: { monitored: 0, breached: 0 },
      passwordChecks: { strong: 0, weak: 0, compromised: 0 },
      extension: { scans: 0, blocked: 0 },
    });
    expect(result.score).toBeNull();
    expect(totalSamples(emptyScoreInput())).toBe(0);
  });

  it("builds score inputs from recorded events and verified monitors", () => {
    const input = scoreInputFromEvents(
      [
        { kind: "link.scan.safe" },
        { kind: "link.scan.caution" },
        { kind: "link.scan.avoid" },
        { kind: "gmail.cleared" },
        { kind: "gmail.flagged" },
        { kind: "password.strong" },
        { kind: "password.weak" },
        { kind: "password.compromised" },
        { kind: "extension.scan.safe" },
        { kind: "extension.scan.avoid" },
        { kind: "extension.block" },
        { kind: "website.check" },
        { kind: "breach.verified" },
      ],
      [{ verified: true, verdict: "flagged" }, { verified: true, verdict: "safe" }, { verified: false, verdict: "flagged" }],
    );
    expect(input.linkScans).toEqual({ safe: 1, caution: 1, avoid: 1 });
    expect(input.gmail).toEqual({ cleared: 1, flagged: 1 });
    expect(input.passwordChecks).toEqual({ strong: 1, weak: 1, compromised: 1 });
    expect(input.extension).toEqual({ scans: 2, blocked: 1 });
    expect(input.breaches).toEqual({ monitored: 2, breached: 1 });
  });
});
