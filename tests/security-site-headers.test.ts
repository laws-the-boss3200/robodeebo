import { describe, expect, it } from "vitest";
import { gradeSecurityHeaders, headerFixes, parseHstsMaxAge } from "@/lib/security/site-headers";

const GOOD = {
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "content-security-policy": "default-src 'self'; script-src 'self'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
};

function byId(input: Record<string, string | undefined>, id: string) {
  return gradeSecurityHeaders(input).findings.find((f) => f.id === id)!;
}

describe("security header grading", () => {
  it("gives an A when all five headers are set correctly", () => {
    const report = gradeSecurityHeaders(GOOD);
    expect(report.grade).toBe("A");
    expect(report.passed).toBe(5);
    expect(report.total).toBe(5);
    expect(report.findings.every((f) => f.state === "pass" && f.fix === null)).toBe(true);
    expect(report.summary).toMatch(/All 5 recommended security headers/);
    expect(headerFixes(report)).toEqual([]);
  });

  it("fails every missing header with a plain-English fix", () => {
    const report = gradeSecurityHeaders({});
    expect(report.grade).toBe("F");
    expect(report.passed).toBe(0);
    expect(report.findings.map((f) => f.id)).toEqual(["hsts", "csp", "x-frame-options", "x-content-type-options", "referrer-policy"]);
    expect(report.findings.every((f) => f.state === "fail" && typeof f.fix === "string" && f.fix.length > 10)).toBe(true);
    expect(headerFixes(report)).toHaveLength(5);
    expect(report.findings.find((f) => f.id === "hsts")?.fix).toContain("Strict-Transport-Security: max-age=31536000");
    expect(report.findings.find((f) => f.id === "x-content-type-options")?.fix).toContain("nosniff");
  });

  it("is case-insensitive and accepts header names in any case", () => {
    const report = gradeSecurityHeaders({ "Strict-Transport-Security": "max-age=31536000", "X-Frame-Options": "deny" });
    expect(report.findings.find((f) => f.id === "hsts")?.state).toBe("pass");
    expect(report.findings.find((f) => f.id === "x-frame-options")?.state).toBe("pass");
  });

  it("warns on weak values instead of passing them", () => {
    expect(byId({ ...GOOD, "strict-transport-security": "max-age=3600" }, "hsts").state).toBe("warn");
    expect(byId({ ...GOOD, "strict-transport-security": "includeSubDomains" }, "hsts").state).toBe("warn");
    expect(byId({ ...GOOD, "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'" }, "csp").state).toBe("warn");
    expect(byId({ ...GOOD, "x-content-type-options": "sniff" }, "x-content-type-options").state).toBe("warn");
    expect(byId({ ...GOOD, "referrer-policy": "unsafe-url" }, "referrer-policy").state).toBe("warn");
    expect(byId({ ...GOOD, "referrer-policy": "no-referrer-when-downgrade" }, "referrer-policy").state).toBe("warn");
    expect(byId({ ...GOOD, "x-frame-options": "ALLOW-FROM https://a.example" }, "x-frame-options").state).toBe("warn");
  });

  it("treats CSP frame-ancestors as clickjacking protection", () => {
    const report = gradeSecurityHeaders({ ...GOOD, "x-frame-options": undefined, "content-security-policy": "default-src 'self'; frame-ancestors 'none'" });
    const xfo = report.findings.find((f) => f.id === "x-frame-options")!;
    expect(xfo.state).toBe("pass");
    expect(xfo.detail).toMatch(/frame-ancestors/);
    expect(report.grade).toBe("A");
  });

  it("grades B when only weak values remain, C/D between, and parses max-age", () => {
    const warnOnly = gradeSecurityHeaders({ ...GOOD, "strict-transport-security": "max-age=60" });
    expect(warnOnly.grade).toBe("B");
    expect(warnOnly.summary).toMatch(/weak/);
    const oneFail = gradeSecurityHeaders({ ...GOOD, "x-content-type-options": undefined });
    expect(oneFail.grade).toBe("C");
    const fourFails = gradeSecurityHeaders({ "referrer-policy": "no-referrer" });
    expect(fourFails.grade).toBe("D");
    expect(parseHstsMaxAge("max-age=31536000; includeSubDomains")).toBe(31536000);
    expect(parseHstsMaxAge('max-age="15552000"')).toBe(15552000);
    expect(parseHstsMaxAge("includeSubDomains")).toBeNull();
  });
});
