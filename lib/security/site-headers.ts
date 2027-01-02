// Security header grading for the website security check. Pure and
// deterministic: takes response headers, returns one finding per header with a
// plain-English explanation and fix.

export type HeaderState = "pass" | "warn" | "fail";

export type HeaderId = "hsts" | "csp" | "x-frame-options" | "x-content-type-options" | "referrer-policy";

export interface HeaderFinding {
  id: HeaderId;
  label: string;
  state: HeaderState;
  value: string | null;
  detail: string;
  fix: string | null;
}

export interface HeaderReport {
  findings: HeaderFinding[];
  passed: number;
  total: number;
  grade: "A" | "B" | "C" | "D" | "F";
  summary: string;
}

export const MIN_HSTS_MAX_AGE = 15552000; // 180 days

function headerValue(headers: Record<string, string | undefined>, name: string): string | null {
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === name) {
      const value = headers[key];
      if (typeof value === "string" && value.trim()) return value.trim();
    }
  }
  return null;
}

/** Parse max-age from a Strict-Transport-Security value. Null when absent or invalid. */
export function parseHstsMaxAge(value: string): number | null {
  const match = /(?:^|;)\s*max-age\s*=\s*"?(\d+)"?/i.exec(value);
  if (!match) return null;
  const n = Number(match[1]);
  return Number.isFinite(n) ? n : null;
}

function cspDirective(csp: string, directive: string): string | null {
  const parts = csp.split(";").map((p) => p.trim()).filter(Boolean);
  for (const part of parts) {
    const [name, ...rest] = part.split(/\s+/);
    if ((name ?? "").toLowerCase() === directive) return rest.join(" ").toLowerCase();
  }
  return null;
}

export function gradeSecurityHeaders(input: Record<string, string | undefined>): HeaderReport {
  const headers: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(input ?? {})) headers[k.toLowerCase()] = v;
  const findings: HeaderFinding[] = [];

  // HSTS
  const hsts = headerValue(headers, "strict-transport-security");
  if (!hsts) {
    findings.push({
      id: "hsts",
      label: "HSTS (Strict-Transport-Security)",
      state: "fail",
      value: null,
      detail: "Missing. Browsers can be tricked into loading the site over plain HTTP.",
      fix: "Add the header Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.",
    });
  } else {
    const maxAge = parseHstsMaxAge(hsts);
    if (maxAge === null || maxAge < MIN_HSTS_MAX_AGE) {
      findings.push({
        id: "hsts",
        label: "HSTS (Strict-Transport-Security)",
        state: "warn",
        value: hsts,
        detail: maxAge === null ? "Present but has no valid max-age, so browsers ignore it." : `Present, but max-age is ${maxAge} seconds (less than 180 days).`,
        fix: "Set max-age to at least 15552000 (180 days); 31536000 (1 year) with includeSubDomains is better.",
      });
    } else {
      findings.push({
        id: "hsts",
        label: "HSTS (Strict-Transport-Security)",
        state: "pass",
        value: hsts,
        detail: "Present. Browsers will only use HTTPS for this site.",
        fix: null,
      });
    }
  }

  // CSP
  const csp = headerValue(headers, "content-security-policy");
  const scriptSrc = csp ? cspDirective(csp, "script-src") ?? cspDirective(csp, "default-src") : null;
  if (!csp) {
    findings.push({
      id: "csp",
      label: "Content-Security-Policy (CSP)",
      state: "fail",
      value: null,
      detail: "Missing. The browser has no rule limiting where scripts can load from.",
      fix: "Add a Content-Security-Policy header that starts with default-src 'self' and lists only the sources you trust.",
    });
  } else if (scriptSrc && /unsafe-inline/.test(scriptSrc)) {
    findings.push({
      id: "csp",
      label: "Content-Security-Policy (CSP)",
      state: "warn",
      value: csp.slice(0, 300),
      detail: "Present, but scripts allow 'unsafe-inline', which weakens protection against injected scripts.",
      fix: "Remove 'unsafe-inline' from script-src (use nonces or hashes for inline scripts).",
    });
  } else {
    findings.push({
      id: "csp",
      label: "Content-Security-Policy (CSP)",
      state: "pass",
      value: csp.slice(0, 300),
      detail: "Present. The browser is told where this site may load scripts and other content from.",
      fix: null,
    });
  }

  // X-Frame-Options
  const xfo = headerValue(headers, "x-frame-options");
  const frameAncestors = csp ? cspDirective(csp, "frame-ancestors") : null;
  if (frameAncestors) {
    findings.push({
      id: "x-frame-options",
      label: "X-Frame-Options",
      state: "pass",
      value: xfo ?? `frame-ancestors ${frameAncestors}`,
      detail: "Clickjacking protection is set by the CSP frame-ancestors rule.",
      fix: null,
    });
  } else if (!xfo) {
    findings.push({
      id: "x-frame-options",
      label: "X-Frame-Options",
      state: "fail",
      value: null,
      detail: "Missing. Other sites could show this page inside a frame to trick clicks.",
      fix: "Add the header X-Frame-Options: DENY (or SAMEORIGIN if you embed your own pages).",
    });
  } else if (/^(deny|sameorigin)$/i.test(xfo)) {
    findings.push({
      id: "x-frame-options",
      label: "X-Frame-Options",
      state: "pass",
      value: xfo,
      detail: "Present. Other sites cannot frame this page.",
      fix: null,
    });
  } else {
    findings.push({
      id: "x-frame-options",
      label: "X-Frame-Options",
      state: "warn",
      value: xfo,
      detail: "Present, but the value is not DENY or SAMEORIGIN, so some browsers may ignore it.",
      fix: "Change X-Frame-Options to DENY (or SAMEORIGIN).",
    });
  }

  // X-Content-Type-Options
  const nosniff = headerValue(headers, "x-content-type-options");
  if (!nosniff) {
    findings.push({
      id: "x-content-type-options",
      label: "X-Content-Type-Options",
      state: "fail",
      value: null,
      detail: "Missing. Browsers may guess a file type and run something they should not.",
      fix: "Add the header X-Content-Type-Options: nosniff.",
    });
  } else if (nosniff.toLowerCase() === "nosniff") {
    findings.push({
      id: "x-content-type-options",
      label: "X-Content-Type-Options",
      state: "pass",
      value: nosniff,
      detail: "Present. Browsers must respect the declared file type.",
      fix: null,
    });
  } else {
    findings.push({
      id: "x-content-type-options",
      label: "X-Content-Type-Options",
      state: "warn",
      value: nosniff,
      detail: "Present, but the only useful value is nosniff.",
      fix: "Change X-Content-Type-Options to nosniff.",
    });
  }

  // Referrer-Policy
  const referrer = headerValue(headers, "referrer-policy");
  const safeReferrer = new Set(["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"]);
  const weakReferrer = new Set(["unsafe-url", "no-referrer-when-downgrade"]);
  if (!referrer) {
    findings.push({
      id: "referrer-policy",
      label: "Referrer-Policy",
      state: "fail",
      value: null,
      detail: "Missing. Full page addresses can leak to other sites.",
      fix: "Add the header Referrer-Policy: strict-origin-when-cross-origin.",
    });
  } else {
    const first = referrer.split(",")[0]!.trim().toLowerCase();
    if (safeReferrer.has(first)) {
      findings.push({
        id: "referrer-policy",
        label: "Referrer-Policy",
        state: "pass",
        value: referrer,
        detail: "Present. Only limited address information is shared with other sites.",
        fix: null,
      });
    } else {
      findings.push({
        id: "referrer-policy",
        label: "Referrer-Policy",
        state: "warn",
        value: referrer,
        detail: weakReferrer.has(first) ? "Present, but this value shares too much address information." : "Present, but this value is not a recommended policy.",
        fix: "Use Referrer-Policy: strict-origin-when-cross-origin.",
      });
    }
  }

  const fails = findings.filter((f) => f.state === "fail").length;
  const warns = findings.filter((f) => f.state === "warn").length;
  const passed = findings.filter((f) => f.state === "pass").length;
  const grade = fails === 0 && warns === 0 ? "A" : fails === 0 ? "B" : fails <= 2 ? "C" : fails <= 4 ? "D" : "F";
  const summary =
    fails === 0 && warns === 0
      ? `All ${findings.length} recommended security headers are set.`
      : `${passed} of ${findings.length} security headers are set correctly${fails ? `, ${fails} missing` : ""}${warns ? `, ${warns} weak` : ""}.`;
  return { findings, passed, total: findings.length, grade, summary };
}

/** Plain-English fixes for every header that is missing or weak. */
export function headerFixes(report: HeaderReport): string[] {
  return report.findings.filter((f) => f.fix).map((f) => `${f.label}: ${f.fix}`);
}
