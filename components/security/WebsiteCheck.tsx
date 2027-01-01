"use client";

import { useState } from "react";

interface HeaderFinding {
  id: string;
  label: string;
  state: "pass" | "warn" | "fail";
  value: string | null;
  detail: string;
  fix: string | null;
}

interface Report {
  ok: true;
  domain: string;
  finalUrl: string;
  checkedAt: number;
  https: {
    usesHttps: boolean;
    certificate: { ok: boolean | null; issuer: string | null; validTo: string | null; daysLeft: number | null; detail: string } | null;
  };
  headers: { findings: HeaderFinding[]; passed: number; total: number; grade: string; summary: string };
  domainAge: { source: string; ageDays: number | null; createdAt: string | null; registrar: string | null; detail: string; young: boolean };
  safeBrowsing: { status: "clean" | "flagged" | "not_configured" | "unknown"; detail: string };
  redirects: { hops: number; chain: string[] };
  fixes: string[];
  summary: string;
}

const STATE_TONE: Record<HeaderFinding["state"], string> = {
  pass: "border-safe/40 bg-safe/10 text-safe",
  warn: "border-gold/60 bg-wine text-goldHi",
  fail: "border-danger/50 bg-danger/10 text-danger",
};

const STATE_LABEL: Record<HeaderFinding["state"], string> = { pass: "Good", warn: "Weak", fail: "Missing" };

export default function WebsiteCheck() {
  const [domain, setDomain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [signedOut, setSignedOut] = useState(false);
  const [report, setReport] = useState<Report | null>(null);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    setSignedOut(false);
    setReport(null);
    try {
      const res = await fetch("/api/security/website-check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ domain }),
      });
      if (res.status === 401) {
        setSignedOut(true);
        return;
      }
      const body = (await res.json()) as { ok?: boolean; error?: string; report?: Report };
      if (!res.ok || !body.ok || !body.report) {
        setError(body.error ?? "The website check could not run.");
        return;
      }
      setReport(body.report);
    } catch {
      setError("Could not reach the checker. Check your connection and try again.");
    } finally {
      setBusy(false);
    }
  };

  const cert = report?.https.certificate;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold sm:text-2xl">Website security check</h1>
        <p className="mt-1 text-sm text-dim">
          Enter a public domain to check HTTPS and its certificate, security headers, domain age and Google Safe Browsing status.
          Private and local addresses are never fetched.
        </p>
      </div>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Website to check">
        <form onSubmit={submit} className="flex flex-col gap-2 sm:flex-row">
          <label htmlFor="site-domain" className="sr-only">Domain name</label>
          <input
            id="site-domain"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="example.com"
            required
            maxLength={253}
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            className="min-h-11 flex-1 rounded-lg border border-gold/25 bg-night px-3 py-2 text-sm outline-none focus:border-gold"
          />
          <button type="submit" disabled={busy || domain.trim().length === 0} className="tap rounded-lg bg-wine px-4 text-sm font-bold text-ink disabled:opacity-50">
            {busy ? "Checking…" : "Check website"}
          </button>
        </form>
        {busy && <p role="status" className="mt-3 text-sm text-dim">Checking HTTPS, headers, domain registration and Safe Browsing…</p>}

        {signedOut && (
          <div className="mt-3 rounded-lg border border-gold/30 bg-night/60 p-3">
            <p className="text-sm">Sign in to run a website security check and save it to your history.</p>
            <a href="/login" className="tap mt-2 rounded-lg bg-wine px-4 text-sm font-bold text-ink">Log in</a>
          </div>
        )}
        {error && (
          <p role="alert" className="mt-3 rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
            {error}
          </p>
        )}
      </section>

      {report && (
        <div className="space-y-5" data-testid="site-report">
          <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Summary">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Report for {report.domain}</h2>
            <p className="mt-2 text-base font-semibold">{report.summary}</p>
            <p className="mt-1 break-all text-xs text-dim">Checked address: {report.finalUrl}</p>
            {report.redirects.hops > 0 && (
              <p className="mt-1 text-xs text-dim">
                {report.redirects.hops} redirect(s): {report.redirects.chain.join(" → ")}
              </p>
            )}
          </section>

          <div className="grid gap-5 lg:grid-cols-2">
            <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="HTTPS and certificate">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">HTTPS and certificate</h2>
              {!report.https.usesHttps ? (
                <p className="mt-2 text-sm text-danger">This site does not use HTTPS. Traffic is not encrypted.</p>
              ) : cert ? (
                <ul className="mt-2 space-y-1 text-sm">
                  <li>
                    <span className="text-dim">Certificate: </span>
                    <span className={cert.ok === true ? "font-semibold text-safe" : cert.ok === false ? "font-semibold text-danger" : "font-semibold text-goldHi"}>
                      {cert.ok === true ? "Valid" : cert.ok === false ? `Problem: ${cert.detail}` : `Could not verify: ${cert.detail}`}
                    </span>
                  </li>
                  {cert.issuer && (
                    <li><span className="text-dim">Issued by: </span>{cert.issuer}</li>
                  )}
                  {cert.daysLeft !== null && (
                    <li>
                      <span className="text-dim">Expires: </span>
                      {cert.validTo ? cert.validTo.slice(0, 10) : "unknown"} ({cert.daysLeft} day(s) left)
                    </li>
                  )}
                </ul>
              ) : (
                <p className="mt-2 text-sm text-dim">The certificate could not be checked.</p>
              )}
            </section>

            <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Domain age">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Domain age (RDAP)</h2>
              {report.domainAge.ageDays !== null ? (
                <p className="mt-2 text-sm">
                  Registered <span className={`font-semibold ${report.domainAge.young ? "text-goldHi" : "text-ink"}`}>{report.domainAge.ageDays} day(s) ago</span>
                  {report.domainAge.createdAt ? ` (${report.domainAge.createdAt.slice(0, 10)})` : ""}
                  {report.domainAge.young ? " — a new domain. Be careful with new sites." : "."}
                </p>
              ) : (
                <p className="mt-2 text-sm text-dim">Registration date was not available from RDAP.</p>
              )}
              {report.domainAge.registrar && <p className="mt-1 text-sm"><span className="text-dim">Registrar: </span>{report.domainAge.registrar}</p>}
              <p className="mt-1 text-xs text-dim">{report.domainAge.detail}</p>
            </section>

            <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Safe Browsing status">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Google Safe Browsing</h2>
              {report.safeBrowsing.status === "not_configured" ? (
                <div className="mt-2" data-testid="sb-not-configured">
                  <p className="text-sm font-semibold text-goldHi">Safe Browsing is not configured yet</p>
                  <p className="mt-1 text-sm text-dim">{report.safeBrowsing.detail}</p>
                </div>
              ) : (
                <p
                  className={`mt-2 text-sm font-semibold ${
                    report.safeBrowsing.status === "flagged" ? "text-danger" : report.safeBrowsing.status === "clean" ? "text-safe" : "text-goldHi"
                  }`}
                >
                  {report.safeBrowsing.status === "flagged" ? "Listed as dangerous" : report.safeBrowsing.status === "clean" ? "No threat match" : "Could not check"}
                </p>
              )}
              {report.safeBrowsing.status !== "not_configured" && <p className="mt-1 text-sm text-dim">{report.safeBrowsing.detail}</p>}
            </section>

            <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Security headers">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Security headers · grade {report.headers.grade}</h2>
              <p className="mt-1 text-xs text-dim">{report.headers.summary}</p>
              <ul className="mt-3 space-y-2">
                {report.headers.findings.map((finding) => (
                  <li key={finding.id} className="rounded-lg border border-gold/20 bg-night/60 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-semibold">{finding.label}</span>
                      <span className={`rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase ${STATE_TONE[finding.state]}`}>{STATE_LABEL[finding.state]}</span>
                    </div>
                    <p className="mt-1 text-xs text-dim">{finding.detail}</p>
                    {finding.fix && <p className="mt-1 text-xs text-goldHi">Fix: {finding.fix}</p>}
                  </li>
                ))}
              </ul>
            </section>
          </div>

          <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Fixes in plain English">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">What to fix</h2>
            {report.fixes.length === 0 ? (
              <p className="mt-2 text-sm text-safe">Nothing to fix. This site passed every check that ran.</p>
            ) : (
              <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
                {report.fixes.map((fix) => (
                  <li key={fix}>{fix}</li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
