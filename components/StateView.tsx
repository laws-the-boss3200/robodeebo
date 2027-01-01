"use client";

import { useEffect, useState } from "react";
import { auditIsStale, postureLabel, type SecurityState } from "@/lib/security/state";
import Probe from "./Probe";

const POSTURE = {
  secure: { label: "SECURE", tone: "text-safe border-safe/40 bg-safe/10", dot: "bg-safe" },
  elevated: { label: "ELEVATED", tone: "text-goldHi border-gold/40 bg-plum", dot: "bg-warn" },
  under_attack: { label: "UNDER ATTACK", tone: "text-danger border-danger/40 bg-wine", dot: "bg-danger" },
  unverified: { label: "UNVERIFIED", tone: "text-dim border-gold/25 bg-panel", dot: "bg-dim" },
} as const;

const VERDICT = {
  allow: "text-safe bg-safe/10 border-safe/30",
  flag: "text-goldHi bg-plum border-warn/30",
  block: "text-danger bg-wine border-danger/40",
} as const;

function ago(ts: number, now: number) {
  const s = Math.max(0, Math.round((now - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
}

function Tile({ label, value, tone = "text-ink" }: { label: string; value: number | string; tone?: string }) {
  return (
    <div className="rounded-xl border border-gold/30 bg-panel matte-panel p-4">
      <div className="text-xs font-medium uppercase tracking-wider text-dim">{label}</div>
      <div className={`tabular mt-1 text-3xl font-bold ${tone}`}>{value}</div>
    </div>
  );
}

interface SiteStatus { key: string; name: string; url: string; status: string; latencyMs?: number; httpStatus?: number; error?: string }

function MeshStatus() {
  const [sites, setSites] = useState<SiteStatus[] | null>(null);
  useEffect(() => {
    let alive = true;
    const load = () => fetch("/api/status", { cache: "no-store" }).then((r) => r.json()).then((d) => alive && setSites(d.sites ?? [])).catch(() => alive && setSites([]));
    load();
    const id = setInterval(load, 15000);
    return () => { alive = false; clearInterval(id); };
  }, []);
  return (
    <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5">
      <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Mesh surfaces</h2>
      <ul className="mt-3 space-y-2">
        {sites === null && <li className="text-sm text-dim">Checking…</li>}
        {sites?.map((s) => (
          <li key={s.key} className="flex items-center justify-between gap-3 rounded-lg border border-gold/20 px-3 py-2">
            <div className="min-w-0">
              <div className="truncate text-sm font-medium">{s.name}</div>
              <div className="truncate font-mono text-xs text-dim">{s.url.replace(/^https:\/\//, "")}</div>
            </div>
            <span className={`shrink-0 rounded-md border px-2 py-0.5 font-mono text-xs ${s.status === "up" ? VERDICT.allow : s.status === "circuit-open" ? VERDICT.flag : VERDICT.block}`}>
              {s.status.toUpperCase()}{s.latencyMs ? ` · ${s.latencyMs}ms` : ""}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export default function StateView({ state, transport, error, embedded = false, signedIn = false }: { state: SecurityState | null; transport: "convex-live" | "polling"; error?: string | null; embedded?: boolean; signedIn?: boolean }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const id = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(id); }, []);

  const p = POSTURE[state?.posture ?? "unverified"];
  // "No traffic yet" and "Audit out of date" are not reassurance, so they never
  // borrow the green SECURE treatment.
  const label = state ? postureLabel(state, now) : null;
  const headline = label === "No traffic yet" || label === "Audit out of date"
    ? { label, tone: "text-dim border-gold/25 bg-panel", dot: "bg-dim" }
    : { label: p.label, tone: p.tone, dot: p.dot };
  const auditStale = Boolean(state?.audit) && auditIsStale(state?.audit ?? null, now);
  const maxBar = Math.max(1, ...(state?.timeline ?? []).map((t) => t.allow + t.flag + t.block));

  // Signed out, the monitor is a single line: did the build audit pass, and how
  // old is it. Commit, checks, rates and request detail are operator-only.
  if (!signedIn) {
    const audit = state?.audit ?? null;
    return (
      <section className={`rounded-xl border border-gold/30 bg-panel matte-panel p-5 ${embedded ? "" : "mx-auto max-w-2xl"}`} aria-label="Firewall monitor">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Firewall monitor</h2>
        <p className="mt-3 text-lg font-semibold" aria-live="polite">
          Build audit:{" "}
          <span className={audit ? (audit.passed && audit.checks.length === 0 && audit.detectionRate === 0 ? "text-dim" : audit.passed ? "text-safe" : "text-danger") : "text-dim"}>
            {audit ? (audit.passed && audit.checks.length === 0 && audit.detectionRate === 0 ? "No checks recorded" : audit.passed ? "Passed" : "Failed") : "unavailable"}
          </span>
          {audit && <span className="ml-2 font-mono text-sm text-dim">{" "}{ago(audit.createdAt, now)}</span>}
        </p>
        {error && <p className="mt-2 text-xs text-danger">error: {error}</p>}
      </section>
    );
  }

  return (
    <div className={embedded ? "" : "min-h-dvh"}>
      {!embedded && (
      <header className="sticky top-0 z-30 border-b border-gold/30 bg-night/95">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-4 sm:px-6">
          <a href="/" className="flex items-center gap-2 whitespace-nowrap font-display tracking-wide text-gold">
            <span className="inline-block h-2.5 w-2.5 rounded-[2px] bg-wineHi ring-1 ring-gold/70" />
            ROBO DEEBO
          </a>
          <nav className="flex items-center gap-3 whitespace-nowrap text-xs text-dim sm:gap-5 sm:text-sm">
            <a href="/" className="hover:text-ink">Front door</a>
            <a href="/ecosystem" className="hover:text-ink">Ecosystem</a>
            <a href="/dashboard" className="text-goldHi">Dashboard</a>
          </nav>
        </div>
      </header>
      )}

      <main className={embedded ? "space-y-6" : "mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6"}>
        <section className={`flex flex-col gap-4 rounded-xl border p-6 sm:flex-row sm:items-center sm:justify-between ${headline.tone}`} aria-live="polite">
          <div>
            <div className="text-xs font-semibold uppercase tracking-[0.2em] opacity-80">Verified security state</div>
            <div className="mt-1 flex items-center gap-3 text-3xl font-extrabold sm:text-4xl">
              <span className={`inline-block h-3.5 w-3.5 animate-pulse rounded-full ${headline.dot}`} />
              {state ? label : "CONNECTING"}
            </div>
            <ul className="mt-2 space-y-0.5 text-sm text-ink/80">{state?.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
          </div>
          <div className="text-left font-mono text-xs text-dim sm:text-right">
            <div>backend: <span className="text-ink">{state?.backend ?? "…"}</span></div>
            <div>transport: <span className="text-ink">{transport}</span></div>
            <div>updated: <span className="text-ink">{state ? ago(state.generatedAt, now) : "…"}</span></div>
            {error && <div className="text-danger">error: {error}</div>}
          </div>
        </section>

        <section className="grid grid-cols-2 gap-3 md:grid-cols-5">
          <Tile label="Inspected · 1h" value={state?.totals.inspected ?? 0} />
          <Tile label="Allowed" value={state?.totals.allowed ?? 0} tone="text-safe" />
          <Tile label="Flagged" value={state?.totals.flagged ?? 0} tone="text-goldHi" />
          <Tile label="Blocked" value={state?.totals.blocked ?? 0} tone="text-danger" />
          <Tile label="Hostile clients · 5m" value={state?.hostileClients ?? 0} tone={state?.hostileClients ? "text-danger" : "text-ink"} />
        </section>

        <div className="grid items-start gap-6 lg:grid-cols-3">
          <div className="min-w-0 space-y-6 lg:col-span-2">
            <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5 ">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Traffic · last 30 min</h2>
              <div className="flex gap-3 text-xs text-dim">
                <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-sm bg-safe/70" />allow</span>
                <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-sm bg-warn" />flag</span>
                <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-sm bg-danger" />block</span>
              </div>
            </div>
            <div className="mt-4 flex h-36 items-end gap-1" role="img" aria-label="Requests per minute by verdict">
              {(state?.timeline ?? Array.from({ length: 30 }, (_, i) => ({ minute: i, allow: 0, flag: 0, block: 0 }))).map((t) => {
                const total = t.allow + t.flag + t.block;
                return (
                  <div key={t.minute} className="flex h-full flex-1 flex-col justify-end" title={`${total} requests`}>
                    <div className="flex flex-col-reverse overflow-hidden rounded-sm" style={{ height: `${(total / maxBar) * 100}%`, minHeight: total ? 3 : 1 }}>
                      {total === 0 ? <div className="h-px bg-edge" /> : <>
                        <div className="bg-safe/70" style={{ flex: t.allow }} />
                        <div className="bg-warn" style={{ flex: t.flag }} />
                        <div className="bg-danger" style={{ flex: t.block }} />
                      </>}
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="mt-4">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-dim">Top threat categories · 1h</h3>
              <div className="mt-2 flex flex-wrap gap-2">
                {(state?.topCategories.length ?? 0) === 0 && <span className="text-sm text-dim">None detected</span>}
                {state?.topCategories.map((c) => (
                  <span key={c.category} className="rounded-md border border-gold/40 bg-wine/40 px-2 py-0.5 font-mono text-xs text-goldHi">{c.category} · {c.count}</span>
                ))}
              </div>
            </div>
          </section>
            {signedIn && (
            <section className="overflow-hidden rounded-xl border border-gold/30 bg-panel matte-panel">
            <h2 className="px-5 pt-5 text-sm font-semibold uppercase tracking-wider text-dim">Recent inspections</h2>
            <div className="mt-3 max-h-[560px] overflow-auto">
              <table className="w-full text-left text-sm">
                <thead className="sticky top-0 bg-panel text-xs uppercase text-dim">
                  <tr><th className="px-5 py-2 font-medium">Verdict</th><th className="px-2 py-2 font-medium">Request</th><th className="hidden px-2 py-2 font-medium sm:table-cell">Rules</th><th className="px-5 py-2 text-right font-medium">When</th></tr>
                </thead>
                <tbody>
                  {(state?.recent.length ?? 0) === 0 && <tr><td colSpan={4} className="px-5 py-6 text-center text-dim">No traffic inspected in the last hour. Send a payload with the probe.</td></tr>}
                  {state?.recent.map((r) => (
                    <tr key={r.id} className="border-t border-gold/20 align-top">
                      <td className="px-3 py-2 sm:px-5"><span className={`whitespace-nowrap rounded-md border px-2 py-0.5 font-mono text-xs ${VERDICT[r.verdict]}`}>{r.verdict.toUpperCase()} {r.score}</span></td>
                      <td className="max-w-[160px] px-2 py-2 sm:max-w-[260px]"><div className="truncate font-mono text-xs">{r.method} {r.path}</div><div className="text-xs text-dim">{r.source}</div></td>
                      <td className="hidden px-2 py-2 sm:table-cell"><div className="flex flex-wrap gap-1">{r.findings.slice(0, 4).map((f) => <span key={f.ruleId + f.location} title={`${f.description} @ ${f.location}`} className="rounded bg-night px-1.5 py-0.5 font-mono text-[11px] text-dim">{f.ruleId}</span>)}{r.trafficSignals.map((s) => <span key={s} className="rounded bg-danger/10 px-1.5 py-0.5 font-mono text-[11px] text-danger">{s}</span>)}</div></td>
                      <td className="whitespace-nowrap px-5 py-2 text-right text-xs text-dim">{ago(r.at, now)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
            )}
          </div>
          <div className="min-w-0 space-y-6">
            <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Build security audit</h2>
              {auditStale && (
                <span className="rounded-md border border-danger/40 bg-wine px-2 py-0.5 font-mono text-xs text-danger">Audit out of date</span>
              )}
            </div>
            {state?.audit ? (
              <div className="mt-3 space-y-3">
                <div className="flex items-center justify-between">
                  <span className={`rounded-md border px-2 py-0.5 font-mono text-xs ${state.audit.passed ? VERDICT.allow : VERDICT.block}`}>{state.audit.passed ? "PASSED" : "FAILED"}</span>
                  <span className="font-mono text-xs text-dim">{state.audit.commit.slice(0, 7)} · {state.audit.environment}</span>
                </div>
                <dl className="grid grid-cols-3 gap-2 text-center">
                  <div><dt className="text-[11px] uppercase text-dim">Detection</dt><dd className="tabular font-bold">{(state.audit.detectionRate * 100).toFixed(1)}%</dd></div>
                  <div><dt className="text-[11px] uppercase text-dim">False pos.</dt><dd className="tabular font-bold">{(state.audit.falsePositiveRate * 100).toFixed(1)}%</dd></div>
                  <div><dt className="text-[11px] uppercase text-dim">p95</dt><dd className="tabular font-bold">{state.audit.p95Ms.toFixed(2)}ms</dd></div>
                </dl>
                <ul className="space-y-1 text-sm">
                  {state.audit.checks.map((c) => (
                    <li key={c.name} className="flex items-start gap-2"><span className={c.passed ? "text-safe" : "text-danger"}>{c.passed ? "✓" : "✗"}</span><span><span className="font-medium">{c.name}</span> <span className="text-dim">{c.detail}</span></span></li>
                  ))}
                </ul>
                <div className="text-xs text-dim">{ago(state.audit.createdAt, now)}</div>
              </div>
            ) : (
              <p className="mt-3 text-sm text-dim">No audit recorded yet. CI records one on every build once Convex is connected.</p>
            )}
          </section>
            <Probe />
            {signedIn && <MeshStatus />}
          </div>
        </div>
      </main>
    </div>
  );
}
