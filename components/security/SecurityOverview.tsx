"use client";

import { useCallback, useEffect, useState } from "react";

interface EventRow {
  id: string;
  at: number;
  kind: string;
  severity: "info" | "good" | "warn" | "danger";
  title: string;
  detail: string;
}

interface OwnerAlert {
  id: string;
  severity: "warn" | "danger";
  message: string;
}

interface Overview {
  ok: true;
  account: { email: string; role: "admin" | "user"; admin: boolean };
  owner: { email: string; role: "admin"; alertEmail: string; alerts: OwnerAlert[] } | null;
  generatedAt: number;
  score: {
    score: number | null;
    grade: "strong" | "good" | "attention" | "risk" | "no_data";
    gradeLabel: string;
    factors: { id: string; label: string; penalty: number; detail: string }[];
    explanation: string[];
    hasData: boolean;
  };
  alerts: EventRow[];
  timeline: EventRow[];
  totalEvents: number;
  configured: { hibp: boolean; virustotal: boolean; push: boolean };
}

const SEVERITY: Record<EventRow["severity"], string> = {
  danger: "border-danger/50 bg-danger/10 text-danger",
  warn: "border-gold/60 bg-wine text-goldHi",
  good: "border-safe/40 bg-safe/10 text-safe",
  info: "border-gold/25 bg-panel text-dim",
};

const GRADE_TONE: Record<string, string> = {
  strong: "text-safe",
  good: "text-safe",
  attention: "text-goldHi",
  risk: "text-danger",
  no_data: "text-dim",
};

function when(at: number): string {
  try {
    return new Date(at).toISOString().replace("T", " ").slice(0, 16) + " UTC";
  } catch {
    return "";
  }
}

function EventList({ events, empty, label }: { events: EventRow[]; empty: string; label: string }) {
  if (events.length === 0) return <p className="mt-2 text-sm text-dim">{empty}</p>;
  return (
    <ul className="mt-3 space-y-2" aria-label={label}>
      {events.map((event) => (
        <li key={event.id} className="rounded-lg border border-gold/20 bg-night/60 px-3 py-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-semibold">{event.title}</span>
            <span className={`rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase ${SEVERITY[event.severity]}`}>{event.severity}</span>
          </div>
          <p className="mt-1 text-xs text-dim">{event.detail}</p>
          <p className="mt-1 font-mono text-[10px] text-dim">{when(event.at)}</p>
        </li>
      ))}
    </ul>
  );
}

export default function SecurityOverview() {
  const [data, setData] = useState<Overview | null>(null);
  const [loading, setLoading] = useState(true);
  const [signedOut, setSignedOut] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/security/overview", { cache: "no-store" });
      if (res.status === 401) {
        setSignedOut(true);
        setData(null);
        return;
      }
      const body = (await res.json()) as Overview & { ok: boolean; error?: string };
      if (!res.ok || !body.ok) throw new Error(body.error ?? `HTTP ${res.status}`);
      setSignedOut(false);
      setData(body);
    } catch (e) {
      setError(e instanceof Error ? e.message : "The security overview could not load.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  if (loading && !data) {
    return (
      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-6" aria-busy="true">
        <h1 className="text-xl font-bold sm:text-2xl">Security overview</h1>
        <p role="status" className="mt-3 text-sm text-dim">Loading your security overview…</p>
      </section>
    );
  }

  if (signedOut) {
    return (
      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-6">
        <h1 className="text-xl font-bold sm:text-2xl">Security overview</h1>
        <p className="mt-2 text-sm text-dim">Sign in to see your security score, alerts and history.</p>
        <div className="mt-4 flex flex-wrap gap-2">
          <a href="/login" className="tap rounded-lg bg-wine px-4 text-sm font-bold text-ink">Log in</a>
          <a href="/signup" className="tap rounded-lg border border-gold/25 px-4 text-sm font-semibold">Create account</a>
        </div>
        <p className="mt-4 text-xs text-dim">
          The <a className="text-goldHi underline" href="/security/password">password leak check</a> and{" "}
          <a className="text-goldHi underline" href="/security/qr">QR scanner</a> work without an account.
        </p>
      </section>
    );
  }

  if (error && !data) {
    return (
      <section className="rounded-xl border border-danger/40 bg-danger/10 p-6" role="alert">
        <h1 className="text-xl font-bold">Security overview</h1>
        <p className="mt-2 text-sm text-danger">{error}</p>
        <button onClick={load} className="tap mt-4 rounded-lg border border-gold/40 px-4 text-sm font-semibold">
          Try again
        </button>
      </section>
    );
  }

  if (!data) return null;

  const { score } = data;
  const meterTone = score.score === null ? "bg-edge" : score.score >= 70 ? "bg-safe" : score.score >= 40 ? "bg-warn" : "bg-danger";

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h1 className="text-xl font-bold sm:text-2xl">Security overview</h1>
          <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-dim">
            Signed in as {data.account.email}
            {data.account.admin && (
              <span data-testid="admin-badge" className="rounded-md border border-gold/60 bg-wine px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide text-goldHi">
                Admin
              </span>
            )}
          </p>
        </div>
        <button onClick={load} disabled={loading} className="tap rounded-lg border border-gold/25 px-3 text-xs font-semibold disabled:opacity-50">
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </div>

      {error && (
        <p role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
          {error}
        </p>
      )}

      {data.owner && (
        <section className="rounded-xl border border-gold/40 bg-plum/60 p-5" aria-label="Owner alerts" data-testid="owner-alerts">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-goldHi">Owner alerts</h2>
            <span className="rounded-md border border-gold/50 bg-wine px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide text-goldHi">Admin access</span>
          </div>
          <p className="mt-1 break-all text-xs text-dim">
            Owner account {data.owner.email}. Owner alerts go to {data.owner.alertEmail}.
          </p>
          {data.owner.alerts.length === 0 ? (
            <p className="mt-2 text-sm text-safe">Every owner setting is in place.</p>
          ) : (
            <ul className="mt-3 space-y-2">
              {data.owner.alerts.map((alert) => (
                <li key={alert.id} className="rounded-lg border border-gold/25 bg-night/60 px-3 py-2 text-sm">
                  <span className={alert.severity === "danger" ? "font-semibold text-danger" : "font-semibold text-goldHi"}>{alert.message}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Security score" data-testid="security-score">
        {score.score === null ? (
          <>
            <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Security score</h2>
            <p className="mt-2 text-2xl font-bold text-dim">No score yet</p>
            <p className="mt-2 text-sm">
              No security checks have been recorded for this account yet. Deebo never shows a made-up number: run a scan,
              add an email for breach alerts, check a password or let the extension report a block to start your score.
            </p>
            <div className="mt-3 flex flex-wrap gap-2 text-xs">
              <a href="/security/breach" className="tap rounded-lg border border-gold/25 px-3">Add a monitored email</a>
              <a href="/security/password" className="tap rounded-lg border border-gold/25 px-3">Check a password</a>
              <a href="/security/website" className="tap rounded-lg border border-gold/25 px-3">Check a website</a>
              <a href="/scan" className="tap rounded-lg border border-gold/25 px-3">Scan a link</a>
            </div>
          </>
        ) : (
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Security score</h2>
              <div className="mt-1 flex items-baseline gap-3">
                <span className={`tabular text-5xl font-extrabold ${GRADE_TONE[score.grade] ?? "text-ink"}`}>{score.score}</span>
                <span className="text-sm text-dim">out of 100</span>
                <span className={`rounded-md border border-gold/30 px-2 py-0.5 text-xs font-bold ${GRADE_TONE[score.grade] ?? "text-ink"}`}>
                  {score.gradeLabel}
                </span>
              </div>
            </div>
            <div className="w-full sm:max-w-xs">
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-night ring-1 ring-gold/20" role="img" aria-label={`Security score ${score.score} out of 100`}>
                <div className={`h-full ${meterTone}`} style={{ width: `${score.score}%` }} />
              </div>
              <p className="mt-2 text-xs text-dim">{data.totalEvents} recorded event(s) feed this score.</p>
            </div>
          </div>
        )}
      </section>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="How the score is calculated">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">How this score is calculated</h2>
        <ul className="mt-2 space-y-1 text-sm text-dim">
          {score.explanation.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        {score.factors.length > 0 && (
          <ul className="mt-3 divide-y divide-gold/15 rounded-lg border border-gold/20">
            {score.factors.map((factor) => (
              <li key={factor.id} className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 px-3 py-2 text-sm">
                <div className="min-w-0">
                  <span className="font-semibold">{factor.label}</span>
                  <p className="text-xs text-dim">{factor.detail}</p>
                </div>
                <span className={`whitespace-nowrap font-mono text-xs ${factor.penalty > 0 ? "text-danger" : "text-safe"}`}>
                  {factor.penalty > 0 ? `−${factor.penalty} points` : "0 points off"}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <div className="grid gap-5 lg:grid-cols-2">
        <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Alerts feed" data-testid="alerts-feed">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Alerts</h2>
          <EventList events={data.alerts} empty="No alerts right now. Dangerous email, blocked sites, breaches and weak passwords will show here." label="Recent alerts" />
        </section>
        <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="History timeline" data-testid="history-timeline">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">History</h2>
          <EventList events={data.timeline} empty="Nothing recorded yet. Your scans, checks and extension blocks will appear here." label="History timeline" />
        </section>
      </div>
    </div>
  );
}
