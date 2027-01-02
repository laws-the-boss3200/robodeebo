"use client";

import { useCallback, useEffect, useState } from "react";

interface BreachHit {
  name: string;
  date: string;
  domain?: string;
}

interface Monitor {
  id: string;
  email: string;
  verified: boolean;
  method: string;
  createdAt: number;
  verifiedAt: number | null;
  lastCheckedAt: number | null;
  verdict: "safe" | "flagged" | "unchecked" | null;
  breaches: BreachHit[];
  pending: boolean;
}

interface MonitorList {
  ok: true;
  configured: boolean;
  mailConfigured: boolean;
  accountEmail: string;
  gmailEmail: string | null;
  monitors: Monitor[];
}

function when(at: number | null): string {
  if (!at) return "never";
  try {
    return new Date(at).toISOString().replace("T", " ").slice(0, 16) + " UTC";
  } catch {
    return "unknown";
  }
}

function StatusChip({ monitor }: { monitor: Monitor }) {
  if (!monitor.verified) {
    return <span className="rounded-md border border-gold/50 bg-plum px-2 py-0.5 text-[11px] font-bold text-goldHi">Code pending</span>;
  }
  if (monitor.verdict === "flagged") {
    return <span className="rounded-md border border-danger/50 bg-danger/10 px-2 py-0.5 text-[11px] font-bold text-danger">Found in {monitor.breaches.length} breach(es)</span>;
  }
  if (monitor.verdict === "safe") {
    return <span className="rounded-md border border-safe/40 bg-safe/10 px-2 py-0.5 text-[11px] font-bold text-safe">No breaches on record</span>;
  }
  return <span className="rounded-md border border-gold/25 bg-panel px-2 py-0.5 text-[11px] font-bold text-dim">Verified · not checked yet</span>;
}

export default function BreachAlerts() {
  const [data, setData] = useState<MonitorList | null>(null);
  const [loading, setLoading] = useState(true);
  const [signedOut, setSignedOut] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [email, setEmail] = useState("");
  const [codeFor, setCodeFor] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/security/breach-monitors", { cache: "no-store" });
      if (res.status === 401) {
        setSignedOut(true);
        setData(null);
        return;
      }
      const body = (await res.json()) as MonitorList & { ok: boolean; error?: string };
      if (!res.ok || !body.ok) throw new Error(body.error ?? `HTTP ${res.status}`);
      setSignedOut(false);
      setData(body);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Breach alerts could not load.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const addEmail = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setBusy("add");
    setError(null);
    setMessage(null);
    try {
      const res = await fetch("/api/security/breach-monitors", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email }),
      });
      const body = (await res.json()) as {
        ok?: boolean;
        error?: string;
        verified?: boolean;
        verification?: string;
        alreadyVerified?: boolean;
        configured?: boolean;
      };
      if (!res.ok || !body.ok) {
        setError(body.error ?? "That email could not be added.");
        return;
      }
      if (body.verification === "code_sent") {
        setCodeFor(email.trim().toLowerCase());
        setCode("");
        setMessage(`We sent a 6-digit code to ${email.trim().toLowerCase()}. Enter it below within 15 minutes.`);
      } else {
        setMessage(body.alreadyVerified ? "That email is already monitored." : "Email verified and added. It will be checked daily for breaches.");
      }
      setEmail("");
      await load();
    } catch {
      setError("That email could not be added. Check your connection and try again.");
    } finally {
      setBusy(null);
    }
  };

  const verifyCode = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy || !codeFor) return;
    setBusy("verify");
    setError(null);
    setMessage(null);
    try {
      const res = await fetch("/api/security/breach-monitors/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: codeFor, code }),
      });
      const body = (await res.json()) as { ok?: boolean; error?: string; configured?: boolean; report?: { verdict?: string } | null };
      if (!res.ok || !body.ok) {
        setError(body.error ?? "That code is not correct.");
        return;
      }
      setMessage(
        body.configured === false
          ? "Email verified. Breach monitoring isn't configured yet, so no check ran."
          : body.report?.verdict === "flagged"
            ? "Email verified. Breaches were found for this address."
            : "Email verified. It will be checked daily for new breaches.",
      );
      setCodeFor(null);
      setCode("");
      await load();
    } catch {
      setError("The code could not be verified. Try again.");
    } finally {
      setBusy(null);
    }
  };

  const checkNow = async (id: string) => {
    setBusy(`check:${id}`);
    setError(null);
    setMessage(null);
    try {
      const res = await fetch("/api/security/breach-monitors/check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id }),
      });
      const body = (await res.json()) as { ok?: boolean; error?: string; reason?: string; newBreaches?: BreachHit[]; report?: { verdict?: string; reason?: string } };
      if (!res.ok || !body.ok) {
        setError(body.error ?? body.reason ?? "The check did not run.");
        return;
      }
      setMessage(
        body.newBreaches && body.newBreaches.length > 0
          ? `${body.newBreaches.length} new breach(es) found. Change that password anywhere you reused it.`
          : body.report?.verdict === "flagged"
            ? "Still listed in known breaches. No new ones."
            : "Checked. No breach on record for this address.",
      );
      await load();
    } catch {
      setError("The check did not run. Try again.");
    } finally {
      setBusy(null);
    }
  };

  const remove = async (id: string) => {
    setBusy(`remove:${id}`);
    setError(null);
    setMessage(null);
    try {
      const res = await fetch("/api/security/breach-monitors/remove", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id }),
      });
      const body = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok || !body.ok) {
        setError(body.error ?? "That email could not be removed.");
        return;
      }
      await load();
    } catch {
      setError("That email could not be removed. Try again.");
    } finally {
      setBusy(null);
    }
  };

  if (loading && !data) {
    return (
      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-6" aria-busy="true">
        <h1 className="text-xl font-bold sm:text-2xl">Breach alerts</h1>
        <p role="status" className="mt-3 text-sm text-dim">Loading your monitored emails…</p>
      </section>
    );
  }

  if (signedOut) {
    return (
      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-6">
        <h1 className="text-xl font-bold sm:text-2xl">Breach alerts</h1>
        <p className="mt-2 text-sm text-dim">Sign in to monitor emails you own and get alerts when a new breach appears.</p>
        <a href="/login" className="tap mt-4 rounded-lg bg-wine px-4 text-sm font-bold text-ink">Log in</a>
      </section>
    );
  }

  if (!data) {
    return (
      <section className="rounded-xl border border-danger/40 bg-danger/10 p-6" role="alert">
        <h1 className="text-xl font-bold">Breach alerts</h1>
        <p className="mt-2 text-sm text-danger">{error ?? "Breach alerts could not load."}</p>
        <button onClick={load} className="tap mt-4 rounded-lg border border-gold/40 px-4 text-sm font-semibold">Try again</button>
      </section>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold sm:text-2xl">Breach alerts</h1>
        <p className="mt-1 text-sm text-dim">
          Add emails you own. Deebo checks them against Have I Been Pwned every day and alerts you when a new breach appears.
        </p>
      </div>

      {!data.configured && (
        <section className="rounded-xl border border-gold/50 bg-plum p-4" data-testid="hibp-not-configured" aria-label="Breach monitoring not configured">
          <h2 className="text-sm font-bold text-goldHi">Breach monitoring isn&apos;t configured yet</h2>
          <p className="mt-1 text-sm">
            The server has no Have I Been Pwned API key, so no email can be checked for breaches. Nothing is shown as
            &ldquo;safe&rdquo; without a real check. The owner needs to add <code className="font-mono text-xs">HIBP_API_KEY</code>.
          </p>
        </section>
      )}

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Add an email">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Add an email you own</h2>
        <form onSubmit={addEmail} className="mt-3 flex flex-col gap-2 sm:flex-row">
          <label htmlFor="breach-email" className="sr-only">Email address</label>
          <input
            id="breach-email"
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            autoComplete="email"
            className="min-h-11 flex-1 rounded-lg border border-gold/25 bg-night px-3 py-2 text-sm outline-none focus:border-gold"
          />
          <button type="submit" disabled={busy !== null} className="tap rounded-lg bg-wine px-4 text-sm font-bold text-ink disabled:opacity-50">
            {busy === "add" ? "Adding…" : "Add email"}
          </button>
        </form>
        <p className="mt-2 text-xs text-dim">
          Your signed-in email{data.gmailEmail && data.gmailEmail !== data.accountEmail ? ` and connected Google email (${data.gmailEmail})` : ""}{" "}
          are verified automatically. Any other address needs the 6-digit code we email to it.
        </p>
        {codeFor && (
          <form onSubmit={verifyCode} className="mt-4 rounded-lg border border-gold/30 bg-night/70 p-3" aria-label="Verify email code">
            <p className="text-sm">Enter the 6-digit code sent to {codeFor}</p>
            <div className="mt-2 flex flex-col gap-2 sm:flex-row">
              <input
                aria-label="6-digit verification code"
                inputMode="numeric"
                pattern="\d{6}"
                maxLength={6}
                required
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="123456"
                autoComplete="one-time-code"
                className="min-h-11 w-full rounded-lg border border-gold/25 bg-night px-3 py-2 font-mono text-lg tracking-[0.3em] outline-none focus:border-gold sm:w-48"
              />
              <button type="submit" disabled={busy !== null || code.length !== 6} className="tap rounded-lg bg-wine px-4 text-sm font-bold text-ink disabled:opacity-50">
                {busy === "verify" ? "Verifying…" : "Verify email"}
              </button>
            </div>
          </form>
        )}
        {message && <p role="status" className="mt-3 text-sm text-safe">{message}</p>}
        {error && <p role="alert" className="mt-3 text-sm text-danger">{error}</p>}
      </section>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Monitored emails">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Monitored emails</h2>
        {data.monitors.length === 0 ? (
          <p className="mt-2 text-sm text-dim">No emails monitored yet. Add one above to get breach alerts.</p>
        ) : (
          <ul className="mt-3 space-y-3">
            {data.monitors.map((monitor) => (
              <li key={monitor.id} className="rounded-lg border border-gold/20 bg-night/60 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="break-all text-sm font-semibold">{monitor.email}</span>
                  <StatusChip monitor={monitor} />
                </div>
                <p className="mt-1 text-xs text-dim">
                  {monitor.verified ? `Verified (${monitor.method.replace("_", " ")})` : "Waiting for the emailed code"} · last checked {when(monitor.lastCheckedAt)}
                </p>
                {monitor.verified && monitor.verdict === "flagged" && monitor.breaches.length > 0 && (
                  <ul className="mt-2 divide-y divide-gold/15 rounded-lg border border-gold/20">
                    {monitor.breaches.map((b) => (
                      <li key={`${b.name}-${b.date}`} className="flex items-baseline justify-between gap-3 px-3 py-1.5 text-sm">
                        <span className="min-w-0 truncate">{b.name}</span>
                        <span className="whitespace-nowrap font-mono text-[11px] text-dim">{b.date}</span>
                      </li>
                    ))}
                  </ul>
                )}
                <div className="mt-3 flex flex-wrap gap-2">
                  {monitor.verified && (
                    <button
                      onClick={() => checkNow(monitor.id)}
                      disabled={busy !== null}
                      className="tap rounded-lg border border-gold/30 px-3 text-xs font-semibold disabled:opacity-50"
                    >
                      {busy === `check:${monitor.id}` ? "Checking…" : "Check now"}
                    </button>
                  )}
                  <button
                    onClick={() => remove(monitor.id)}
                    disabled={busy !== null}
                    className="tap rounded-lg border border-gold/25 px-3 text-xs font-semibold text-dim hover:text-danger disabled:opacity-50"
                  >
                    {busy === `remove:${monitor.id}` ? "Removing…" : "Remove"}
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
