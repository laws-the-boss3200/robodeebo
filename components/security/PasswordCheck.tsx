"use client";

import { useEffect, useState } from "react";
import { matchPwnedRange, passwordStrength, pwnedPrefix, sha1Hex } from "@/lib/security/password";

const BAR_TONE = ["bg-danger", "bg-danger", "bg-warn", "bg-safe", "bg-safe"];

export default function PasswordCheck() {
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ pwned: boolean; count: number; prefix: string } | null>(null);
  const [signedIn, setSignedIn] = useState(false);
  const strength = passwordStrength(password);

  useEffect(() => {
    let alive = true;
    fetch("/api/auth/session", { cache: "no-store" })
      .then((r) => (alive ? setSignedIn(r.ok) : undefined))
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);

  const check = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy || !password) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      // SHA-1 hashing happens here in the browser. Only the first 5 hex characters leave this device.
      const sha1 = await sha1Hex(password);
      const prefix = pwnedPrefix(sha1);
      const res = await fetch(`/api/security/password/range?prefix=${encodeURIComponent(prefix)}`, { cache: "no-store" });
      const body = (await res.json()) as { ok?: boolean; range?: string; error?: string };
      if (!res.ok || !body.ok || typeof body.range !== "string") {
        setError(body.error ?? "The breach service could not be reached, so the password was not checked.");
        return;
      }
      const count = matchPwnedRange(sha1, body.range);
      setResult({ pwned: count > 0, count, prefix });

      if (signedIn) {
        await fetch("/api/security/password/record", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ strength: strength.score, pwned: count > 0, breachedCount: count }),
        }).catch(() => undefined);
      }
    } catch {
      setError("The password could not be checked. Check your connection and try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold sm:text-2xl">Password leak check</h1>
        <p className="mt-1 text-sm text-dim">
          Check how strong a password is and whether it appeared in known data breaches. Free, no account needed.
        </p>
      </div>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Password strength and leak check">
        <form onSubmit={check} className="space-y-3">
          <label htmlFor="pw-input" className="block text-xs font-semibold uppercase tracking-wider text-dim">
            Password to check
          </label>
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              id="pw-input"
              type={show ? "text" : "password"}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                setResult(null);
              }}
              autoComplete="off"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder="Type a password (it never leaves this device)"
              className="min-h-11 flex-1 rounded-lg border border-gold/25 bg-night px-3 py-2 text-sm outline-none focus:border-gold"
            />
            <button type="button" onClick={() => setShow((s) => !s)} className="tap rounded-lg border border-gold/25 px-3 text-xs font-semibold">
              {show ? "Hide" : "Show"}
            </button>
          </div>

          <div aria-live="polite">
            <div className="flex items-center gap-1.5" role="img" aria-label={`Password strength: ${strength.label}`}>
              {[0, 1, 2, 3].map((i) => (
                <span
                  key={i}
                  className={`h-2 flex-1 rounded-sm ${password && i < Math.max(1, strength.score) ? BAR_TONE[strength.score] : "bg-edge"}`}
                />
              ))}
            </div>
            <p className="mt-1 text-sm font-semibold" data-testid="strength-label">
              Strength: <span className={strength.score >= 3 ? "text-safe" : strength.score >= 2 ? "text-goldHi" : "text-danger"}>{password ? strength.label : "—"}</span>
            </p>
            {password && (
              <ul className="mt-2 grid gap-1 text-xs sm:grid-cols-2">
                {strength.checks.map((c) => (
                  <li key={c.id} className={c.pass ? "text-safe" : "text-dim"}>
                    <span aria-hidden>{c.pass ? "✓" : "○"}</span> {c.label}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <button type="submit" disabled={busy || !password} className="tap rounded-lg bg-wine px-4 text-sm font-bold text-ink disabled:opacity-50">
            {busy ? "Checking…" : "Check for leaks"}
          </button>
        </form>

        {error && (
          <p role="alert" className="mt-4 rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
            {error}
          </p>
        )}

        {result && (
          <div
            role="status"
            data-testid="password-result"
            className={`mt-4 rounded-lg border p-4 ${result.pwned ? "border-danger/50 bg-danger/10" : "border-safe/40 bg-safe/10"}`}
          >
            <p className="text-sm font-bold">
              {result.pwned ? "This password appeared in known data breaches" : "Not found in known data breaches"}
            </p>
            <p className="mt-1 text-sm">
              {result.pwned
                ? `It appeared ${result.count.toLocaleString("en-US")} time(s) in the Have I Been Pwned password database. Don't use it anywhere. Pick a new, unique password.`
                : `It did not appear in the Pwned Passwords database. Strength is "${strength.label}" — longer and more varied is better.`}
            </p>
            <p className="mt-2 text-xs text-dim">
              Only the first 5 characters of its SHA-1 hash ({result.prefix}) were sent. The password itself was never sent, stored or logged.
            </p>
          </div>
        )}

        {signedIn && result && <p className="mt-2 text-xs text-dim">The result (strength and leaked yes/no) was saved to your security history. The password was not.</p>}
      </section>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="How the password check protects you">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">How this works</h2>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-dim">
          <li>Your browser hashes the password with SHA-1. That hash never leaves the device.</li>
          <li>Only the first 5 characters of the hash go to our server, which asks the Have I Been Pwned Pwned Passwords range API.</li>
          <li>The server returns every hash suffix that starts with those 5 characters. Your browser checks the rest of your hash itself.</li>
          <li>The full hash and the password are never sent, stored or logged. This uses k-anonymity, so the breach service never learns the password either.</li>
        </ul>
      </section>
    </div>
  );
}
