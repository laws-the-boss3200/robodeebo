"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

export default function AuthForm({ mode, googleReady = false }: { mode: "login" | "signup"; googleReady?: boolean }) {
  const router = useRouter();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);

    // Only a request that never completed is a network problem. Anything the
    // server answered is reported with the server's own reason or its status.
    let res: Response;
    try {
      res = await fetch(`/api/auth/${mode}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(mode === "signup" ? { name, email, password } : { email, password }),
      });
    } catch {
      setError("Could not reach the server. Check your connection and try again.");
      setBusy(false);
      return;
    }

    const data = (await res.json().catch(() => null)) as { ok?: boolean; error?: string } | null;
    if (!data || typeof data !== "object") {
      setError(`The server could not complete that request (HTTP ${res.status}). The deployment log has the details.`);
      setBusy(false);
      return;
    }
    if (!res.ok || !data.ok) {
      setError(data.error ?? `That did not work (HTTP ${res.status}). Try again.`);
      setBusy(false);
      return;
    }

    router.push("/dashboard");
    router.refresh();
    setBusy(false);
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      {googleReady && (
        <>
          <a
            href="/api/auth/google"
            className="flex min-h-11 w-full items-center justify-center gap-2 rounded-lg border border-gold/40 bg-panel matte-panel py-3 text-sm font-bold text-ink transition hover:border-gold"
          >
            <span aria-hidden className="font-mono text-base text-goldHi">G</span>
            Continue with Google
          </a>
          <div className="flex items-center gap-3 text-[0.65rem] font-semibold uppercase tracking-wider text-dim">
            <span className="h-px flex-1 bg-edge" />
            or use a password
            <span className="h-px flex-1 bg-edge" />
          </div>
        </>
      )}
      {mode === "signup" && (
        <label className="block">
          <span className="text-xs font-semibold uppercase tracking-wider text-dim">Name</span>
          <input value={name} onChange={(e) => setName(e.target.value)} required autoComplete="name" className="mt-1 w-full rounded-lg border border-gold/25 bg-night px-3 py-3 text-sm outline-none focus:border-gold" />
        </label>
      )}
      <label className="block">
        <span className="text-xs font-semibold uppercase tracking-wider text-dim">Email</span>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" className="mt-1 w-full rounded-lg border border-gold/25 bg-night px-3 py-3 text-sm outline-none focus:border-gold" />
      </label>
      <label className="block">
        <span className="text-xs font-semibold uppercase tracking-wider text-dim">Password</span>
        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          minLength={mode === "signup" ? 10 : 1}
          autoComplete={mode === "signup" ? "new-password" : "current-password"}
          className="mt-1 w-full rounded-lg border border-gold/25 bg-night px-3 py-3 text-sm outline-none focus:border-gold"
        />
        {mode === "signup" && <span className="mt-1 block text-xs text-dim">10 characters minimum. Stored as a PBKDF2 hash, never in plain text.</span>}
      </label>
      {error && <p role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">{error}</p>}
      <button type="submit" disabled={busy} className="w-full rounded-lg border border-gold/40 bg-wine py-3 text-sm font-bold text-ink transition hover:bg-wineHi disabled:opacity-60">
        {busy ? "Working…" : mode === "signup" ? "Create account" : "Sign in"}
      </button>
      <p className="text-center text-sm text-dim">
        {mode === "signup" ? (
          <>Already have an account? <a className="text-goldHi underline" href="/login">Sign in</a></>
        ) : (
          <>New here? <a className="text-goldHi underline" href="/signup">Create an account</a></>
        )}
      </p>
    </form>
  );
}
