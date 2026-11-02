"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

export default function AuthForm({ mode }: { mode: "login" | "signup" }) {
  const router = useRouter();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/auth/${mode}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(mode === "signup" ? { name, email, password } : { email, password }),
      });
      const data = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok || !data.ok) {
        setError(data.error ?? "That did not work. Try again.");
        return;
      }
      router.push("/dashboard");
      router.refresh();
    } catch {
      setError("Network error. Try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      {mode === "signup" && (
        <label className="block">
          <span className="text-xs font-semibold uppercase tracking-wider text-dim">Name</span>
          <input value={name} onChange={(e) => setName(e.target.value)} required autoComplete="name" className="mt-1 w-full rounded-lg border border-edge bg-night px-3 py-2 text-sm outline-none focus:border-signal" />
        </label>
      )}
      <label className="block">
        <span className="text-xs font-semibold uppercase tracking-wider text-dim">Email</span>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" className="mt-1 w-full rounded-lg border border-edge bg-night px-3 py-2 text-sm outline-none focus:border-signal" />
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
          className="mt-1 w-full rounded-lg border border-edge bg-night px-3 py-2 text-sm outline-none focus:border-signal"
        />
        {mode === "signup" && <span className="mt-1 block text-xs text-dim">10 characters minimum. Stored as a PBKDF2 hash, never in plain text.</span>}
      </label>
      {error && <p role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">{error}</p>}
      <button type="submit" disabled={busy} className="w-full rounded-lg bg-signal py-2.5 text-sm font-bold text-night transition hover:brightness-110 disabled:opacity-60">
        {busy ? "Working…" : mode === "signup" ? "Create account" : "Sign in"}
      </button>
      <p className="text-center text-sm text-dim">
        {mode === "signup" ? (
          <>Already have an account? <a className="text-signal underline" href="/login">Sign in</a></>
        ) : (
          <>New here? <a className="text-signal underline" href="/signup">Create an account</a></>
        )}
      </p>
    </form>
  );
}
