"use client";

import { useState } from "react";

/** Starts the server-side PayPal order and hands the browser to PayPal. */
export default function BuyPro({ label }: { label: string }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function start() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/paypal/order", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      const data = (await res.json().catch(() => ({}))) as { approveUrl?: string; error?: string };
      if (!res.ok || !data.approveUrl) {
        setError(data.error ?? "Checkout could not start. Try again.");
        setBusy(false);
        return;
      }
      window.location.assign(data.approveUrl);
    } catch {
      setError("Checkout could not start. Check your connection and try again.");
      setBusy(false);
    }
  }

  return (
    <div>
      <button
        type="button"
        onClick={start}
        disabled={busy}
        className="tap w-full rounded-lg border border-gold/60 bg-gold/15 px-4 text-sm font-bold text-goldHi hover:bg-gold/25 disabled:opacity-60"
      >
        {busy ? "Opening PayPal…" : label}
      </button>
      {error && (
        <p role="alert" className="mt-3 text-sm text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
