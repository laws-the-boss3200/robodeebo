"use client";

import { useEffect, useState } from "react";
import type { SecurityState } from "@/lib/security/state";
import StateView from "./StateView";

function PollingLive({ embedded, signedIn }: { embedded: boolean; signedIn: boolean }) {
  const [state, setState] = useState<SecurityState | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const r = await fetch("/api/security/state", { cache: "no-store" });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const d = (await r.json()) as SecurityState;
        if (alive) { setState(d); setError(null); }
      } catch (e) {
        if (alive) setError(e instanceof Error ? e.message : String(e));
      }
    };
    load();
    const id = setInterval(load, 3000);
    return () => { alive = false; clearInterval(id); };
  }, []);
  return <StateView state={state} transport="polling" error={error} embedded={embedded} signedIn={signedIn} />;
}

export default function Dashboard({ embedded = false, signedIn = false }: { convexUrl?: string | null; embedded?: boolean; signedIn?: boolean }) {
  // The Convex query that carries request paths is secret-gated for the Next.js
  // layer, so the browser never queries Convex directly: every view is scoped by
  // /api/security/state, which returns only counts when signed out.
  return <PollingLive embedded={embedded} signedIn={signedIn} />;
}
