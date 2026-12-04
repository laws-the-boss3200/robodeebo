"use client";

import { useEffect, useMemo, useState } from "react";
import { ConvexProvider, ConvexReactClient, useQuery } from "convex/react";
import { api } from "@/convex/_generated/api";
import type { SecurityState } from "@/lib/security/state";
import StateView from "./StateView";

function useLiveConvex(): SecurityState | undefined {
  return useQuery(api.inspections.securityState, {}) as SecurityState | undefined;
}

function ConvexLive({ onTransportError, embedded, signedIn }: { onTransportError: () => void; embedded: boolean; signedIn: boolean }) {
  const state = useLiveConvex();
  useEffect(() => {
    // If the websocket never delivers, fall back to polling after 8s.
    if (state) return;
    const t = setTimeout(onTransportError, 8000);
    return () => clearTimeout(t);
  }, [state, onTransportError]);
  return <StateView state={state ?? null} transport="convex-live" embedded={embedded} signedIn={signedIn} />;
}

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

export default function Dashboard({ convexUrl, embedded = false, signedIn = false }: { convexUrl: string | null; embedded?: boolean; signedIn?: boolean }) {
  const [fallback, setFallback] = useState(false);
  const client = useMemo(() => (convexUrl ? new ConvexReactClient(convexUrl) : null), [convexUrl]);
  // The embedded monitor is always server-scoped: anonymous visitors must never
  // receive the request feed, and a signed-in owner only gets their own requests.
  if (!client || fallback || embedded || !signedIn) return <PollingLive embedded={embedded} signedIn={signedIn} />;
  return (
    <ConvexProvider client={client}>
      <ConvexLive embedded={embedded} signedIn={signedIn} onTransportError={() => setFallback(true)} />
    </ConvexProvider>
  );
}
