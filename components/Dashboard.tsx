"use client";

import { useEffect, useMemo, useState } from "react";
import { ConvexProvider, ConvexReactClient, useQuery } from "convex/react";
import { api } from "@/convex/_generated/api";
import type { SecurityState } from "@/lib/security/state";
import StateView from "./StateView";

function useLiveConvex(): SecurityState | undefined {
  return useQuery(api.inspections.securityState, {}) as SecurityState | undefined;
}

function ConvexLive({ onTransportError, embedded }: { onTransportError: () => void; embedded: boolean }) {
  const state = useLiveConvex();
  useEffect(() => {
    // If the websocket never delivers, fall back to polling after 8s.
    if (state) return;
    const t = setTimeout(onTransportError, 8000);
    return () => clearTimeout(t);
  }, [state, onTransportError]);
  return <StateView state={state ?? null} transport="convex-live" embedded={embedded} />;
}

function PollingLive({ embedded }: { embedded: boolean }) {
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
  return <StateView state={state} transport="polling" error={error} embedded={embedded} />;
}

export default function Dashboard({ convexUrl, embedded = false }: { convexUrl: string | null; embedded?: boolean }) {
  const [fallback, setFallback] = useState(false);
  const client = useMemo(() => (convexUrl ? new ConvexReactClient(convexUrl) : null), [convexUrl]);
  if (!client || fallback) return <PollingLive embedded={embedded} />;
  return (
    <ConvexProvider client={client}>
      <ConvexLive embedded={embedded} onTransportError={() => setFallback(true)} />
    </ConvexProvider>
  );
}
