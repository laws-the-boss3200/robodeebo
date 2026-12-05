"use client";

import { useCallback, useEffect, useState } from "react";
import Dashboard from "./Dashboard";
import CopilotPanel from "./CopilotPanel";
import SecurityPanel from "./SecurityPanel";
import { holdReason } from "@/lib/mail/hold";
import { isDoctypeUrl } from "@/lib/mail/urls";
import { RELEASE_PHRASE } from "@/lib/workspace/copilot";

interface Message {
  id: string;
  fromName: string;
  fromAddress: string;
  subject: string;
  snippet: string;
  receivedAt: number;
  verdict: "cleared" | "flagged";
  quarantined: boolean;
  tactics: { id: string; label: string; evidence: string }[];
  sender: { spf: string; dkim: string; dmarc: string; reasons: string[] };
  links: { original: string; finalUrl: string; verdict: string; reason: string }[];
  reasons: string[];
}

interface Activity {
  id: string;
  at: number;
  actor: string;
  action: string;
  detail: string;
}

interface WorkspaceState {
  ok: boolean;
  account: { id: string; email: string; name: string };
  mail: { email: string; connectedAt: number; lastSyncAt: number } | null;
  messages: Message[];
  activity: Activity[];
  gmailReady: boolean;
  backend: string;
  signIn: { attempts: number; failures: number; networks: number };
  sessions: number;
}

type Tab = "inbox" | "firewall" | "activity" | "checks";

const BADGE = {
  cleared: "border-safe/40 bg-safe/10 text-safe",
  flagged: "border-gold/60 bg-wine text-goldHi",
} as const;

function ago(ts: number, now: number) {
  if (!ts) return "never";
  const s = Math.max(0, Math.round((now - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function Badge({ quarantined }: { quarantined: boolean }) {
  return (
    <span
      className={`whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide ${
        quarantined ? "border-gold/60 bg-wine text-goldHi" : BADGE.cleared
      }`}
    >
      {quarantined ? "Not getting in" : "Cleared at the door"}
    </span>
  );
}

function LinkVerdicts({ links }: { links: Message["links"] }) {
  // Doctype declarations and DTD/xmlns URLs are not clickable links: never judged, never shown.
  const clickable = links.filter((l) => !isDoctypeUrl(l.original) && !isDoctypeUrl(l.finalUrl));
  if (!clickable.length) return <span className="text-xs text-dim">No links</span>;
  return (
    <ul className="space-y-1">
      {clickable.map((l) => (
        <li key={l.original + l.finalUrl} className="text-xs">
          <span className={l.verdict === "safe" ? "text-safe" : "text-danger"}>{l.verdict === "safe" ? "Cleared at the door" : "Not getting in"}</span>{" "}
          <span className="break-all font-mono text-dim">{l.finalUrl || l.original}</span>
          <span className="block text-dim">{l.reason}</span>
        </li>
      ))}
    </ul>
  );
}

/**
 * Release one held message. The button only opens the confirmation step; the
 * exact sign-off phrase is still required and the server checks it again.
 */
function ReleaseControl({ id, onReleased }: { id: string; onReleased: () => void }) {
  const [open, setOpen] = useState(false);
  const [phrase, setPhrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const ready = phrase.trim().toUpperCase() === RELEASE_PHRASE;

  const release = async () => {
    if (!ready || busy) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/mail/release", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id, phrase }),
      });
      const data = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok || !data.ok) throw new Error(data.error ?? "Release failed.");
      setDone("Released with sign-off. It is logged.");
      setOpen(false);
      onReleased();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (done) return <p className="mt-2 text-xs font-semibold text-safe">{done}</p>;

  if (!open) {
    return (
      <button
        onClick={() => setOpen(true)}
        className="tap mt-2 rounded-lg border border-gold/50 bg-wine px-3 py-2 text-xs font-bold text-goldHi"
      >
        Release
      </button>
    );
  }

  return (
    <div className="mt-2 rounded-lg border border-gold/40 bg-plum p-3">
      <p className="text-xs text-goldHi">Confirm to release this message. Type the sign-off exactly.</p>
      <input
        value={phrase}
        onChange={(e) => setPhrase(e.target.value)}
        placeholder={RELEASE_PHRASE}
        aria-label={`Sign-off: type ${RELEASE_PHRASE}`}
        autoCapitalize="characters"
        autoComplete="off"
        autoCorrect="off"
        spellCheck={false}
        className="mt-2 w-full rounded-lg border border-gold/25 bg-night px-3 py-2 font-mono text-xs text-ink placeholder:text-dim focus:border-warn focus:outline-none"
      />
      <div className="mt-2 flex flex-wrap gap-2">
        <button
          onClick={release}
          disabled={!ready || busy}
          className="tap rounded-lg bg-wine px-3 py-2 text-xs font-bold text-ink disabled:cursor-not-allowed disabled:opacity-40"
        >
          {busy ? "Releasing…" : "Confirm release"}
        </button>
        <button
          onClick={() => { setOpen(false); setPhrase(""); setError(null); }}
          className="tap rounded-lg border border-gold/25 px-3 py-2 text-xs font-semibold text-dim"
        >
          Cancel
        </button>
      </div>
      {error && <p className="mt-2 text-xs text-danger">{error}</p>}
    </div>
  );
}

const NAV_LINK = "inline-flex min-h-11 items-center whitespace-nowrap px-0.5 text-dim hover:text-ink sm:px-1";

/** The public site navigation, shared by public pages and this dashboard. */
function PublicNav({ onSignOut }: { onSignOut?: () => void }) {
  return (
    <header className="sticky top-0 z-30 border-b border-gold/30 bg-night/95">
      <div className="relative mx-auto flex min-h-14 max-w-7xl flex-wrap items-center justify-between gap-2 px-3 sm:h-14 sm:flex-nowrap sm:gap-3 sm:px-6">
        <a href="/" className="flex min-h-11 items-center gap-2 whitespace-nowrap font-display tracking-wide text-gold">
          <span className="inline-block h-2.5 w-2.5 rounded-[2px] bg-wineHi ring-1 ring-gold/70" />
          <span className="hidden sm:inline">ROBO DEEBO</span>
        </a>
        <nav className="flex w-full flex-nowrap items-center gap-1.5 text-[11px] sm:w-auto sm:gap-3 sm:text-[13px]" aria-label="Main">
          <a href="/" className={NAV_LINK}>Home</a>
          <a href="/threat-engine" className={NAV_LINK}>Threat engine</a>
          <a href="/ecosystem" className={NAV_LINK}>Ecosystem</a>
          <a href="/dashboard" className="inline-flex min-h-11 items-center whitespace-nowrap px-0.5 text-goldHi sm:px-1">Dashboard</a>
          {onSignOut ? (
            <button onClick={onSignOut} className="tap whitespace-nowrap rounded-md border border-gold/25 px-2 py-2 text-dim hover:text-ink sm:px-3">Sign out</button>
          ) : (
            <>
              <a href="/login" className={NAV_LINK}>Log in</a>
              <a href="/signup" className={NAV_LINK}>Sign up</a>
            </>
          )}
        </nav>
      </div>
    </header>
  );
}

export default function Workspace({ convexUrl }: { convexUrl: string | null }) {
  const [tab, setTab] = useState<Tab>("inbox");
  const [state, setState] = useState<WorkspaceState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [lines, setLines] = useState<{ role: "user" | "deebo"; text: string }[]>([
    { role: "deebo", text: "Deebo online. Type 'help' for commands. Nothing touches your mail without your sign-off." },
  ]);
  const [command, setCommand] = useState("");
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(() => Date.now());

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/workspace/state", { cache: "no-store" });
      if (res.status === 401) {
        setState(null);
        setError(null);
        return;
      }
      const data = (await res.json()) as WorkspaceState;
      if (!res.ok) throw new Error((data as unknown as { error?: string }).error ?? `HTTP ${res.status}`);
      setState(data);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
    const id = setInterval(load, 20_000);
    const clock = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      clearInterval(id);
      clearInterval(clock);
    };
  }, [load]);

  const send = async (event: React.FormEvent) => {
    event.preventDefault();
    const value = command.trim();
    if (!value || busy) return;
    setLines((prev) => [...prev, { role: "user", text: value }]);
    setCommand("");
    setBusy(true);
    try {
      const res = await fetch("/api/workspace/command", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ command: value }),
      });
      const data = (await res.json()) as { ok?: boolean; reply?: string; error?: string };
      setLines((prev) => [...prev, { role: "deebo", text: data.reply ?? data.error ?? "No answer." }]);
      if (data.ok) load();
    } catch {
      setLines((prev) => [...prev, { role: "deebo", text: "Terminal offline. Try again." }]);
    } finally {
      setBusy(false);
    }
  };

  const signOut = async () => {
    await fetch("/api/auth/logout", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    setState(null);
    window.location.href = "/";
  };

  // Signed out, the dashboard is the public firewall summary: one audit line and
  // the shared site navigation. No tabs, traffic, probe or account surfaces.
  if (!state) {
    return (
      <div className="min-h-dvh">
        <PublicNav />
        <main className="mx-auto max-w-3xl px-4 py-10 sm:px-6">
          <Dashboard convexUrl={convexUrl} embedded signedIn={false} />
          <p className="mt-6 text-sm text-dim">
            Sign in to see your inbox, traffic and security tools. <a href="/login" className="text-goldHi underline">Log in</a>
          </p>
        </main>
      </div>
    );
  }

  const messages = state?.messages ?? [];
  const active = messages.find((m) => m.id === selected) ?? messages[0];
  const quarantined = messages.filter((m) => m.quarantined);
  const flaggedLinks = messages.flatMap((m) =>
    m.links
      .filter((l) => l.verdict !== "safe" && !isDoctypeUrl(l.original) && !isDoctypeUrl(l.finalUrl))
      .map((l) => ({ ...l, subject: m.subject })),
  );

  return (
    <div className="min-h-dvh">
      <PublicNav onSignOut={signOut} />

      <main className="mx-auto max-w-7xl px-3 py-5 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap rounded-xl border border-gold/30 bg-panel matte-panel p-1" role="tablist" aria-label="Dashboard views">
              {(["inbox", "firewall", "activity", "checks"] as Tab[]).map((t) => (
                <button
                  key={t}
                  role="tab"
                  aria-selected={tab === t}
                  onClick={() => setTab(t)}
                  className={`inline-flex min-h-11 items-center rounded-lg px-3 py-2 text-xs font-semibold capitalize transition sm:text-sm ${tab === t ? "bg-wine text-ink " : "text-dim hover:text-ink"}`}
                >
                  {t === "firewall" ? "Firewall monitor" : t === "activity" ? "Activity log" : t === "checks" ? "Security checks" : "Inbox"}
                </button>
              ))}
            </div>
            {quarantined.length > 0 && (
              <span className="flex items-center gap-1.5 rounded-lg border border-gold/50 bg-wine px-3 py-2 text-xs font-bold text-goldHi">
                <span className="inline-block h-2 w-2 rounded-full bg-goldHi" />
                {quarantined.length} held
              </span>
            )}
          </div>
          <div className="font-mono text-[11px] text-dim">
            {state ? `${state.account.email} · backend ${state.backend}` : "signed out"}
          </div>
        </div>

        {tab === "firewall" && (
          <div className="mt-5">
            <Dashboard convexUrl={convexUrl} embedded signedIn={Boolean(state)} />
          </div>
        )}

        {tab === "checks" && (
          <div className="mt-5">
            <SecurityPanel />
          </div>
        )}

        {tab === "activity" && (
          <section className="mt-5 overflow-hidden rounded-xl border border-gold/30 bg-panel matte-panel">
            <h2 className="px-5 pt-5 text-sm font-semibold uppercase tracking-wider text-dim">Activity log · append only</h2>
            {!state && <p className="px-5 py-6 text-sm text-dim">Sign in to see your activity log. <a className="text-goldHi underline" href="/login">Sign in</a></p>}
            <ul className="mt-3 divide-y divide-gold/15">
              {(state?.activity ?? []).map((a) => (
                <li key={a.id} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-5 py-3 text-sm">
                  <span className="font-mono text-[11px] text-dim">{new Date(a.at).toISOString().replace("T", " ").slice(0, 19)}</span>
                  <span className="rounded bg-night px-1.5 py-0.5 font-mono text-[11px] text-dim">{a.actor}</span>
                  <span className="font-medium">{a.action}</span>
                  <span className="min-w-0 flex-1 text-dim">{a.detail}</span>
                </li>
              ))}
              {state && state.activity.length === 0 && <li className="px-5 py-6 text-sm text-dim">Nothing yet. Connect mail and Deebo will start logging.</li>}
            </ul>
          </section>
        )}

        {tab === "inbox" && (
          <>
            {!state && (
              <section className="mt-5 rounded-xl border border-gold/30 bg-panel matte-panel p-6">
                <h1 className="text-xl font-bold">Your inbox, watched.</h1>
                <p className="mt-1 text-sm text-dim">Sign in to open the console. The firewall monitor stays public.</p>
                {error && <p className="mt-3 text-sm text-danger">{error}</p>}
                <div className="mt-4 flex gap-2">
                  <a href="/signup" className="inline-flex min-h-11 items-center rounded-lg bg-wine px-4 py-2 text-sm font-bold text-ink">Create account</a>
                  <a href="/login" className="inline-flex min-h-11 items-center rounded-lg border border-gold/25 px-4 py-2 text-sm font-semibold">Sign in</a>
                </div>
              </section>
            )}

            {state && (
              <div className="mt-5 grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_380px]">
                <section className="min-w-0 overflow-hidden rounded-xl border border-gold/30 bg-panel matte-panel">
                  <div className="flex flex-wrap items-center justify-between gap-2 px-4 pt-4">
                    <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Inbox</h2>
                    <div className="flex items-center gap-2 text-xs">
                      {state.mail ? (
                        <>
                          <span className="text-dim">{state.mail.email}</span>
                          <button
                            onClick={async () => {
                              await fetch("/api/mail/disconnect", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
                              load();
                            }}
                            className="tap rounded border border-gold/25 px-3 py-2 text-dim hover:text-danger"
                          >
                            Disconnect
                          </button>
                        </>
                      ) : state.gmailReady ? (
                        <a href="/api/mail/connect" className="tap rounded bg-wine px-3 py-2 font-bold text-ink">Connect Gmail</a>
                      ) : (
                        <span className="text-goldHi">Gmail connection is not configured on this deployment</span>
                      )}
                    </div>
                  </div>

                  {/* Narrow view: alerts, link verdicts and approvals only. */}
                  <div className="space-y-3 border-t border-gold/20 p-4 lg:hidden">
                    <p className="text-xs font-semibold uppercase tracking-wider text-dim">Alerts</p>
                    <p className="text-sm">{quarantined.length ? `${quarantined.length} message(s) held at the door.` : "Nothing held. Every message that arrived was verified."}</p>
                    {quarantined.map((m) => (
                      <div key={m.id} className="rounded-lg border border-gold/30 bg-wine/40 p-3">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-sm font-semibold">{m.subject}</span>
                          <Badge quarantined />
                        </div>
                        <p className="mt-1 text-xs font-semibold text-goldHi">{holdReason(m)}</p>
                        <ReleaseControl id={m.id} onReleased={load} />
                      </div>
                    ))}
                    <p className="pt-2 text-xs font-semibold uppercase tracking-wider text-dim">Link verdicts</p>
                    {flaggedLinks.length === 0 && <p className="text-sm text-dim">No flagged links.</p>}
                    {flaggedLinks.slice(0, 5).map((l) => (
                      <div key={l.original + l.subject} className="text-xs">
                        <span className="font-bold text-danger">Not getting in</span> <span className="break-all font-mono text-dim">{l.finalUrl || l.original}</span>
                      </div>
                    ))}
                    <p className="pt-2 text-xs font-semibold uppercase tracking-wider text-dim">Approvals</p>
                    <p className="text-sm text-dim">{quarantined.length ? `${quarantined.length} waiting for sign-off.` : "None waiting."}</p>
                  </div>

                  <div className="hidden lg:block">
                    <ul className="mt-2 max-h-[62vh] divide-y divide-gold/15 overflow-auto">
                      {messages.map((m) => (
                        <li key={m.id}>
                          <button onClick={() => setSelected(m.id)} className={`w-full border-l-2 px-4 py-3 text-left ${m.quarantined ? "border-gold/50 bg-wine/40" : "border-transparent"} ${active?.id === m.id ? "bg-plum/50" : "hover:bg-plum/40"}`}>
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate text-sm font-semibold">{m.fromName || m.fromAddress}</span>
                              <Badge quarantined={m.quarantined} />
                            </div>
                            <div className="mt-0.5 truncate text-sm">{m.subject}</div>
                            <div className="mt-0.5 truncate text-xs text-dim">{m.snippet}</div>
                            {m.quarantined && <div className="mt-0.5 truncate text-xs font-semibold text-goldHi">{holdReason(m)}</div>}
                            <div className="mt-1 flex flex-wrap gap-1">
                              {m.tactics.slice(0, 3).map((t) => (
                                <span key={t.id} className="rounded border border-gold/40 bg-wine/40 px-1.5 py-0.5 text-[10px] text-goldHi">{t.label}</span>
                              ))}
                            </div>
                          </button>
                        </li>
                      ))}
                      {messages.length === 0 && <li className="px-4 py-8 text-center text-sm text-dim">No mail scanned yet. Connect Gmail and Deebo reads it before it renders.</li>}
                    </ul>
                  </div>

                  {active && (
                    <div className="hidden border-t border-gold/20 p-4 lg:block">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="min-w-0 truncate text-sm font-bold">{active.subject}</h3>
                        <Badge quarantined={active.quarantined} />
                      </div>
                      <p className="mt-1 text-xs text-dim">
                        {active.fromName} &lt;{active.fromAddress}&gt; · SPF {active.sender?.spf} · DKIM {active.sender?.dkim} · DMARC {active.sender?.dmarc}
                      </p>
                      <p className="mt-2 text-sm text-ink/80">{active.snippet}</p>
                      <div className="mt-3">
                        <p className="text-[11px] font-semibold uppercase tracking-wider text-dim">Links</p>
                        <div className="mt-1"><LinkVerdicts links={active.links ?? []} /></div>
                      </div>
                      {active.reasons.length > 0 && (
                        <div className="mt-3">
                          <p className="text-[11px] font-semibold uppercase tracking-wider text-dim">Why</p>
                          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs text-dim">
                            {active.reasons.slice(0, 6).map((r) => <li key={r}>{r}</li>)}
                          </ul>
                        </div>
                      )}
                      {active.quarantined && (
                        <div className="mt-3 rounded-lg border border-gold/40 bg-plum p-2">
                          <p className="text-xs text-goldHi">Held, not delivered. <span className="font-semibold">{holdReason(active)}</span></p>
                          <ReleaseControl id={active.id} onReleased={load} />
                        </div>
                      )}
                    </div>
                  )}
                </section>

                <CopilotPanel className="hidden lg:block" />
              </div>
            )}
          </>
        )}
      </main>
    </div>
  );
}
