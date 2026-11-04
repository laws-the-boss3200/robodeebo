"use client";

import { useCallback, useEffect, useState } from "react";

type Verdict = "safe" | "flagged" | "unchecked";

interface BreachReport {
  email: string;
  checkedAt: number;
  verdict: Verdict;
  breaches: { name: string; date: string; domain?: string }[];
  reason: string;
}

interface ScamResult {
  verdict: "safe" | "flagged";
  reason: string;
  signals: { id: string; label: string }[];
}

interface ScanResult {
  name: string;
  hash: string;
  verdict: "safe" | "flagged";
  reason: string;
  quarantined: boolean;
  checks: { id: string; label: string; state: "pass" | "fail" | "skipped"; detail: string }[];
}

const CHIP: Record<Verdict, string> = {
  safe: "border-safe/40 bg-safe/10 text-safe",
  flagged: "border-gold/60 bg-wine text-goldHi",
  unchecked: "border-gold/40 bg-plum text-goldHi",
};

const LABEL: Record<Verdict, string> = {
  safe: "Cleared at the door",
  flagged: "Not getting in",
  unchecked: "Not checked",
};

function Chip({ verdict }: { verdict: Verdict }) {
  return <span className={`whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-bold ${CHIP[verdict]}`}>{LABEL[verdict]}</span>;
}

export default function SecurityPanel({ className = "" }: { className?: string }) {
  const [report, setReport] = useState<BreachReport | null>(null);
  const [text, setText] = useState("");
  const [scam, setScam] = useState<ScamResult | null>(null);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/security/breach", { cache: "no-store" });
      if (res.status === 401) return;
      const data = (await res.json()) as { ok?: boolean; report?: BreachReport | null; error?: string };
      if (!res.ok || !data.ok) {
        setError(data.error ?? `HTTP ${res.status}`);
        return;
      }
      setReport(data.report ?? null);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const checkBreaches = async () => {
    setBusy("breach");
    try {
      const res = await fetch("/api/security/breach", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
      const data = (await res.json()) as { ok?: boolean; report?: BreachReport; error?: string };
      if (!res.ok || !data.ok) setError(data.error ?? "The check did not run.");
      else {
        setReport(data.report ?? null);
        setError(null);
      }
    } catch {
      setError("The check did not run.");
    } finally {
      setBusy(null);
    }
  };

  const checkMessage = async () => {
    if (text.trim().length < 3) return;
    setBusy("scam");
    try {
      const res = await fetch("/api/security/scam", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ text }) });
      const data = (await res.json()) as ScamResult & { ok?: boolean; error?: string };
      if (!res.ok || !data.ok) setError(data.error ?? "The check did not run.");
      else {
        setScam(data);
        setError(null);
      }
    } catch {
      setError("The check did not run.");
    } finally {
      setBusy(null);
    }
  };

  const checkFile = async (file: File) => {
    setBusy("file");
    try {
      const content = await file.text().catch(() => "");
      const res = await fetch("/api/security/attachment", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: file.name, size: file.size, mime: file.type, text: content.slice(0, 60_000) }),
      });
      const data = (await res.json()) as { ok?: boolean; scan?: ScanResult; error?: string };
      if (!res.ok || !data.ok) setError(data.error ?? "The scan did not run.");
      else {
        setScan(data.scan ?? null);
        setError(null);
      }
    } catch {
      setError("The scan did not run.");
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className={`grid gap-4 lg:grid-cols-2 ${className}`}>
      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-4" aria-label="Breach monitoring">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Breach monitoring</h2>
          <Chip verdict={report?.verdict ?? "unchecked"} />
        </div>
        {report ? (
          <>
            <p className="mt-2 text-sm">{report.reason}</p>
            <p className="mt-1 text-[11px] text-dim">
              {report.email} · checked {new Date(report.checkedAt).toISOString().replace("T", " ").slice(0, 16)} UTC
            </p>
            {report.breaches.length > 0 && (
              <ul className="mt-3 divide-y divide-gold/15 rounded-lg border border-gold/20">
                {report.breaches.map((b) => (
                  <li key={`${b.name}-${b.date}`} className="flex items-baseline justify-between gap-3 px-3 py-2 text-sm">
                    <span className="min-w-0 truncate">{b.name}</span>
                    <span className="whitespace-nowrap font-mono text-[11px] text-dim">{b.date}</span>
                  </li>
                ))}
              </ul>
            )}
          </>
        ) : (
          <p className="mt-2 text-sm text-dim">No breach check has run for this account yet.</p>
        )}
        <button onClick={checkBreaches} disabled={busy !== null} className="tap mt-3 rounded-lg border border-gold/25 px-3 py-2 text-xs font-semibold disabled:opacity-50">
          {busy === "breach" ? "Checking…" : "Check now"}
        </button>
      </section>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-4" aria-label="Scam message check">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Scam message check</h2>
          {scam && <Chip verdict={scam.verdict} />}
        </div>
        <label htmlFor="scam-text" className="mt-2 block text-xs text-dim">
          Paste a message, text or DM. It is checked here and not stored.
        </label>
        <textarea
          id="scam-text"
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={5}
          maxLength={5000}
          className="mt-1 w-full rounded-lg border border-gold/25 bg-night p-2 text-sm outline-none focus:border-gold"
          placeholder="Paste the suspicious message…"
        />
        <div className="mt-2 flex items-center gap-2">
          <button onClick={checkMessage} disabled={busy !== null || text.trim().length < 3} className="tap rounded-lg bg-wine px-3 py-2 text-xs font-bold text-ink disabled:opacity-50">
            {busy === "scam" ? "Checking…" : "Check message"}
          </button>
          <span className="text-[11px] text-dim">{text.length}/5000</span>
        </div>
        {scam && (
          <div className="mt-3">
            <p className="text-sm">{scam.reason}</p>
            {scam.signals.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1">
                {scam.signals.map((s) => (
                  <span key={s.id} className="rounded border border-gold/25 px-1.5 py-0.5 text-[10px] text-dim">{s.label}</span>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-4 lg:col-span-2" aria-label="Attachment scanning">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Attachment scan</h2>
          {scan && <Chip verdict={scan.verdict} />}
        </div>
        <p className="mt-1 text-xs text-dim">
          Checked by name and type, hashed, and looked up in a malware database. The file is never run.
        </p>
        <label className="tap mt-2 inline-block cursor-pointer rounded-lg border border-gold/25 px-3 py-2 text-xs font-semibold">
          Choose a file
          <input
            type="file"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) checkFile(file);
              e.currentTarget.value = "";
            }}
          />
        </label>
        {scan && (
          <div className="mt-3">
            <p className="text-sm">{scan.reason}</p>
            <p className="mt-1 break-all font-mono text-[10px] text-dim">sha256 {scan.hash}</p>
            {scan.quarantined && <p className="mt-1 text-xs font-semibold text-danger">Quarantined. Do not open it.</p>}
            <ul className="mt-2 space-y-1 text-xs">
              {scan.checks.map((c) => (
                <li key={c.id} className="flex flex-wrap items-baseline gap-2">
                  <span className={`font-mono text-[10px] ${c.state === "fail" ? "text-danger" : c.state === "skipped" ? "text-goldHi" : "text-safe"}`}>{c.state}</span>
                  <span className="font-medium">{c.label}</span>
                  <span className="min-w-0 flex-1 text-dim">{c.detail}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {error && <p className="mt-2 text-xs text-danger">{error}</p>}
      </section>
    </div>
  );
}
