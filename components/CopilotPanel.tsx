"use client";

import { useCallback, useEffect, useRef, useState } from "react";

interface Approval {
  id: string;
  tool: string;
  preview: { action: string; willTouch: string; details: string[] };
  expiresAt: number;
}

interface FileRow {
  id: string;
  name: string;
  danger: "clean" | "caution" | "dangerous";
  reasons: string[];
}

interface PanelState {
  approvals: Approval[];
  files: FileRow[];
  forms: { id: string; name: string; fields: number }[];
  profile: { fullName?: string; email?: string; phone?: string };
  reminders: { id: string; title: string; at: string; holdUntil?: string }[];
  tasks: number;
}

type Line = { role: "user" | "deebo"; text: string };

interface SpeechAlternative {
  transcript: string;
}
interface RecognitionEvent {
  results: { [index: number]: { [index: number]: SpeechAlternative } };
}
interface Recognition {
  lang: string;
  interimResults: boolean;
  continuous: boolean;
  onresult: (event: RecognitionEvent) => void;
  onend: () => void;
  onerror: () => void;
  start: () => void;
  stop: () => void;
}

export default function CopilotPanel({ className = "" }: { className?: string }) {
  const [lines, setLines] = useState<Line[]>([{ role: "deebo", text: "Copilot ready. Type or press the mic. Anything that changes, sends, files or submits stops for your yes." }]);
  const [command, setCommand] = useState("");
  const [transcript, setTranscript] = useState<string | null>(null);
  const [listening, setListening] = useState(false);
  const [speakReplies, setSpeakReplies] = useState(false);
  const [busy, setBusy] = useState(false);
  const [state, setState] = useState<PanelState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const recognition = useRef<Recognition | null>(null);

  const say = useCallback(
    (text: string) => {
      setLines((prev) => [...prev, { role: "deebo" as const, text }].slice(-80));
      const synth = typeof window !== "undefined" ? window.speechSynthesis : undefined;
      if (speakReplies && synth) {
        synth.cancel();
        synth.speak(new SpeechSynthesisUtterance(text.slice(0, 400)));
      }
    },
    [speakReplies],
  );

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/copilot", { cache: "no-store" });
      if (res.status === 401) return;
      const data = (await res.json()) as PanelState & { ok?: boolean; error?: string };
      if (!res.ok || !data.ok) {
        setError(data.error ?? `HTTP ${res.status}`);
        return;
      }
      setState(data);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const post = async (body: Record<string, unknown>) => {
    setBusy(true);
    try {
      const res = await fetch("/api/copilot", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      const data = (await res.json()) as { ok?: boolean; reply?: string; error?: string } & Partial<PanelState>;
      if (!res.ok || !data.ok) {
        say(data.error ?? "That did not work.");
        return;
      }
      if (data.reply) say(data.reply);
      if (data.approvals) setState((prev) => ({ ...(prev ?? { files: [], forms: [], approvals: [], profile: {}, reminders: [], tasks: 0 }), ...(data as PanelState) }));
      else load();
    } catch {
      say("The copilot is unreachable right now. Nothing was changed.");
    } finally {
      setBusy(false);
    }
  };

  const send = async (text: string) => {
    const value = text.trim();
    if (!value || busy) return;
    setLines((prev) => [...prev, { role: "user" as const, text: value }].slice(-80));
    setCommand("");
    setTranscript(null);
    await post({ op: "command", text: value });
  };

  const listen = () => {
    if (listening) {
      recognition.current?.stop();
      setListening(false);
      return;
    }
    const w = window as unknown as { SpeechRecognition?: new () => Recognition; webkitSpeechRecognition?: new () => Recognition };
    const Ctor = w.SpeechRecognition ?? w.webkitSpeechRecognition;
    if (!Ctor) {
      say("This browser has no speech recognition. Voice needs Chrome, Edge or Safari; you can still type.");
      return;
    }
    const rec = new Ctor();
    rec.lang = "en-US";
    rec.interimResults = false;
    rec.continuous = false;
    rec.onresult = (event) => {
      const spoken = event.results[0]?.[0]?.transcript ?? "";
      setTranscript(spoken);
    };
    rec.onend = () => setListening(false);
    rec.onerror = () => {
      setListening(false);
      say("I could not hear that. Nothing was sent.");
    };
    recognition.current = rec;
    setListening(true);
    rec.start();
  };

  const upload = async (file: File) => {
    const text = await file.text().catch(() => "");
    await post({ op: "upload", file: { name: file.name, size: file.size, mime: file.type, text: text.slice(0, 60_000) } });
  };

  return (
    <section className={`min-w-0 rounded-xl border border-gold/30 bg-panel matte-panel ${className}`} aria-label="Copilot terminal">
      <div className="flex items-center justify-between gap-2 px-4 pt-4">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Copilot terminal</h2>
        <label className="flex items-center gap-1 text-[11px] text-dim">
          <input type="checkbox" checked={speakReplies} onChange={(e) => setSpeakReplies(e.target.checked)} /> speak replies
        </label>
      </div>

      <div className="mt-2 h-[42vh] overflow-auto px-4 font-mono text-xs">
        {lines.map((line, i) => (
          <div key={i} className="whitespace-pre-wrap py-1">
            <span className={line.role === "user" ? "text-goldHi" : "text-safe"}>{line.role === "user" ? "› " : "deebo › "}</span>
            <span className="text-ink/90">{line.text}</span>
          </div>
        ))}
        {busy && <p className="py-1 text-dim">working…</p>}
        {listening && (
          <p className="flex items-center gap-2 py-1 text-goldHi" role="status">
            <span className="inline-block h-2 w-2 animate-pulse rounded-full bg-wine" /> listening — speak your request
          </p>
        )}
      </div>

      {transcript !== null && (
        <div className="mx-3 mb-2 rounded-lg border border-gold/40 bg-wine/40 p-2">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-goldHi">Transcript · review before acting</p>
          <p className="mt-1 text-sm">{transcript || "(nothing heard)"}</p>
          <div className="mt-2 flex gap-2">
            <button onClick={() => send(transcript)} disabled={!transcript.trim() || busy} className="tap rounded bg-wine px-3 py-2 text-xs font-bold text-ink disabled:opacity-50">Send</button>
            <button onClick={() => setTranscript(null)} className="tap rounded border border-gold/25 px-3 py-2 text-xs text-dim">Cancel</button>
          </div>
        </div>
      )}

      {state && state.approvals.length > 0 && (
        <div className="mx-3 mb-2 space-y-2">
          {state.approvals.map((a) => (
            <div key={a.id} className="rounded-lg border border-gold/40 bg-plum p-2">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-goldHi">Approval needed · {a.tool}</p>
              <p className="mt-1 text-sm font-semibold">{a.preview.action}</p>
              <p className="text-xs text-dim">Will touch: {a.preview.willTouch}</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] text-dim">
                {a.preview.details.slice(0, 6).map((d) => <li key={d}>{d}</li>)}
              </ul>
              <div className="mt-2 flex gap-2">
                <button onClick={() => post({ op: "decide", approvalId: a.id, decision: "approve" })} disabled={busy} className="rounded border border-gold/50 bg-plum px-3 py-2 text-xs font-bold text-ink">Approve</button>
                <button onClick={() => post({ op: "decide", approvalId: a.id, decision: "deny" })} disabled={busy} className="tap rounded border border-gold/25 px-3 py-2 text-xs text-dim">Deny</button>
              </div>
            </div>
          ))}
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          send(command);
        }}
        className="flex items-center gap-2 border-t border-gold/20 p-3"
      >
        <button type="button" onClick={listen} aria-pressed={listening} aria-label="Speak a request" className={`tap rounded-lg border px-2.5 py-2 text-sm ${listening ? "border-gold text-goldHi" : "border-gold/25 text-dim"}`}>
          {listening ? "■" : "🎙"}
        </button>
        <label htmlFor="copilot-input" className="sr-only">Copilot request</label>
        <input
          id="copilot-input"
          value={command}
          onChange={(e) => setCommand(e.target.value)}
          placeholder="help"
          spellCheck={false}
          className="min-w-0 flex-1 rounded-lg border border-gold/25 bg-night px-3 py-2 font-mono text-xs outline-none focus:border-gold"
        />
        <button type="submit" disabled={busy || !command.trim()} className="tap rounded-lg bg-wine px-3 py-2 text-xs font-bold text-ink disabled:opacity-50">Run</button>
      </form>

      <div className="flex flex-wrap items-center gap-2 px-3 pb-3 text-[11px] text-dim">
        <label className="tap cursor-pointer rounded border border-gold/25 px-2 py-1">
          Upload file to test
          <input
            type="file"
            className="hidden"
            accept=".txt,.md,.csv,.tsv,.json,.log"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) upload(file);
              e.currentTarget.value = "";
            }}
          />
        </label>
        {state?.files.slice(-3).map((f) => (
          <span key={f.id} className={f.danger === "clean" ? "text-safe" : "text-danger"}>{f.name}: {f.danger}</span>
        ))}
        {error && <span className="text-danger">{error}</span>}
      </div>
    </section>
  );
}
