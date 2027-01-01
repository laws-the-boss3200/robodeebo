"use client";

import { useState } from "react";
import { sha256FileHex, validateFileForScan } from "@/lib/security/file-scan";

interface HashResult {
  status: "malicious" | "clean" | "unseen" | "not_configured" | "error";
  malicious: number;
  total: number;
  detail: string;
  checkedAt: number;
  hash: string;
}

const STATUS_LABEL: Record<HashResult["status"], string> = {
  malicious: "Flagged",
  clean: "Clean",
  unseen: "Unknown hash",
  not_configured: "Not configured",
  error: "Not checked",
};

const STATUS_TONE: Record<HashResult["status"], string> = {
  malicious: "border-danger/50 bg-danger/10 text-danger",
  clean: "border-safe/40 bg-safe/10 text-safe",
  unseen: "border-gold/50 bg-plum text-goldHi",
  not_configured: "border-gold/50 bg-plum text-goldHi",
  error: "border-gold/40 bg-panel text-dim",
};

export default function FileScanner() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [signedOut, setSignedOut] = useState(false);
  const [result, setResult] = useState<HashResult | null>(null);
  const [configured, setConfigured] = useState<boolean | null>(null);
  const [file, setFile] = useState<{ name: string; size: number; hash: string } | null>(null);

  const onFile = async (picked: File) => {
    setError(null);
    setSignedOut(false);
    setResult(null);
    setConfigured(null);
    setFile(null);
    const valid = validateFileForScan({ name: picked.name, size: picked.size, type: picked.type });
    if (!valid.ok) {
      setError(valid.error);
      return;
    }
    setBusy(true);
    try {
      // Hashing runs here in the browser. The file contents never leave this device.
      const hash = await sha256FileHex(await picked.arrayBuffer());
      setFile({ name: picked.name, size: picked.size, hash });
      const res = await fetch("/api/security/file-hash", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ sha256: hash }),
      });
      if (res.status === 401) {
        setSignedOut(true);
        return;
      }
      const body = (await res.json()) as { ok?: boolean; configured?: boolean; result?: HashResult; error?: string };
      if (!res.ok || !body.ok || !body.result) {
        setError(body.error ?? "The file hash could not be checked right now.");
        return;
      }
      setConfigured(body.configured !== false);
      setResult({ ...body.result, hash });
    } catch {
      setError("The file could not be read or checked. Try again.");
    } finally {
      setBusy(false);
    }
  };

  const notConfigured = configured === false || result?.status === "not_configured";

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold sm:text-2xl">File scanner</h1>
        <p className="mt-1 text-sm text-dim">
          Hash a file on your device and check that hash against VirusTotal. The file itself is never uploaded, stored or sent.
        </p>
      </div>

      {signedOut && (
        <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5">
          <p className="text-sm">Sign in to check a file hash and save it to your security history.</p>
          <a href="/login" className="tap mt-3 rounded-lg bg-wine px-4 text-sm font-bold text-ink">Log in</a>
        </section>
      )}

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Choose a file">
        <label className="tap inline-flex cursor-pointer rounded-lg border border-gold/30 px-4 text-sm font-semibold">
          {busy ? "Hashing…" : "Choose a file"}
          <input
            type="file"
            className="hidden"
            aria-label="File to hash"
            disabled={busy}
            onChange={(e) => {
              const picked = e.target.files?.[0];
              if (picked) void onFile(picked);
              e.currentTarget.value = "";
            }}
          />
        </label>
        <p className="mt-2 text-xs text-dim">
          Documents, archives, images, scripts and programs, up to 25 MB. The SHA-256 hash is computed in your browser with Web Crypto.
        </p>

        {error && (
          <p role="alert" className="mt-4 rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
            {error}
          </p>
        )}

        {file && (
          <div className="mt-4 rounded-lg border border-gold/20 bg-night/60 p-3">
            <p className="truncate text-sm font-semibold">{file.name}</p>
            <p className="mt-1 break-all font-mono text-[11px] text-dim">SHA-256 {file.hash}</p>
          </div>
        )}
      </section>

      {notConfigured && (
        <section className="rounded-xl border border-gold/50 bg-plum p-4" data-testid="vt-not-configured" aria-label="File hash lookup not configured">
          <h2 className="text-sm font-bold text-goldHi">File hash scanning isn&apos;t configured yet</h2>
          <p className="mt-1 text-sm">
            The server has no VirusTotal API key, so no hash can be looked up. Nothing is marked clean without a real check.
            The owner needs to add <code className="font-mono text-xs">VIRUSTOTAL_API_KEY</code>.
          </p>
        </section>
      )}

      {result && !notConfigured && (
        <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="File hash result" data-testid="file-result">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-md border px-2.5 py-1 text-sm font-bold ${STATUS_TONE[result.status]}`}>{STATUS_LABEL[result.status]}</span>
            <span className="text-xs text-dim">VirusTotal file hash lookup</span>
          </div>
          <p className="mt-2 text-sm">{result.detail}</p>
          {result.status === "malicious" && (
            <p className="mt-2 text-sm font-semibold text-danger">Do not open this file unless you are certain what it is.</p>
          )}
        </section>
      )}

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="How the file scan works">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">How this works</h2>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-dim">
          <li>Your browser checks the file size and type, then computes a SHA-256 hash with Web Crypto.</li>
          <li>Only the 64-character hash is sent to Robo Deebo and looked up in VirusTotal.</li>
          <li>The file contents never leave your device, so a private document stays private.</li>
          <li>An unknown hash means VirusTotal has never seen it; that is not the same as clean.</li>
        </ul>
      </section>
    </div>
  );
}
