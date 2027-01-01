"use client";

import { useCallback, useEffect, useState } from "react";

interface BeforeInstallPromptEvent extends Event {
  prompt(): Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}

function urlBase64ToUint8Array(base64String: string): Uint8Array {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function isIosDevice(): boolean {
  if (typeof navigator === "undefined") return false;
  const ua = navigator.userAgent || "";
  return /iPhone|iPad|iPod/i.test(ua) || (ua.includes("Macintosh") && (navigator as Navigator & { maxTouchPoints?: number }).maxTouchPoints! > 1);
}

function isStandalone(): boolean {
  if (typeof window === "undefined") return false;
  return window.matchMedia("(display-mode: standalone)").matches || Boolean((navigator as Navigator & { standalone?: boolean }).standalone);
}

export default function InstallApp() {
  const [ios, setIos] = useState(false);
  const [standalone, setStandalone] = useState(false);
  const [installReady, setInstallReady] = useState(false);
  const [signedIn, setSignedIn] = useState(false);
  const [push, setPush] = useState<{ configured: boolean; publicKey: string | null } | null>(null);
  const [pushOn, setPushOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setIos(isIosDevice());
    setStandalone(isStandalone());
    const syncPrompt = () => setInstallReady(Boolean(window.__deeboInstallPrompt));
    syncPrompt();
    window.addEventListener("deebo-install-ready", syncPrompt);

    fetch("/api/auth/session", { cache: "no-store" })
      .then((r) => setSignedIn(r.ok))
      .catch(() => undefined);
    fetch("/api/push/key", { cache: "no-store" })
      .then((r) => r.json())
      .then((d: { configured?: boolean; publicKey?: string | null }) => setPush({ configured: d.configured === true, publicKey: d.publicKey ?? null }))
      .catch(() => setPush({ configured: false, publicKey: null }));

    if ("serviceWorker" in navigator && "PushManager" in window) {
      navigator.serviceWorker.ready
        .then((reg) => reg.pushManager.getSubscription())
        .then((sub) => setPushOn(Boolean(sub)))
        .catch(() => undefined);
    }
    return () => window.removeEventListener("deebo-install-ready", syncPrompt);
  }, []);

  const install = async () => {
    const promptEvent = window.__deeboInstallPrompt as BeforeInstallPromptEvent | null | undefined;
    if (!promptEvent) return;
    try {
      await promptEvent.prompt();
      await promptEvent.userChoice;
    } catch {
      /* the browser declined to show the prompt */
    }
    window.__deeboInstallPrompt = null;
    setInstallReady(false);
  };

  const enablePush = useCallback(async () => {
    setError(null);
    setMessage(null);
    if (!push?.configured || !push.publicKey) {
      setError("Push alerts aren't configured yet.");
      return;
    }
    if (ios && !standalone) {
      setError("On iPhone and iPad, add Robo Deebo to the Home Screen first, then turn alerts on from the installed app (iOS 16.4 or newer).");
      return;
    }
    if (typeof Notification === "undefined" || !("serviceWorker" in navigator) || !("PushManager" in window)) {
      setError("This browser does not support push alerts. Use Chrome, Edge, Firefox or an installed iPhone app on iOS 16.4+.");
      return;
    }
    setBusy(true);
    try {
      const permission = await Notification.requestPermission();
      if (permission !== "granted") {
        setError("Notifications were blocked. Allow notifications for this site in your browser settings, then try again.");
        return;
      }
      const reg = await navigator.serviceWorker.ready;
      let sub = await reg.pushManager.getSubscription();
      if (!sub) {
        sub = await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: urlBase64ToUint8Array(push.publicKey) as unknown as BufferSource,
        });
      }
      const json = sub.toJSON();
      const res = await fetch("/api/push/subscribe", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ endpoint: json.endpoint, keys: { p256dh: json.keys?.p256dh, auth: json.keys?.auth } }),
      });
      const body = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok || !body.ok) {
        setError(body.error ?? "Alerts could not be switched on.");
        return;
      }
      setPushOn(true);
      setMessage("Alerts are on for this device. You'll get a notification for new breaches, dangerous email and blocked sites.");
    } catch {
      setError("Alerts could not be switched on. Check notification permission and try again.");
    } finally {
      setBusy(false);
    }
  }, [push, ios, standalone]);

  const disablePush = useCallback(async () => {
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      if ("serviceWorker" in navigator) {
        const reg = await navigator.serviceWorker.ready;
        const sub = await reg.pushManager.getSubscription();
        if (sub) {
          await fetch("/api/push/unsubscribe", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ endpoint: sub.endpoint }),
          }).catch(() => undefined);
          await sub.unsubscribe().catch(() => undefined);
        }
      }
      setPushOn(false);
      setMessage("Alerts are off for this device.");
    } finally {
      setBusy(false);
    }
  }, []);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold sm:text-2xl">Install the phone app</h1>
        <p className="mt-1 text-sm text-dim">
          Robo Deebo is an installable app (PWA). Add it to your home screen for a full-screen app with an offline shell and
          alerts on your phone.
        </p>
      </div>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Install the app">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Install on this device</h2>
        {standalone ? (
          <p className="mt-2 text-sm text-safe">Robo Deebo is already installed and running as an app.</p>
        ) : installReady ? (
          <button onClick={install} className="tap mt-3 rounded-lg bg-wine px-4 text-sm font-bold text-ink">
            Install Robo Deebo
          </button>
        ) : (
          <p className="mt-2 text-sm text-dim">
            {ios
              ? "On iPhone and iPad, open this page in Safari, tap Share, then Add to Home Screen."
              : "Use your browser's install option: look for Install app or Add to Home Screen in the browser menu."}
          </p>
        )}

        <div className="mt-4 rounded-lg border border-gold/20 bg-night/60 p-3" data-testid="ios-instructions">
          <h3 className="text-sm font-semibold">iPhone and iPad: Add to Home Screen</h3>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm text-dim">
            <li>Open www.robodeebo.online in Safari.</li>
            <li>Tap the Share button (the square with an arrow).</li>
            <li>Scroll and tap Add to Home Screen, then Add.</li>
            <li>Open Robo Deebo from the Home Screen. Push alerts need iOS 16.4 or newer and work only in the installed app.</li>
            <li>On the installed app, come back to this page and tap Turn on alerts.</li>
          </ol>
        </div>
      </section>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Phone alerts">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Push alerts on this device</h2>
        <p className="mt-1 text-sm text-dim">Alerts fire on new breaches, dangerous Gmail findings and blocked threats.</p>

        {push && !push.configured && (
          <div className="mt-3 rounded-lg border border-gold/50 bg-plum p-3" data-testid="push-not-configured">
            <p className="text-sm font-bold text-goldHi">Push alerts aren&apos;t configured yet</p>
            <p className="mt-1 text-sm">
              The server has no Web Push (VAPID) keys, so no alerts can be sent. The owner needs to add{" "}
              <code className="font-mono text-xs">VAPID_PUBLIC_KEY</code> and <code className="font-mono text-xs">VAPID_PRIVATE_KEY</code>.
            </p>
          </div>
        )}

        {push?.configured && (
          <div className="mt-3 space-y-3">
            {!signedIn && <p className="text-sm text-goldHi">Sign in to turn on alerts for your account. <a href="/login" className="underline">Log in</a></p>}
            <div className="flex flex-wrap gap-2">
              {pushOn ? (
                <button onClick={disablePush} disabled={busy} className="tap rounded-lg border border-gold/30 px-4 text-sm font-semibold disabled:opacity-50">
                  {busy ? "Working…" : "Turn off alerts"}
                </button>
              ) : (
                <button onClick={enablePush} disabled={busy || !signedIn} className="tap rounded-lg bg-wine px-4 text-sm font-bold text-ink disabled:opacity-50">
                  {busy ? "Working…" : "Turn on alerts"}
                </button>
              )}
              <span className="inline-flex items-center text-xs text-dim">{pushOn ? "Alerts are on." : "Alerts are off."}</span>
            </div>
          </div>
        )}

        {message && <p role="status" className="mt-3 text-sm text-safe">{message}</p>}
        {error && (
          <p role="alert" className="mt-3 rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
            {error}
          </p>
        )}
      </section>

      <section className="rounded-xl border border-gold/30 bg-panel matte-panel p-5" aria-label="Install the browser extension">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-dim">Also on your computer</h2>
        <p className="mt-2 text-sm text-dim">
          Install the browser extension for link badges, warnings before dangerous sites, and history that syncs with this dashboard.
        </p>
        <a href="/extension" className="tap mt-3 rounded-lg border border-gold/30 px-4 text-sm font-semibold">Get the extension</a>
      </section>
    </div>
  );
}
