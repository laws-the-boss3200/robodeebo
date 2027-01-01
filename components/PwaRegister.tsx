"use client";

import { useEffect } from "react";

interface BeforeInstallPromptEvent extends Event {
  prompt(): Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}

declare global {
  interface Window {
    __deeboInstallPrompt?: BeforeInstallPromptEvent | null;
  }
}

/** Registers the offline-shell service worker and captures the install prompt for the Install button. */
export default function PwaRegister() {
  useEffect(() => {
    if (typeof window === "undefined") return;
    if ("serviceWorker" in navigator) {
      const register = () => {
        navigator.serviceWorker.register("/sw.js").catch(() => undefined);
      };
      if (document.readyState === "complete") register();
      else window.addEventListener("load", register, { once: true });
    }
    window.__deeboInstallPrompt = null;
    const onPrompt = (event: Event) => {
      event.preventDefault();
      window.__deeboInstallPrompt = event as BeforeInstallPromptEvent;
      window.dispatchEvent(new CustomEvent("deebo-install-ready"));
    };
    const onInstalled = () => {
      window.__deeboInstallPrompt = null;
    };
    window.addEventListener("beforeinstallprompt", onPrompt);
    window.addEventListener("appinstalled", onInstalled);
    return () => {
      window.removeEventListener("beforeinstallprompt", onPrompt);
      window.removeEventListener("appinstalled", onInstalled);
    };
  }, []);
  return null;
}
