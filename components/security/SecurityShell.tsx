"use client";

import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";

const TABS = [
  { href: "/security", label: "Overview" },
  { href: "/security/breach", label: "Breach alerts" },
  { href: "/security/password", label: "Password" },
  { href: "/security/qr", label: "QR scan" },
  { href: "/security/file", label: "File scan" },
  { href: "/security/website", label: "Website" },
  { href: "/security/install", label: "Phone app" },
];

export default function SecurityShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [signedIn, setSignedIn] = useState<boolean | null>(null);

  useEffect(() => {
    let alive = true;
    fetch("/api/auth/session", { cache: "no-store" })
      .then((r) => (alive ? setSignedIn(r.ok) : undefined))
      .catch(() => (alive ? setSignedIn(false) : undefined));
    return () => {
      alive = false;
    };
  }, []);

  const signOut = async () => {
    await fetch("/api/auth/logout", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }).catch(() => undefined);
    window.location.href = "/login";
  };

  return (
    <div className="min-h-dvh">
      <header className="sticky top-0 z-30 border-b border-gold/30 bg-night/95 backdrop-blur">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-2 px-3 py-2 sm:px-6">
          <a href="/" className="flex min-h-11 items-center gap-2 whitespace-nowrap font-display tracking-wide text-gold">
            <span className="inline-block h-2.5 w-2.5 rounded-[2px] bg-wineHi ring-1 ring-gold/70" />
            ROBO DEEBO
          </a>
          <nav className="flex items-center gap-1 text-xs sm:gap-3 sm:text-sm" aria-label="Account">
            <a href="/dashboard" className="inline-flex min-h-11 items-center px-2 text-dim hover:text-ink">Inbox &amp; firewall</a>
            <a href="/extension" className="hidden min-h-11 items-center px-2 text-dim hover:text-ink sm:inline-flex">Extension</a>
            {signedIn ? (
              <button onClick={signOut} className="tap rounded-md border border-gold/25 px-3 py-2 text-dim hover:text-ink">Sign out</button>
            ) : (
              <a href="/login" className="inline-flex min-h-11 items-center px-2 text-goldHi">Log in</a>
            )}
          </nav>
        </div>
        <nav className="mx-auto max-w-5xl overflow-x-auto px-3 sm:px-6" aria-label="Security tools">
          <div className="flex w-max gap-1 pb-2">
            {TABS.map((tab) => {
              const active = pathname === tab.href;
              return (
                <a
                  key={tab.href}
                  href={tab.href}
                  aria-current={active ? "page" : undefined}
                  className={`inline-flex min-h-11 items-center whitespace-nowrap rounded-lg px-3 py-2 text-xs font-semibold sm:text-sm ${
                    active ? "bg-wine text-ink" : "text-dim hover:bg-plum/50 hover:text-ink"
                  }`}
                >
                  {tab.label}
                </a>
              );
            })}
          </div>
        </nav>
      </header>
      <main className="mx-auto max-w-5xl px-3 py-5 sm:px-6 sm:py-8">{children}</main>
    </div>
  );
}
