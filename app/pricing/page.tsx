import type { Metadata } from "next";
import { cookies } from "next/headers";
import BuyPro from "@/components/BuyPro";
import { SITE_URL } from "@/lib/site";
import { paypalConfigured, PRO_DAYS, PRO_PRICE_USD } from "@/lib/paypal";
import { AUTH_COOKIES, authenticate } from "@/lib/workspace/auth";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Inbox guard Pro · Robo Deebo",
  description: "Robo Deebo Inbox guard Pro: more mailboxes, longer history and API access.",
  alternates: { canonical: "/pricing" },
  openGraph: { url: `${SITE_URL}/pricing`, title: "Inbox guard Pro · Robo Deebo" },
};

const INCLUDES = [
  "3 mailboxes watched",
  "90 days of message history",
  "10,000 API calls a month",
  "Brand monitoring watchlist",
  "Priority release queue",
];

function formatDay(ts: number): string {
  return new Date(ts).toLocaleDateString("en-US", { dateStyle: "medium", timeZone: "UTC" });
}

export default async function PricingPage({ searchParams }: { searchParams: Promise<{ canceled?: string }> }) {
  const { canceled } = await searchParams;
  const jar = await cookies();
  const session = await authenticate(
    { store: getStore() },
    jar.get(AUTH_COOKIES.session)?.value,
    jar.get(AUTH_COOKIES.device)?.value,
  );
  const entitlement = session ? await getStore().entitlementForUser(session.account.id) : null;
  const activeUntil = entitlement && entitlement.status === "active" && entitlement.periodEnd > Date.now() ? entitlement.periodEnd : null;

  return (
    <main className="mx-auto flex min-h-dvh max-w-lg flex-col justify-center px-5 py-12">
      <a href={session ? "/dashboard" : "/"} className="mb-8 inline-flex min-h-11 items-center text-sm font-extrabold tracking-wide">
        ← ROBO DEEBO
      </a>
      <h1 className="text-2xl font-bold">Inbox guard Pro</h1>
      <p className="mt-1 text-sm text-dim">Everything in Inbox guard, with room to grow.</p>

      {canceled && (
        <p className="mt-6 rounded-xl border border-gold/40 bg-wine px-3 py-2 text-sm text-goldHi">
          Checkout was cancelled. Nothing was charged.
        </p>
      )}

      <div className="mt-6 rounded-xl border border-gold/30 bg-panel matte-panel p-6">
        <div className="flex items-baseline justify-between">
          <span className="text-3xl font-bold tabular">${PRO_PRICE_USD}</span>
          <span className="text-sm text-dim">for {PRO_DAYS} days</span>
        </div>
        <p className="mt-1 text-xs text-dim">One payment. No auto-renew.</p>

        <ul className="mt-5 space-y-2 text-sm">
          {INCLUDES.map((item) => (
            <li key={item} className="flex gap-2">
              <span className="text-gold">→</span>
              <span>{item}</span>
            </li>
          ))}
        </ul>

        <div className="mt-6">
          {!session ? (
            <div className="space-y-3">
              <a href="/signup" className="tap w-full rounded-lg border border-gold/60 bg-gold/15 px-4 text-sm font-bold text-goldHi hover:bg-gold/25">
                Create an account
              </a>
              <p className="text-center text-sm text-dim">
                Already have one? <a href="/login" className="text-ink underline">Sign in</a>
              </p>
            </div>
          ) : activeUntil ? (
            <div className="space-y-3">
              <p className="rounded-lg border border-safe/40 bg-safe/10 px-3 py-2 text-sm text-safe">
                Inbox guard Pro is active until {formatDay(activeUntil)}.
              </p>
              {paypalConfigured() && <BuyPro label={`Add another ${PRO_DAYS} days — $${PRO_PRICE_USD}`} />}
            </div>
          ) : paypalConfigured() ? (
            <BuyPro label={`Buy ${PRO_DAYS} days — $${PRO_PRICE_USD}`} />
          ) : (
            <p className="rounded-lg border border-gold/40 bg-wine px-3 py-2 text-sm text-goldHi">
              PayPal is not configured on this deployment yet, so checkout is unavailable.
            </p>
          )}
        </div>
      </div>

      <p className="mt-4 text-xs text-dim">
        Signed in as {session ? session.account.email : "a visitor"}. Manage the plan from your dashboard.
      </p>
    </main>
  );
}
