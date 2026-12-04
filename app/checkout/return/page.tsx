import type { Metadata } from "next";
import { cookies } from "next/headers";
import { completeProPurchase, PRO_DAYS } from "@/lib/paypal";
import { AUTH_COOKIES, authenticate } from "@/lib/workspace/auth";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Checkout · Robo Deebo",
  robots: { index: false, follow: false },
};

const REASONS: Record<string, string> = {
  "wrong-account": "That PayPal order belongs to a different account, so it was not applied.",
  "wrong-amount": "The payment amount did not match the Pro price, so it was not applied.",
  "not-completed": "PayPal has not completed this payment yet.",
  "not-approved": "This PayPal order was not approved.",
};

function formatDay(ts: number): string {
  return new Date(ts).toLocaleDateString("en-US", { dateStyle: "medium", timeZone: "UTC" });
}

export default async function CheckoutReturnPage({ searchParams }: { searchParams: Promise<{ token?: string }> }) {
  const { token } = await searchParams;
  const jar = await cookies();
  const session = await authenticate(
    { store: getStore() },
    jar.get(AUTH_COOKIES.session)?.value,
    jar.get(AUTH_COOKIES.device)?.value,
  );

  let periodEnd: number | null = null;
  let failure: string | null = null;

  if (session && token) {
    try {
      const purchase = await completeProPurchase({ accountId: session.account.id, orderId: token });
      if (purchase.ok && purchase.periodEnd) periodEnd = purchase.periodEnd;
      else failure = REASONS[purchase.reason ?? ""] ?? "PayPal could not confirm this payment.";
    } catch (e) {
      console.error("paypal capture:", e instanceof Error ? e.message : e);
      failure = "PayPal could not be reached. If you were charged, reload this page or contact support.";
    }
  }

  return (
    <main className="mx-auto flex min-h-dvh max-w-md flex-col justify-center px-5 py-12">
      <a href="/pricing" className="mb-8 inline-flex min-h-11 items-center text-sm font-extrabold tracking-wide">
        ← ROBO DEEBO
      </a>
      <h1 className="text-2xl font-bold">Checkout</h1>

      {!session && (
        <>
          <p className="mt-1 text-sm text-dim">Sign in to finish this purchase.</p>
          <a href="/login" className="tap mt-6 w-full rounded-lg border border-gold/60 bg-gold/15 px-4 text-sm font-bold text-goldHi hover:bg-gold/25">
            Sign in
          </a>
        </>
      )}

      {session && !token && (
        <>
          <p className="mt-1 text-sm text-dim">There is no PayPal order on this link.</p>
          <a href="/pricing" className="tap mt-6 w-full rounded-lg border border-gold/60 bg-gold/15 px-4 text-sm font-bold text-goldHi hover:bg-gold/25">
            Back to Pro
          </a>
        </>
      )}

      {periodEnd !== null && (
        <>
          <p className="mt-6 rounded-xl border border-safe/40 bg-safe/10 px-3 py-2 text-sm text-safe">
            Pro is active until {formatDay(periodEnd)}.
          </p>
          <p className="mt-2 text-sm text-dim">{PRO_DAYS} days were added to your account. No auto-renew, so nothing charges again.</p>
          <a href="/dashboard" className="tap mt-6 w-full rounded-lg border border-gold/60 bg-gold/15 px-4 text-sm font-bold text-goldHi hover:bg-gold/25">
            Open the dashboard
          </a>
        </>
      )}

      {failure && (
        <>
          <p role="alert" className="mt-6 rounded-xl border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
            {failure}
          </p>
          <a href="/pricing" className="tap mt-6 w-full rounded-lg border border-gold/60 bg-gold/15 px-4 text-sm font-bold text-goldHi hover:bg-gold/25">
            Try again
          </a>
        </>
      )}
    </main>
  );
}
