import type { Metadata } from "next";
import AuthForm from "@/components/AuthForm";
import { SITE_URL } from "@/lib/site";
import { gmailConfiguration } from "@/lib/workspace/mail";

// The Google button depends on runtime configuration, not build-time markup.
export const dynamic = "force-dynamic";

const GOOGLE_ERRORS: Record<string, string> = {
  state: "That Google sign-in link expired or was altered. Start again.",
  exchange: "Google did not finish the sign-in. Try again.",
  access_denied: "You cancelled the Google sign-in.",
  no_email: "Google did not share an email address, so there is nothing to sign in to.",
  config: "Google sign-in is not configured on this deployment yet.",
  rate: "Too many attempts. Try again in a minute.",
  missing_code: "Google did not return a sign-in code. Try again.",
  failed: "Google sign-in failed. Try again.",
};

export const metadata: Metadata = {
  title: "Sign in · Robo Deebo",
  description: "Sign in to the Robo Deebo inbox workspace.",
  alternates: { canonical: "/login" },
  openGraph: { url: `${SITE_URL}/login`, title: "Sign in · Robo Deebo" },
  robots: { index: false, follow: false },
};

export default async function LoginPage({ searchParams }: { searchParams: Promise<{ google_error?: string }> }) {
  const googleReady = Boolean(gmailConfiguration());
  const { google_error: googleErrorCode } = await searchParams;
  const googleError = googleErrorCode ? GOOGLE_ERRORS[googleErrorCode] ?? GOOGLE_ERRORS.failed! : null;
  return (
    <main className="mx-auto flex min-h-dvh max-w-md flex-col justify-center px-5 py-12">
      <a href="/" className="mb-8 inline-flex min-h-11 items-center text-sm font-extrabold tracking-wide">← ROBO DEEBO</a>
      <h1 className="text-2xl font-bold">Sign in</h1>
      <p className="mt-1 text-sm text-dim">Your inbox, watched.</p>
      {googleError && (
        <p role="alert" className="mt-6 rounded-xl border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
          {googleError}
        </p>
      )}
      <div className="mt-6 rounded-xl border border-gold/30 bg-panel matte-panel p-6">
        <AuthForm mode="login" googleReady={googleReady} />
      </div>
    </main>
  );
}
