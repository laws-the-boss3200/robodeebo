import type { Metadata } from "next";
import AuthForm from "@/components/AuthForm";
import { SITE_URL } from "@/lib/site";
import { gmailConfiguration } from "@/lib/workspace/mail";

// The Google button depends on runtime configuration, not build-time markup.
export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Create an account · Robo Deebo",
  description: "Create a Robo Deebo account. Free for now, no invite required.",
  alternates: { canonical: "/signup" },
  openGraph: { url: `${SITE_URL}/signup`, title: "Create an account · Robo Deebo" },
};

export default function SignupPage() {
  const googleReady = Boolean(gmailConfiguration());
  return (
    <main className="mx-auto flex min-h-dvh max-w-md flex-col justify-center px-5 py-12">
      <a href="/" className="mb-8 inline-flex min-h-11 items-center text-sm font-extrabold tracking-wide">← ROBO DEEBO</a>
      <h1 className="text-2xl font-bold">Create an account</h1>
      <p className="mt-1 text-sm text-dim">Free for now. No invite code, no credit card.</p>
      <div className="mt-6 rounded-xl border border-gold/30 bg-panel matte-panel p-6">
        <AuthForm mode="signup" googleReady={googleReady} />
      </div>
    </main>
  );
}
