import type { Metadata } from "next";
import AuthForm from "@/components/AuthForm";
import { SITE_URL } from "@/lib/site";

export const metadata: Metadata = {
  title: "Sign in · Robo Deebo",
  description: "Sign in to the Robo Deebo inbox workspace.",
  alternates: { canonical: "/login" },
  openGraph: { url: `${SITE_URL}/login`, title: "Sign in · Robo Deebo" },
  robots: { index: false, follow: false },
};

export default function LoginPage() {
  return (
    <main className="mx-auto flex min-h-dvh max-w-md flex-col justify-center px-5 py-12">
      <a href="/" className="mb-8 text-sm font-extrabold tracking-wide">← ROBO DEEBO</a>
      <h1 className="text-2xl font-bold">Sign in</h1>
      <p className="mt-1 text-sm text-dim">Your inbox, watched.</p>
      <div className="mt-6 rounded-2xl border border-edge bg-panel p-6">
        <AuthForm mode="login" />
      </div>
    </main>
  );
}
