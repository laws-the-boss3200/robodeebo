import type { Metadata } from "next";
import SecurityShell from "@/components/security/SecurityShell";
import { SITE_URL } from "@/lib/site";

export const metadata: Metadata = {
  title: "Security · Robo Deebo",
  description: "Your security score, breach alerts, password leak check, QR and file scanner, and website security check.",
  alternates: { canonical: "/security" },
  openGraph: { url: `${SITE_URL}/security`, siteName: "Robo Deebo", title: "Robo Deebo · Security" },
  robots: { index: false, follow: false },
};

export default function SecurityLayout({ children }: { children: React.ReactNode }) {
  return <SecurityShell>{children}</SecurityShell>;
}
