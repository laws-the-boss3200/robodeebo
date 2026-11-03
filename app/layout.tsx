import type { Metadata } from "next";
import "./globals.css";
import { SITE_URL } from "@/lib/site";

export const metadata: Metadata = {
  title: "Robo Deebo · Security Dashboard",
  description: "Live threat detection and security verification state for the Robo Deebo mesh.",
  icons: { icon: "/favicon.svg" },
  metadataBase: new URL(SITE_URL),
  alternates: { canonical: "/dashboard" },
  openGraph: { url: `${SITE_URL}/dashboard`, siteName: "Robo Deebo", title: "Robo Deebo · Security Dashboard" },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="" />
        <link
          href="https://fonts.googleapis.com/css2?family=Bungee&family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&family=Permanent+Marker&display=swap"
          rel="stylesheet"
        />
      </head>
      <body>{children}</body>
    </html>
  );
}
