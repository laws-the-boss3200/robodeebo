import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  async rewrites() {
    return {
      beforeFiles: [
        { source: "/", destination: "/index.html" },
        { source: "/ecosystem", destination: "/ecosystem.html" },
        { source: "/privacy", destination: "/privacy.html" },
        { source: "/threat-engine", destination: "/threat-engine.html" },
        { source: "/health", destination: "/api/health" },
      ],
      afterFiles: [],
      fallback: [],
    };
  },
  async redirects() {
    return [{ source: "/dashboard.html", destination: "/dashboard", permanent: true }];
  },
};

export default nextConfig;
