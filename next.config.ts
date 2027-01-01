import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  async rewrites() {
    return {
      beforeFiles: [
        { source: "/", destination: "/index.html" },
        { source: "/scan", destination: "/scan.html" },
        { source: "/ecosystem", destination: "/ecosystem.html" },
        { source: "/privacy", destination: "/privacy.html" },
        { source: "/extension", destination: "/extension.html" },
        { source: "/threat-engine", destination: "/threat-engine.html" },
        { source: "/health", destination: "/api/health" },
      ],
      afterFiles: [],
      fallback: [],
    };
  },
  async redirects() {
    // The clean path is the only address that should ever be linked or shared.
    // Old .html URLs keep working, permanently redirected, so nothing 404s.
    return [
      { source: "/index.html", destination: "/", statusCode: 301 },
      { source: "/scan.html", destination: "/scan", statusCode: 301 },
      { source: "/ecosystem.html", destination: "/ecosystem", statusCode: 301 },
      { source: "/privacy.html", destination: "/privacy", statusCode: 301 },
      { source: "/extension.html", destination: "/extension", statusCode: 301 },
      { source: "/threat-engine.html", destination: "/threat-engine", statusCode: 301 },
      { source: "/dashboard.html", destination: "/dashboard", statusCode: 301 },
    ];
  },
};

export default nextConfig;
