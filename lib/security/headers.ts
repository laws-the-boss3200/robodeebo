// Security headers applied to every response by middleware.ts.
export function securityHeaders(convexUrl = process.env.NEXT_PUBLIC_CONVEX_URL): Record<string, string> {
  // Allow the configured Convex deployment (https + websocket) in addition to *.convex.cloud.
  let convexOrigins = "";
  try {
    if (convexUrl) {
      const u = new URL(convexUrl);
      convexOrigins = ` ${u.origin} ${u.protocol === "https:" ? "wss:" : "ws:"}//${u.host}`;
    }
  } catch { /* ignore malformed URL */ }
  const csp = [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    `connect-src 'self' https://*.convex.cloud wss://*.convex.cloud${convexOrigins}`,
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "object-src 'none'",
    "upgrade-insecure-requests",
  ].join("; ");
  return {
    "Content-Security-Policy": csp,
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    // camera=(self) so the QR scanner on /security/qr can use the camera; everything else stays off.
    "Permissions-Policy": "camera=(self), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-DNS-Prefetch-Control": "off",
  };
}
