// Certificate sanity check for the public link scanner. A padlock alone earns
// nothing: the certificate chain, hostname match and expiry are checked.
import tls from "node:tls";

export interface TlsInfo {
  /** true = valid chain and hostname; false = certificate problem; null = could not check. */
  ok: boolean | null;
  issuer: string | null;
  validTo: string | null;
  daysLeft: number | null;
  detail: string;
}

export interface TlsDeps {
  timeoutMs?: number;
  now?: number;
  port?: number;
}

export async function checkTls(host: string, deps: TlsDeps = {}): Promise<TlsInfo> {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!clean) return { ok: null, issuer: null, validTo: null, daysLeft: null, detail: "no host" };
  const timeoutMs = deps.timeoutMs ?? 2500;
  const now = deps.now ?? Date.now();
  const port = deps.port ?? 443;

  return new Promise<TlsInfo>((resolve) => {
    let settled = false;
    const finish = (info: TlsInfo) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(info);
    };

    const socket = tls.connect(
      {
        host: clean,
        port,
        servername: /^[\d.]+$/.test(clean) || clean.includes(":") ? undefined : clean,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const authError = socket.authorizationError;
          const validTo = cert && cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
          const daysLeft = validTo ? Math.floor((Date.parse(validTo) - now) / 86_400_000) : null;
          const pick = (v: string | string[] | undefined): string | null => (Array.isArray(v) ? (v[0] ?? null) : (v ?? null));
          const issuer = cert && cert.issuer ? pick(cert.issuer.O) ?? pick(cert.issuer.CN) : null;
          if (!cert || !cert.valid_to) {
            finish({ ok: null, issuer: null, validTo: null, daysLeft: null, detail: "server presented no certificate" });
            return;
          }
          if (!authorized) {
            const reason = authError ? String(authError) : "certificate not trusted";
            finish({ ok: false, issuer, validTo, daysLeft, detail: reason });
            return;
          }
          if (daysLeft !== null && daysLeft < 0) {
            finish({ ok: false, issuer, validTo, daysLeft, detail: "certificate expired" });
            return;
          }
          finish({ ok: true, issuer, validTo, daysLeft, detail: "valid certificate" });
        } catch (e) {
          finish({ ok: null, issuer: null, validTo: null, daysLeft: null, detail: e instanceof Error ? e.message : String(e) });
        }
      },
    );
    socket.once("timeout", () => finish({ ok: null, issuer: null, validTo: null, daysLeft: null, detail: "TLS check timed out" }));
    socket.once("error", (e: Error) => finish({ ok: null, issuer: null, validTo: null, daysLeft: null, detail: e.message }));
  });
}
