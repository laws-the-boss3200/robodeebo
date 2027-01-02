// Local test server for the extension e2e tests.
//  - GET  /test.html          a page with a Safe link, an Avoid link and links that must be skipped
//  - POST /api/scan           forwarded unchanged to the live scanner (test builds point here)
//  - GET  /api/auth/session   answers signed in, with Pro on or off (set by the test)
import { createServer, type Server } from "node:http";

export const LIVE_API = "https://www.robodeebo.online";
export const GOOGLE = "https://www.google.com/";
export const MALWARE = "http://testsafebrowsing.appspot.com/s/malware.html";
export const PHISHING = "http://testsafebrowsing.appspot.com/s/phishing.html";

export interface TestServer {
  base: string;
  scanBodies: unknown[];
  /** Status the live scanner answered with, per forwarded request. */
  scanStatuses: number[];
  setPro(on: boolean): void;
  close(): Promise<void>;
}

const PAGE = (base: string) => `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Robo Deebo extension test page</title>
<style>body{font:16px system-ui;margin:40px;background:#f6f4ef;color:#111}li{margin:14px 0}</style></head>
<body>
  <h1>Links to check</h1>
  <ul>
    <li id="safe"><a href="${GOOGLE}">Google</a> (expected Safe)</li>
    <li id="avoid"><a href="${MALWARE}">Safe Browsing malware test page</a> (expected Avoid)</li>
    <li id="same"><a href="${base}/other.html">Same-site link</a> (no badge)</li>
    <li id="mail"><a href="mailto:someone@example.com">Email link</a> (no badge)</li>
  </ul>
  <p>Secret page text that must never be sent: TOP-SECRET-PAGE-TEXT</p>
</body></html>`;

export async function startServer(port: number): Promise<TestServer> {
  let pro = false;
  const scanBodies: unknown[] = [];
  const scanStatuses: number[] = [];
  const base = "http://127.0.0.1:" + port;
  const server: Server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", base);
    if (req.method === "GET" && (url.pathname === "/test.html" || url.pathname === "/other.html")) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(PAGE(base));
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/auth/session") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, signedIn: true, pro }));
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/scan") {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const raw = Buffer.concat(chunks).toString("utf8");
      try { scanBodies.push(JSON.parse(raw)); } catch { scanBodies.push(raw); }
      const live = await fetch(LIVE_API + "/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: raw });
      scanStatuses.push(live.status);
      res.writeHead(live.status, { "content-type": "application/json" });
      res.end(await live.text());
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
  return {
    base,
    scanBodies,
    scanStatuses,
    setPro(on) { pro = on; },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
