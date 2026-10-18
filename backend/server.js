require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

const PORT = process.env.PORT || 4097;
const OPENCODE_URL = (process.env.OPENCODE_URL || 'http://127.0.0.1:4096').replace(/\/$/, '');
const CREAO_RUN_URL = process.env.CREAO_RUN_URL || ''; // full runs endpoint
const CREAO_API_KEY = process.env.CREAO_API_KEY || '';
const ALPHASIGNAL_BASE_URL = (process.env.ALPHASIGNAL_BASE_URL || '').replace(/\/$/, ''); // e.g. https://api.alphasignal.ai
const ALPHASIGNAL_API_KEY = process.env.ALPHASIGNAL_API_KEY || '';
const CHECK_INTERVAL_MS = Number(process.env.CHECK_INTERVAL_MS || 60000);
const REQUEST_TIMEOUT_MS = Number(process.env.REQUEST_TIMEOUT_MS || 8000);

// ---- Site registry (the two Robo Deebo surfaces) ----
const SITES = [
  {
    key: 'robodeebo-front',
    name: 'Robo Deebo · Front Door',
    url: 'https://robodeebo.relumesite.ai',
    critical: true,
  },
  {
    key: 'robodeebo-app',
    name: 'Robo Deebo · Copilot Beta',
    url: 'https://2e261744069a5fb8a8dfc9ddadaaf8b1.ctonew.app',
    critical: true,
  },
];

// ---- Circuit breaker per site ----
const breaker = {};
for (const s of SITES) {
  breaker[s.key] = { state: 'closed', failures: 0, openedAt: 0, threshold: 3, cooldownMs: 30000 };
}

function breakerAllows(key) {
  const b = breaker[key];
  if (b.state === 'open') {
    if (Date.now() - b.openedAt >= b.cooldownMs) {
      b.state = 'half-open';
      return true;
    }
    return false;
  }
  return true;
}

function breakerSuccess(key) {
  const b = breaker[key];
  b.failures = 0;
  b.state = 'closed';
}

function breakerFailure(key) {
  const b = breaker[key];
  b.failures += 1;
  if (b.failures >= b.threshold) {
    b.state = 'open';
    b.openedAt = Date.now();
  }
}

async function fetchWithTimeout(url, ms, options = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    const res = await fetch(url, { ...options, signal: ctrl.signal, redirect: 'follow' });
    return res;
  } finally {
    clearTimeout(t);
  }
}

async function checkSite(site, retries = 2) {
  if (!breakerAllows(site.key)) {
    return { key: site.key, name: site.name, url: site.url, status: 'circuit-open', ok: false, checkedAt: Date.now() };
  }
  let lastErr = null;
  for (let i = 0; i <= retries; i++) {
    const start = Date.now();
    try {
      const res = await fetchWithTimeout(site.url, REQUEST_TIMEOUT_MS);
      const latency = Date.now() - start;
      if (res.ok || res.status < 500) {
        breakerSuccess(site.key);
        return {
          key: site.key, name: site.name, url: site.url, status: 'up',
          httpStatus: res.status, latencyMs: latency, ok: true, checkedAt: Date.now(),
        };
      }
      lastErr = new Error('HTTP ' + res.status);
    } catch (e) {
      lastErr = e;
    }
    if (i < retries) await new Promise(r => setTimeout(r, 300 * (i + 1)));
  }
  breakerFailure(site.key);
  return {
    key: site.key, name: site.name, url: site.url, status: 'down',
    error: String(lastErr && lastErr.message ? lastErr.message : lastErr),
    ok: false, checkedAt: Date.now(),
  };
}

// ---- Cached aggregate status ----
let cachedStatus = { sites: [], aggregateOk: false, updatedAt: 0 };

async function refreshStatus() {
  const results = await Promise.allSettled(SITES.map(s => checkSite(s)));
  const sites = results.map(r => r.status === 'fulfilled' ? r.value : { status: 'error', ok: false, error: String(r.reason) });
  const criticalOk = sites.filter((s, i) => SITES[i].critical).every(s => s.ok);
  cachedStatus = { sites, aggregateOk: criticalOk, updatedAt: Date.now() };
  return cachedStatus;
}

setInterval(() => { refreshStatus().catch(() => {}); }, CHECK_INTERVAL_MS);
refreshStatus().catch(() => {});

// ---- App ----
const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: '1mb' }));

const limiter = rateLimit({ windowMs: 60_000, max: 120 });
app.use('/api/', limiter);

app.get('/health', (_req, res) => {
  res.json({ ok: true, service: 'robodeebo-orchestrator', uptime: process.uptime(), now: Date.now() });
});

app.get('/api/sites', (_req, res) => {
  res.json({ sites: SITES.map(({ key, name, url, critical }) => ({ key, name, url, critical })) });
});

app.get('/api/status', async (_req, res) => {
  // Serve cached if fresh (< 15s), otherwise refresh.
  if (Date.now() - cachedStatus.updatedAt > 15000) {
    await refreshStatus().catch(() => {});
  }
  res.json(cachedStatus);
});

// ---- CREAO proxy ----
app.post('/api/creao/run', async (req, res) => {
  if (!CREAO_RUN_URL) return res.status(501).json({ error: 'CREAO_RUN_URL not configured' });
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (CREAO_API_KEY) headers.Authorization = 'Bearer ' + CREAO_API_KEY;
    const r = await fetchWithTimeout(CREAO_RUN_URL, REQUEST_TIMEOUT_MS);
    const text = await r.text();
    let body; try { body = JSON.parse(text); } catch { body = { raw: text }; }
    res.status(r.status).json({ ok: r.ok, status: r.status, body });
  } catch (e) {
    res.status(502).json({ ok: false, error: String(e.message || e) });
  }
});

// ---- AlphaSignal connector (env-driven; inactive until a base URL is set) ----
app.use('/api/alphasignal', async (req, res) => {
  if (!ALPHASIGNAL_BASE_URL) {
    return res.status(501).json({ ok: false, configured: false, error: 'ALPHASIGNAL_BASE_URL not configured' });
  }
  const sub = (req.path || '/').replace(/^\/+/, '');
  if (sub === 'health' || sub === '') {
    try {
      const r = await fetchWithTimeout(ALPHASIGNAL_BASE_URL + '/health', REQUEST_TIMEOUT_MS);
      const text = await r.text();
      let body; try { body = JSON.parse(text); } catch { body = { raw: text }; }
      return res.json({ ok: r.ok, configured: true, status: r.status, body, url: ALPHASIGNAL_BASE_URL });
    } catch (e) {
      return res.status(502).json({ ok: false, configured: true, error: String(e.message || e), url: ALPHASIGNAL_BASE_URL });
    }
  }
  const qs = new URLSearchParams(req.query).toString();
  const target = ALPHASIGNAL_BASE_URL + '/' + sub + (qs ? '?' + qs : '');
  try {
    const headers = {};
    if (ALPHASIGNAL_API_KEY) headers.Authorization = 'Bearer ' + ALPHASIGNAL_API_KEY;
    const init = { method: req.method, headers };
    if (!['GET', 'HEAD'].includes(req.method)) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(req.body || {});
    }
    const r = await fetchWithTimeout(target, REQUEST_TIMEOUT_MS, init);
    const text = await r.text();
    let body; try { body = JSON.parse(text); } catch { body = { raw: text }; }
    res.status(r.status).json({ ok: r.ok, status: r.status, body });
  } catch (e) {
    res.status(502).json({ ok: false, error: String(e.message || e) });
  }
});

// ---- OpenCode health proxy ----
app.get('/api/opencode/health', async (_req, res) => {
  try {
    const r = await fetchWithTimeout(OPENCODE_URL + '/global/health', REQUEST_TIMEOUT_MS);
    const text = await r.text();
    let body; try { body = JSON.parse(text); } catch { body = { raw: text }; }
    res.status(r.status).json({ ok: r.ok, status: r.status, body, url: OPENCODE_URL });
  } catch (e) {
    res.status(502).json({ ok: false, error: String(e.message || e), url: OPENCODE_URL });
  }
});

// ---- Static hub (optional) ----
const path = require('path');
app.use(express.static(path.join(__dirname, '..')));

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Robo Deebo orchestrator listening on http://127.0.0.1:${PORT}`);
    console.log(`OpenCode target: ${OPENCODE_URL}`);
    console.log(`CREAO runs: ${CREAO_RUN_URL || '(not configured)'}`);
    console.log(`AlphaSignal: ${ALPHASIGNAL_BASE_URL || '(not configured)'}`);
  });
}
module.exports = app;
