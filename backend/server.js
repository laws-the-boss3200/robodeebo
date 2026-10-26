require('dotenv').config();
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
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
const REQUEST_TIMEOUT_MS = Number(process.env.REQUEST_TIMEOUT_MS || 15000);
const INVITE_STORE_PATH = process.env.INVITE_STORE_PATH || path.join(os.tmpdir(), 'robodeebo-invites.jsonl');
const INVITE_WEBHOOK_URL = process.env.INVITE_WEBHOOK_URL || '';

// ---- Site registry (the two Robo Deebo surfaces) ----
const SITES = [
  {
    key: 'robodeebo-front',
    name: 'Robo Deebo · Front Door',
    url: 'https://robodeebo.vercel.app',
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

async function checkSite(site, retries = 1) {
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
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: '1mb' }));

const limiter = rateLimit({ windowMs: 60_000, max: 120 });
app.use('/api/', limiter);

app.get(['/health', '/api/health'], (_req, res) => {
  res.json({ ok: true, service: 'robodeebo-orchestrator', uptime: process.uptime(), now: Date.now() });
});

// ---- Private beta invite capture ----
const invites = [];
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

app.post('/api/invite', async (req, res) => {
  const name = String(req.body && req.body.name ? req.body.name : '').trim();
  const email = String(req.body && req.body.email ? req.body.email : '').trim().toLowerCase();

  if (!name || name.length > 100) {
    return res.status(400).json({ ok: false, error: 'Please provide a name (100 characters max).' });
  }
  if (!email || email.length > 254 || !EMAIL_RE.test(email)) {
    return res.status(400).json({ ok: false, error: 'Please provide a valid email address.' });
  }
  if (invites.some((entry) => entry.email === email)) {
    return res.status(200).json({
      ok: true,
      queued: true,
      duplicate: true,
      message: 'You are already on the invite list. Watch your inbox.',
    });
  }

  const record = {
    id: crypto.randomUUID(),
    name,
    email,
    source: req.get('host') || 'robodeebo.vercel.app',
    createdAt: new Date().toISOString(),
  };
  invites.push(record);

  let stored = false;
  try {
    await fs.promises.mkdir(path.dirname(INVITE_STORE_PATH), { recursive: true });
    await fs.promises.appendFile(INVITE_STORE_PATH, JSON.stringify(record) + '\n', 'utf8');
    stored = true;
  } catch (e) {
    console.warn('invite store write failed:', String(e.message || e));
  }

  let forwarded = false;
  if (INVITE_WEBHOOK_URL) {
    try {
      const r = await fetchWithTimeout(INVITE_WEBHOOK_URL, REQUEST_TIMEOUT_MS, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ event: 'robodeebo.invite', ...record }),
      });
      forwarded = r.ok;
      if (!r.ok) console.warn('invite webhook returned HTTP', r.status);
    } catch (e) {
      console.warn('invite webhook failed:', String(e.message || e));
    }
  }

  console.log('invite_request ' + JSON.stringify({ id: record.id, email: record.email, stored, forwarded }));
  return res.status(202).json({
    ok: true,
    queued: true,
    duplicate: false,
    stored,
    forwarded,
    message: 'You are on the list. Watch your inbox for your invite.',
  });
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

app.get('/dashboard', (_req, res) => res.sendFile(path.join(__dirname, '..', 'dashboard.html')));
app.get('/ecosystem', (_req, res) => res.sendFile(path.join(__dirname, '..', 'ecosystem.html')));

// ---- Static hub (optional) ----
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
