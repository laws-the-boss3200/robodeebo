// Robo Deebo service worker: owns the verdict cache, the rate-limited scan
// queue, the navigation check and the Pro status. Only URLs leave the browser.
importScripts("config.js", "lib/core.js");

const Core = globalThis.RoboDeeboCore;
const API_BASE = globalThis.RoboDeeboConfig.apiBase.replace(/\/$/, "");
const API_HOST = Core.hostOf(API_BASE);
const MAX_CONCURRENT = 4;
const MAX_QUEUE = 300;
const FETCH_TIMEOUT_MS = 15000;
const NAV_WAIT_MS = 10000;
const PRO_TTL_MS = 10 * 60 * 1000;

// ---------- verdict cache (chrome.storage.local) ----------

let cachePromise = null;
function getCache() {
  if (!cachePromise) {
    cachePromise = chrome.storage.local.get("verdicts").then((got) => {
      const cache = Core.createCache(got.verdicts);
      cache.prune(Date.now());
      return cache;
    });
  }
  return cachePromise;
}

let saveTimer = null;
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(async () => {
    saveTimer = null;
    const cache = await getCache();
    await chrome.storage.local.set({ verdicts: cache.toJSON() });
  }, 1000);
}

async function cachedVerdict(url) {
  const cache = await getCache();
  return cache.get(url, Date.now());
}

// ---------- rate-limited scan queue ----------

const bucket = Core.createBucket(Core.RATE);
let pausedUntil = 0;
let active = 0;
const queue = [];
const inflight = new Map();
let pumpTimer = null;

async function fetchScan(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(API_BASE + "/api/scan", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url }),
      credentials: "omit",
      cache: "no-store",
      signal: ctrl.signal,
    });
    let body = null;
    try {
      body = await res.json();
    } catch {
      body = null;
    }
    return Core.mapScanResponse(res.status, body, Date.now());
  } catch {
    return Core.mapScanResponse(0, { error: "Robo Deebo could not be reached. Check your connection." }, Date.now());
  } finally {
    clearTimeout(timer);
  }
}

function schedulePump(ms) {
  if (pumpTimer) return;
  pumpTimer = setTimeout(() => {
    pumpTimer = null;
    pump();
  }, Math.max(0, ms));
}

function pump() {
  while (queue.length && active < MAX_CONCURRENT) {
    const now = Date.now();
    if (now < pausedUntil) return schedulePump(pausedUntil - now);
    const slot = bucket.take(now);
    if (!slot.ok) return schedulePump(slot.waitMs);
    queue.sort((a, b) => b.priority - a.priority || a.seq - b.seq);
    const job = queue.shift();
    active += 1;
    fetchScan(job.url)
      .then(async (rec) => {
        if (rec.retryAfterMs && job.retries < 2) {
          pausedUntil = Date.now() + rec.retryAfterMs;
          job.retries += 1;
          queue.push(job);
          return;
        }
        const clean = Object.assign({}, rec);
        delete clean.retryAfterMs;
        const cache = await getCache();
        cache.set(job.url, clean);
        scheduleSave();
        finish(job.url, clean);
        reportEvents([Core.eventForScan(clean, job.url)]);
      })
      .finally(() => {
        active -= 1;
        pump();
      });
  }
}

let seq = 0;
function finish(url, rec) {
  const entry = inflight.get(url);
  if (!entry) return;
  inflight.delete(url);
  for (const resolve of entry.waiters) resolve(rec);
}

// ---------- dashboard history (signed-in accounts only) ----------

/**
 * Best-effort report of scans and blocked threats to the user's Robo Deebo
 * dashboard. Only the hostname and verdict are sent. Signed out, offline or
 * on an old server the request simply fails and is ignored.
 */
async function reportEvents(events) {
  const list = (events || []).filter(Boolean);
  if (!list.length) return;
  try {
    await fetch(API_BASE + "/api/extension/events", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ events: list }),
      credentials: "include",
      cache: "no-store",
    });
  } catch {
    /* signed out or offline: nothing to record */
  }
}

/** Scan a URL (from cache when fresh). Raises the priority of a queued job. */
async function scan(url, priority) {
  const hit = await cachedVerdict(url);
  if (hit) return hit;
  const existing = inflight.get(url);
  if (existing) {
    const job = queue.find((j) => j.url === url);
    if (job && job.priority < priority) job.priority = priority;
    return new Promise((resolve) => existing.waiters.push(resolve));
  }
  return new Promise((resolve) => {
    inflight.set(url, { waiters: [resolve] });
    queue.push({ url, priority, seq: seq++, retries: 0 });
    if (queue.length > MAX_QUEUE) {
      queue.sort((a, b) => b.priority - a.priority || a.seq - b.seq);
      const dropped = queue.pop();
      finish(dropped.url, Core.mapScanResponse(0, { error: "Skipped: too many links at once. Use Scan this page to try again." }, Date.now()));
    }
    pump();
  });
}

function withTimeout(promise, ms) {
  return Promise.race([promise, new Promise((resolve) => setTimeout(() => resolve(null), ms))]);
}

// ---------- settings and Pro ----------

async function getSettings() {
  const got = await chrome.storage.local.get("autoBlock");
  return { autoBlock: got.autoBlock === true };
}

/**
 * isPro(): the single place Pro is decided. It asks robodeebo.online's session
 * endpoint, which reports an active Pro pass from the existing PayPal
 * entitlement records. Signed out, expired or unreachable means not Pro.
 */
async function isPro(force) {
  const now = Date.now();
  if (!force) {
    const got = await chrome.storage.session.get("pro");
    if (got.pro && now - got.pro.at < PRO_TTL_MS) return got.pro.value === true;
  }
  let value = false;
  try {
    const res = await fetch(API_BASE + "/api/auth/session", { credentials: "include", cache: "no-store" });
    let body = null;
    try {
      body = await res.json();
    } catch {
      body = null;
    }
    value = Core.parseProStatus(res.status, body);
  } catch {
    value = false;
  }
  await chrome.storage.session.set({ pro: { value, at: now } });
  return value;
}

async function autoBlockOn() {
  const settings = await getSettings();
  if (!settings.autoBlock) return false;
  return Core.autoBlockActive(true, await isPro(false));
}

// ---------- "Proceed anyway" list (session only) ----------

async function isAllowed(url) {
  const got = await chrome.storage.session.get("allow");
  return Array.isArray(got.allow) && got.allow.includes(url);
}

async function allow(url) {
  const got = await chrome.storage.session.get("allow");
  const list = Array.isArray(got.allow) ? got.allow.filter((u) => u !== url) : [];
  list.push(url);
  await chrome.storage.session.set({ allow: list.slice(-200) });
}

// ---------- warning page before Avoid sites ----------

const latestNav = new Map();
const lastCommitted = new Map();

chrome.webNavigation.onCommitted.addListener((d) => {
  if (d.frameId !== 0) return;
  if (/^https?:/.test(d.url)) lastCommitted.set(d.tabId, d.url);
});

chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0) return;
  latestNav.set(d.tabId, d.url);
  const url = Core.normalizeUrl(d.url);
  if (!url || Core.siteOf(Core.hostOf(url)) === Core.siteOf(API_HOST)) return;
  if (await isAllowed(url)) return;
  const from = lastCommitted.get(d.tabId) || "";
  const rec = await withTimeout(scan(url, Core.PRIORITY.navigation), NAV_WAIT_MS);
  if (!rec || rec.verdict !== "avoid") return;
  if (latestNav.get(d.tabId) !== d.url) return; // the tab already moved on
  const autoBlocked = await autoBlockOn();
  const params = new URLSearchParams({ url, from: from === d.url ? "" : from, blocked: autoBlocked ? "1" : "0" });
  reportEvents([Core.blockEvent(url, Date.now(), autoBlocked)]);
  chrome.tabs.update(d.tabId, { url: chrome.runtime.getURL("warning.html") + "?" + params.toString() });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  latestNav.delete(tabId);
  lastCommitted.delete(tabId);
});

// ---------- messages ----------

function notifyTab(tabId, url, record) {
  chrome.tabs.sendMessage(tabId, { type: "verdict", url, record }).catch(() => undefined);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const reply = (p) => {
    p.then(sendResponse, (e) => sendResponse({ ok: false, error: String((e && e.message) || e) }));
    return true;
  };
  if (!msg || typeof msg.type !== "string") return false;

  if (msg.type === "check-links" && sender.tab && Array.isArray(msg.urls)) {
    const tabId = sender.tab.id;
    return reply(
      (async () => {
        const known = {};
        for (const raw of msg.urls.slice(0, 500)) {
          const url = Core.normalizeUrl(raw);
          if (!url) continue;
          const hit = await cachedVerdict(url);
          if (hit) known[url] = hit;
          else scan(url, msg.priority === Core.PRIORITY.pageLinks ? Core.PRIORITY.pageLinks : Core.PRIORITY.link).then((rec) => notifyTab(tabId, url, rec));
        }
        return { ok: true, known };
      })(),
    );
  }

  if (msg.type === "check-url" && typeof msg.url === "string") {
    const url = Core.normalizeUrl(msg.url);
    if (!url) return reply(Promise.resolve({ ok: false, error: "Robo Deebo only checks public http and https pages." }));
    return reply(scan(url, Core.PRIORITY.page).then((record) => ({ ok: true, url, record })));
  }

  if (msg.type === "get-verdict" && typeof msg.url === "string") {
    return reply(cachedVerdict(msg.url).then((record) => ({ ok: true, record })));
  }

  if (msg.type === "get-settings") {
    return reply(
      (async () => {
        const settings = await getSettings();
        const pro = await isPro(false);
        return { ok: true, autoBlock: settings.autoBlock, pro, active: Core.autoBlockActive(settings.autoBlock, pro) };
      })(),
    );
  }

  if (msg.type === "set-auto-block") {
    return reply(
      (async () => {
        if (msg.enabled !== true) {
          await chrome.storage.local.set({ autoBlock: false });
          return { ok: true, autoBlock: false };
        }
        const pro = await isPro(true);
        if (!pro) {
          await chrome.storage.local.set({ autoBlock: false });
          return { ok: false, autoBlock: false, pro: false, error: "Auto-block is part of Robo Deebo Pro. Sign in at robodeebo.online with an active Pro pass, then turn it on." };
        }
        await chrome.storage.local.set({ autoBlock: true });
        return { ok: true, autoBlock: true, pro: true };
      })(),
    );
  }

  if (msg.type === "proceed" && sender.tab && typeof msg.url === "string") {
    const tabId = sender.tab.id;
    return reply(
      (async () => {
        const url = Core.normalizeUrl(msg.url);
        if (!url) return { ok: false, error: "That address can't be opened from here." };
        if (await autoBlockOn()) return { ok: false, error: "Auto-block is on, so this site stays blocked." };
        await allow(url);
        await chrome.tabs.update(tabId, { url });
        return { ok: true };
      })(),
    );
  }

  if (msg.type === "go-back" && sender.tab) {
    const tabId = sender.tab.id;
    const from = typeof msg.from === "string" && /^https?:\/\//i.test(msg.from) ? msg.from : null;
    return reply(chrome.tabs.update(tabId, { url: from || "chrome://newtab/" }).then(() => ({ ok: true })));
  }

  return false;
});
