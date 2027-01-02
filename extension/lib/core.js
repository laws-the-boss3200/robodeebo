// Robo Deebo extension core: pure logic shared by the service worker, the
// content script, the popup and the warning page (and the unit tests).
// Classic script on purpose: MV3 content scripts cannot be ES modules.
(function (root) {
  "use strict";

  /** Badge look for every state a link can be in. */
  const VERDICTS = {
    safe: { label: "Safe", color: "#1f9d55", symbol: "\u2713" },
    caution: { label: "Caution", color: "#c8941a", symbol: "!" },
    avoid: { label: "Avoid", color: "#d4202c", symbol: "\u2715" },
    pending: { label: "Checking", color: "#5b6170", symbol: "\u2026" },
    unknown: { label: "Not checked", color: "#5b6170", symbol: "?" },
  };

  /** How long a verdict stays in the local cache. Errors are retried soon. */
  const TTL_MS = {
    safe: 6 * 60 * 60 * 1000,
    caution: 60 * 60 * 1000,
    avoid: 24 * 60 * 60 * 1000,
    unknown: 2 * 60 * 1000,
  };

  const CACHE_MAX = 2000;
  const MAX_URL_LENGTH = 2048;
  /**
   * The public scanner allows 20 scans a minute per address. The extension keeps
   * itself to 15 so the website keeps working for the same person.
   */
  const RATE = { capacity: 15, refillPerSec: 15 / 60 };
  /** Queue order: the page being opened first, then the page scanned from the popup, then links. */
  const PRIORITY = { link: 1, pageLinks: 2, page: 3, navigation: 4 };

  /** Google account pages that make up Gmail's own interface, not mail content. */
  const GMAIL_CHROME_HOSTS = ["mail.google.com", "accounts.google.com", "support.google.com", "myaccount.google.com", "policies.google.com"];

  function isPrivateHost(host) {
    const h = String(host || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!h) return true;
    if (h === "localhost" || h === "0.0.0.0" || h === "::1" || h === "::") return true;
    if (h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".home.arpa")) return true;
    if (h.includes(":")) return /^fe[89ab]/.test(h) || /^f[cd]/.test(h) || h.startsWith("::ffff:127.");
    if (!h.includes(".")) return true; // single-label intranet names
    const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
    if (v4) {
      const a = Number(v4[1]);
      const b = Number(v4[2]);
      if (a === 0 || a === 10 || a === 127) return true;
      if (a === 169 && b === 254) return true;
      if (a === 192 && b === 168) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
      if (a === 100 && b >= 64 && b <= 127) return true;
      if (a >= 224) return true;
    }
    return false;
  }

  /** Google's click-through wrapper (used in Gmail and search) hides the real target in ?q= or ?url=. */
  function unwrapRedirector(u) {
    const host = u.hostname.toLowerCase();
    if ((host === "www.google.com" || host === "google.com") && u.pathname === "/url") {
      const inner = u.searchParams.get("q") || u.searchParams.get("url");
      if (inner) {
        try {
          const target = new URL(inner);
          if (target.protocol === "http:" || target.protocol === "https:") return target;
        } catch {
          return u;
        }
      }
    }
    return u;
  }

  /**
   * The URL the scanner should see: http(s) only, public hosts only, no
   * credentials, no #fragment, at most 2048 characters. Returns null to skip.
   */
  function normalizeUrl(raw, base) {
    if (typeof raw !== "string" || !raw.trim()) return null;
    let u;
    try {
      u = base ? new URL(raw, base) : new URL(raw);
    } catch {
      return null;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    u = unwrapRedirector(u);
    if (isPrivateHost(u.hostname)) return null;
    u.hash = "";
    u.username = "";
    u.password = "";
    const out = u.toString();
    return out.length > MAX_URL_LENGTH ? null : out;
  }

  function hostOf(url) {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch {
      return "";
    }
  }

  function siteOf(host) {
    return String(host || "").toLowerCase().replace(/^www\./, "");
  }

  /**
   * Whether a link on a page gets a badge. Links back to the page's own site,
   * to Robo Deebo itself, and Gmail's own account pages are skipped.
   */
  function linkToCheck(href, pageUrl, apiHost) {
    const url = normalizeUrl(href, pageUrl);
    if (!url) return null;
    const host = hostOf(url);
    const pageHost = hostOf(pageUrl);
    if (apiHost && siteOf(host) === siteOf(apiHost)) return null;
    if (pageHost && siteOf(host) === siteOf(pageHost)) return null;
    if (pageHost === "mail.google.com" && GMAIL_CHROME_HOSTS.includes(host)) return null;
    return url;
  }

  function unknownRecord(reason, now, extra) {
    return Object.assign({ verdict: "unknown", reasons: [reason], summary: reason, destination: "", checkedAt: now }, extra || {});
  }

  /** Turn a /api/scan response into the record the extension caches and shows. */
  function mapScanResponse(status, body, now) {
    const t = typeof now === "number" ? now : Date.now();
    const data = body && typeof body === "object" ? body : {};
    if (status === 429) {
      const retry = Number(data.retryAfterMs);
      return unknownRecord("Robo Deebo is busy. This link will be checked again shortly.", t, { retryAfterMs: Number.isFinite(retry) && retry > 0 ? retry : 60000 });
    }
    if (status === 200 && data.ok === true && (data.verdict === "safe" || data.verdict === "caution" || data.verdict === "avoid")) {
      const flags = Array.isArray(data.redFlags) ? data.redFlags.filter((s) => typeof s === "string") : [];
      const notes = Array.isArray(data.notes) ? data.notes.filter((s) => typeof s === "string") : [];
      const summary = typeof data.confidence === "string" ? data.confidence : "";
      let reasons = flags.length ? flags : notes;
      if (!reasons.length) reasons = summary ? [summary] : [];
      return {
        verdict: data.verdict,
        reasons: reasons.slice(0, 8),
        summary,
        destination: typeof data.destination === "string" ? data.destination : "",
        checkedAt: t,
      };
    }
    const error = typeof data.error === "string" && data.error ? data.error : "The scanner could not check this link right now.";
    return unknownRecord(error, t);
  }

  /** Label, colour, symbol and hover text for a badge. */
  function badgeView(record) {
    const verdict = record && VERDICTS[record.verdict] ? record.verdict : "pending";
    const look = VERDICTS[verdict];
    const lines = ["Robo Deebo: " + look.label];
    if (verdict === "pending") lines.push("Checking this link\u2026");
    const reasons = record && Array.isArray(record.reasons) ? record.reasons.slice(0, 4) : [];
    for (const r of reasons) lines.push("\u2022 " + r);
    if (record && record.destination && verdict !== "pending") lines.push("Goes to: " + record.destination);
    return { verdict, label: look.label, color: look.color, symbol: look.symbol, title: lines.join("\n") };
  }

  function ttlFor(verdict) {
    return TTL_MS[verdict] || TTL_MS.unknown;
  }

  /** Verdict cache keyed by normalized URL, with per-verdict expiry and a size cap. */
  function createCache(entries, options) {
    const max = (options && options.max) || CACHE_MAX;
    const map = new Map();
    if (entries && typeof entries === "object") {
      for (const [url, rec] of Object.entries(entries)) {
        if (rec && typeof rec.checkedAt === "number" && typeof rec.verdict === "string") map.set(url, rec);
      }
    }
    return {
      get(url, now) {
        const rec = map.get(url);
        if (!rec) return null;
        if (now - rec.checkedAt >= ttlFor(rec.verdict)) {
          map.delete(url);
          return null;
        }
        return rec;
      },
      set(url, rec) {
        map.delete(url);
        map.set(url, rec);
        while (map.size > max) map.delete(map.keys().next().value);
      },
      prune(now) {
        for (const [url, rec] of map) if (now - rec.checkedAt >= ttlFor(rec.verdict)) map.delete(url);
      },
      toJSON() {
        return Object.fromEntries(map);
      },
      get size() {
        return map.size;
      },
    };
  }

  /** Token bucket mirroring the server's limiter. take() says whether to send now or how long to wait. */
  function createBucket(config, now) {
    let tokens = config.capacity;
    let last = typeof now === "number" ? now : Date.now();
    return {
      take(at) {
        const t = typeof at === "number" ? at : Date.now();
        tokens = Math.min(config.capacity, tokens + ((t - last) / 1000) * config.refillPerSec);
        last = t;
        if (tokens >= 1) {
          tokens -= 1;
          return { ok: true, waitMs: 0 };
        }
        return { ok: false, waitMs: Math.ceil(((1 - tokens) / config.refillPerSec) * 1000) };
      },
    };
  }

  /**
   * Event sent to the dashboard for a fresh scan. Only the host is included,
   * never the full address, page text or any other content.
   */
  function eventForScan(record, pageUrl) {
    if (!record || (record.verdict !== "safe" && record.verdict !== "caution" && record.verdict !== "avoid")) return null;
    const host = hostOf(record.destination || pageUrl || "");
    if (!host || isPrivateHost(host)) return null;
    return {
      type: "scan",
      verdict: record.verdict,
      host: host.slice(0, 253),
      at: typeof record.checkedAt === "number" ? record.checkedAt : Date.now(),
    };
  }

  /** Event sent when a warning page stops (or warns about) an Avoid site. */
  function blockEvent(url, at, blocked) {
    const host = hostOf(url);
    if (!host || isPrivateHost(host)) return null;
    return {
      type: blocked === true ? "block" : "warning",
      verdict: "avoid",
      host: host.slice(0, 253),
      at: typeof at === "number" ? at : Date.now(),
    };
  }

  /** Pro comes only from the signed-in session on robodeebo.online. Anything else is not Pro. */
  function parseProStatus(status, body) {
    return status === 200 && !!body && body.ok === true && body.signedIn === true && body.pro === true;
  }

  /** Auto-block needs the setting on and an active Pro pass. */
  function autoBlockActive(settingOn, pro) {
    return settingOn === true && pro === true;
  }

  root.RoboDeeboCore = Object.freeze({
    VERDICTS,
    TTL_MS,
    CACHE_MAX,
    RATE,
    PRIORITY,
    isPrivateHost,
    normalizeUrl,
    hostOf,
    siteOf,
    linkToCheck,
    mapScanResponse,
    eventForScan,
    blockEvent,
    badgeView,
    ttlFor,
    createCache,
    createBucket,
    parseProStatus,
    autoBlockActive,
  });
})(globalThis);
