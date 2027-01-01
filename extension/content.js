// Robo Deebo content script: finds links, asks the service worker for their
// verdicts and draws a small Safe / Caution / Avoid badge after each one.
// It sends link URLs only, never page text.
(function () {
  "use strict";
  if (window.top !== window || globalThis.__roboDeeboContent) return;
  globalThis.__roboDeeboContent = true;

  const Core = globalThis.RoboDeeboCore;
  const API_HOST = Core.hostOf(globalThis.RoboDeeboConfig.apiBase);
  const FLUSH_MS = 400;
  const SCAN_DOM_MS = 500;

  const badgesByUrl = new Map(); // url -> Set<badge host element>
  const records = new Map(); // url -> record
  const anchorUrl = new WeakMap(); // anchor -> url
  const requested = new Set(); // urls already sent to the worker this page
  let pending = new Set();
  let flushTimer = null;

  const STYLE =
    ":host{all:initial;display:inline-block;vertical-align:middle;margin-left:4px}" +
    ".b{display:inline-flex;align-items:center;gap:3px;font:700 10px/1 system-ui,-apple-system,Segoe UI,sans-serif;" +
    "color:#fff;border-radius:999px;padding:2px 6px 2px 5px;letter-spacing:.02em;cursor:help;white-space:nowrap;" +
    "box-shadow:0 0 0 1px rgba(0,0,0,.25)}" +
    ".s{font-size:10px}";

  function makeBadge(url) {
    const host = document.createElement("robodeebo-badge");
    host.setAttribute("data-robodeebo-url", url);
    const shadow = host.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = STYLE;
    const pill = document.createElement("span");
    pill.className = "b";
    const sym = document.createElement("span");
    sym.className = "s";
    const text = document.createElement("span");
    pill.append(sym, text);
    shadow.append(style, pill);
    paint(host, records.get(url) || null);
    return host;
  }

  function paint(host, record) {
    const view = Core.badgeView(record);
    const pill = host.shadowRoot.querySelector(".b");
    pill.style.background = view.color;
    pill.firstChild.textContent = view.symbol;
    pill.lastChild.textContent = view.label;
    host.title = view.title;
    host.setAttribute("aria-label", view.title);
    host.setAttribute("data-verdict", view.verdict);
  }

  function apply(url, record) {
    records.set(url, record);
    const set = badgesByUrl.get(url);
    if (!set) return;
    for (const host of set) {
      if (host.isConnected) paint(host, record);
      else set.delete(host);
    }
  }

  function attach(anchor, url) {
    const next = anchor.nextElementSibling;
    if (next && next.tagName === "ROBODEEBO-BADGE") return;
    const host = makeBadge(url);
    anchor.insertAdjacentElement("afterend", host);
    if (!badgesByUrl.has(url)) badgesByUrl.set(url, new Set());
    badgesByUrl.get(url).add(host);
  }

  function request(url, anchor) {
    if (anchor) attach(anchor, url);
    if (records.has(url) || requested.has(url)) return;
    pending.add(url);
    if (!flushTimer) flushTimer = setTimeout(flush, FLUSH_MS);
  }

  function flush(priority) {
    flushTimer = null;
    const urls = [...pending];
    pending = new Set();
    if (!urls.length) return Promise.resolve();
    for (const u of urls) requested.add(u);
    return chrome.runtime
      .sendMessage({ type: "check-links", urls, priority })
      .then((res) => {
        if (res && res.known) for (const [u, rec] of Object.entries(res.known)) apply(u, rec);
      })
      .catch(() => {
        for (const u of urls) requested.delete(u);
      });
  }

  const visible = new IntersectionObserver(
    (entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        visible.unobserve(e.target);
        const url = anchorUrl.get(e.target);
        if (url) request(url, e.target);
      }
    },
    { rootMargin: "200px" },
  );

  function collect() {
    const found = [];
    for (const a of document.querySelectorAll("a[href]:not([data-robodeebo])")) {
      a.setAttribute("data-robodeebo", "");
      const url = Core.linkToCheck(a.getAttribute("href"), location.href, API_HOST);
      if (!url) continue;
      anchorUrl.set(a, url);
      found.push(a);
      visible.observe(a);
    }
    return found;
  }

  let domTimer = null;
  const mutations = new MutationObserver(() => {
    if (domTimer) return;
    domTimer = setTimeout(() => {
      domTimer = null;
      collect();
    }, SCAN_DOM_MS);
  });

  collect();
  if (document.body) mutations.observe(document.body, { childList: true, subtree: true });

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg) return false;
    if (msg.type === "verdict" && typeof msg.url === "string") {
      apply(msg.url, msg.record);
      return false;
    }
    if (msg.type === "scan-page") {
      collect();
      const urls = new Set();
      for (const a of document.querySelectorAll("a[data-robodeebo]")) {
        const url = anchorUrl.get(a);
        if (!url) continue;
        urls.add(url);
        requested.delete(url);
        records.delete(url);
        attach(a, url);
        pending.add(url);
      }
      if (flushTimer) clearTimeout(flushTimer);
      flush(Core.PRIORITY.pageLinks).then(() => sendResponse({ ok: true, url: location.href, links: urls.size }));
      return true;
    }
    if (msg.type === "page-summary") {
      const counts = { safe: 0, caution: 0, avoid: 0, pending: 0, unknown: 0 };
      const seen = new Set();
      for (const [url, set] of badgesByUrl) {
        if (![...set].some((h) => h.isConnected) || seen.has(url)) continue;
        seen.add(url);
        const rec = records.get(url);
        counts[rec && counts[rec.verdict] !== undefined ? rec.verdict : "pending"] += 1;
      }
      sendResponse({ ok: true, url: location.href, counts });
      return false;
    }
    return false;
  });
})();
