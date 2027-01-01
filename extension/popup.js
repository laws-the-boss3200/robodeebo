// Popup: "Scan this page" and the Pro auto-block toggle.
(function () {
  "use strict";
  const Core = globalThis.RoboDeeboCore;
  const $ = (id) => document.getElementById(id);
  const scanBtn = $("scan");
  const toggle = $("autoblock");

  async function targetTab() {
    // ?tab=<id> lets the automated tests point the popup at a specific tab.
    const forced = Number(new URLSearchParams(location.search).get("tab"));
    if (Number.isInteger(forced) && forced > 0) return chrome.tabs.get(forced);
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return tab;
  }

  function notice(text) {
    const el = $("notice");
    el.textContent = text || "";
    el.hidden = !text;
  }

  function showRecord(url, record, links) {
    const view = Core.badgeView(record);
    const chip = $("verdict");
    chip.className = "chip chip-" + view.verdict;
    chip.textContent = view.symbol + " " + view.label;
    $("host").textContent = Core.hostOf(url);
    const list = $("reasons");
    list.replaceChildren();
    for (const r of (record && record.reasons) || []) {
      const li = document.createElement("li");
      li.textContent = r;
      list.append(li);
    }
    $("links").textContent = typeof links === "number" ? (links === 1 ? "1 link on this page is being checked." : links + " links on this page are being checked.") : "";
    $("result").hidden = false;
  }

  scanBtn.addEventListener("click", async () => {
    notice("");
    scanBtn.disabled = true;
    scanBtn.textContent = "Scanning\u2026";
    try {
      const tab = await targetTab();
      if (!tab || typeof tab.id !== "number") throw new Error("no tab");
      let page;
      try {
        page = await chrome.tabs.sendMessage(tab.id, { type: "scan-page" });
      } catch {
        page = null;
      }
      if (!page || !page.ok) {
        notice("Robo Deebo can't read this tab. Open a regular web page, or reload this tab once after installing, then try again.");
        $("result").hidden = true;
        return;
      }
      showRecord(page.url, null, page.links);
      const res = await chrome.runtime.sendMessage({ type: "check-url", url: page.url });
      if (res && res.ok) showRecord(res.url, res.record, page.links);
      else showRecord(page.url, Core.mapScanResponse(0, { error: (res && res.error) || "This page can't be scanned." }), page.links);
    } catch {
      notice("Something went wrong. Try again in a moment.");
    } finally {
      scanBtn.disabled = false;
      scanBtn.textContent = "Scan this page";
    }
  });

  toggle.addEventListener("change", async () => {
    const want = toggle.checked;
    toggle.disabled = true;
    const note = $("pro-note");
    try {
      const res = await chrome.runtime.sendMessage({ type: "set-auto-block", enabled: want });
      toggle.checked = !!(res && res.autoBlock);
      note.textContent = res && res.ok ? (res.autoBlock ? "On. Avoid sites are blocked." : "Off. You'll get a warning with the option to proceed.") : (res && res.error) || "Couldn't change this right now.";
      note.hidden = false;
    } finally {
      toggle.disabled = false;
    }
  });

  chrome.runtime.sendMessage({ type: "get-settings" }).then((s) => {
    if (s && s.ok) toggle.checked = s.active === true;
  });
})();
