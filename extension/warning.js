// Warning page shown instead of a site rated Avoid.
(function () {
  "use strict";
  const params = new URLSearchParams(location.search);
  const url = params.get("url") || "";
  const from = params.get("from") || "";
  const blocked = params.get("blocked") === "1";
  const $ = (id) => document.getElementById(id);

  $("url").textContent = url || "(unknown address)";
  if (blocked) {
    $("proceed").remove();
    $("blocked-note").hidden = false;
    $("title").textContent = "Robo Deebo blocked this site.";
  }

  function fillReasons(record) {
    const list = $("reasons");
    list.replaceChildren();
    const reasons = record && Array.isArray(record.reasons) && record.reasons.length ? record.reasons : ["A hard red flag was found when this address was scanned."];
    for (const r of reasons) {
      const li = document.createElement("li");
      li.textContent = r;
      list.append(li);
    }
  }
  fillReasons(null);
  if (url) chrome.runtime.sendMessage({ type: "get-verdict", url }).then((res) => res && res.record && fillReasons(res.record));

  function showError(text) {
    $("error").textContent = text;
    $("error").hidden = false;
  }

  $("back").addEventListener("click", () => {
    chrome.runtime.sendMessage({ type: "go-back", from });
  });

  const proceed = $("proceed");
  if (proceed) {
    proceed.addEventListener("click", async () => {
      const res = await chrome.runtime.sendMessage({ type: "proceed", url });
      if (!res || !res.ok) {
        showError((res && res.error) || "Couldn't open that site.");
        if (res && /Auto-block/.test(res.error || "")) proceed.remove();
      }
    });
  }
})();
