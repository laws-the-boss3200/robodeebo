import { chromium } from "playwright";
import fs from "node:fs";

const BASE = "http://127.0.0.1:4100";
const OUT = "/workspace/chats/0d0a28ba44243c675aca7ff6/artifacts";
fs.mkdirSync(OUT, { recursive: true });

const pages = [
  ["/", "landing"],
  ["/dashboard", "dashboard-signed-out"],
  ["/signup", "signup"],
  ["/login", "login"],
  ["/threat-engine", "threat-engine"],
  ["/privacy", "privacy"],
  ["/ecosystem", "ecosystem"],
];

const viewports = [
  ["desktop", { width: 1440, height: 900 }],
  ["mobile", { width: 390, height: 844 }],
];

const report = { console: [], pageErrors: [], failedRequests: [], brokenImages: [], overflow: [], links: [], contrast: [], forms: {}, shots: [] };

function attach(page, label) {
  page.on("console", (m) => {
    if (m.type() === "error") report.console.push(`${label}: ${m.text().slice(0, 300)}`);
  });
  page.on("pageerror", (e) => report.pageErrors.push(`${label}: ${String(e).slice(0, 300)}`));
  page.on("requestfailed", (r) => {
    const err = r.failure()?.errorText ?? "";
    if (!/ERR_ABORTED/.test(err)) report.failedRequests.push(`${label}: ${r.url()} ${err}`);
  });
}

async function audit(page, label) {
  const broken = await page.$$eval("img", (imgs) =>
    imgs.filter((i) => i.complete && i.naturalWidth === 0).map((i) => i.getAttribute("src") || "(no src)"),
  );
  if (broken.length) report.brokenImages.push(`${label}: ${broken.join(", ")}`);

  const overflow = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, inner: window.innerWidth }));
  if (overflow.scroll > overflow.inner + 1) report.overflow.push(`${label}: scrollWidth ${overflow.scroll} > ${overflow.inner}`);

  const contrast = await page.evaluate(() => {
    const parse = (c) => {
      const m = c.match(/rgba?\(([^)]+)\)/);
      if (!m) return null;
      const [r, g, b, a = "1"] = m[1].split(",").map((n) => Number(n.trim()));
      return { r, g, b, a };
    };
    const lum = ({ r, g, b }) => {
      const f = (v) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      };
      return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
    };
    const bgOf = (el) => {
      let node = el;
      while (node && node !== document.documentElement) {
        const c = parse(getComputedStyle(node).backgroundColor);
        if (c && c.a > 0.6) return c;
        node = node.parentElement;
      }
      return { r: 6, g: 8, b: 15, a: 1 };
    };
    const ratio = (a, b) => {
      const l1 = lum(a);
      const l2 = lum(b);
      const hi = Math.max(l1, l2);
      const lo = Math.min(l1, l2);
      return (hi + 0.05) / (lo + 0.05);
    };
    const samples = [
      ["h1", "h1"],
      ["h2", "h2"],
      ["lead", ".hero-lead"],
      ["eyebrow", ".eyebrow"],
      ["nav link", ".nav-links a"],
      ["card body", ".card p"],
      ["policy body", ".policy p"],
      ["primary button", ".btn-primary"],
      ["footer link", ".footer a"],
    ];
    const out = [];
    for (const [name, sel] of samples) {
      const el = document.querySelector(sel);
      if (!el) continue;
      const fg = parse(getComputedStyle(el).color);
      const size = parseFloat(getComputedStyle(el).fontSize);
      const weight = Number(getComputedStyle(el).fontWeight) || 400;
      const large = size >= 24 || (size >= 18.66 && weight >= 700);
      if (!fg) continue;
      const r = ratio(fg, bgOf(el));
      out.push({ name, ratio: Number(r.toFixed(2)), large, size, ok: r >= (large ? 3 : 4.5) });
    }
    return out;
  });
  report.contrast.push(...contrast.map((c) => ({ page: label, ...c })));
}

const browser = await chromium.launch({
  args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage", "--disable-gpu", "--disable-software-rasterizer"],
  ...(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {}),
});

for (const [vpName, viewport] of viewports) {
  const ctx = await browser.newContext({ viewport, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  for (const [path, name] of pages) {
    const label = `${name}-${vpName}`;
    attach(page, label);
    const res = await page.goto(BASE + path, { waitUntil: "load" });
    await page.waitForTimeout(1500);
    await audit(page, label);
    const file = `${OUT}/${label}.png`;
    await page.screenshot({ path: file, fullPage: true });
    report.shots.push({ label, status: res?.status(), file });
  }
  await ctx.close();
}

{
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  await page.goto(BASE + "/", { waitUntil: "load" });
  const hrefs = await page.$$eval("a[href]", (as) => [...new Set(as.map((a) => a.getAttribute("href")))]);
  for (const href of hrefs) {
    if (!href || href.startsWith("mailto:")) continue;
    const url = href.startsWith("http") ? href : BASE + (href.startsWith("/") ? href : "/" + href);
    try {
      const r = await ctx.request.get(url, { maxRedirects: 3 });
      report.links.push({ href, status: r.status(), ok: r.status() < 400 });
    } catch (e) {
      report.links.push({ href, status: "ERR", ok: false, error: String(e).slice(0, 120) });
    }
  }
  await ctx.close();
}

{
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 950 } });
  const page = await ctx.newPage();
  attach(page, "signup-flow");
  await page.goto(BASE + "/signup", { waitUntil: "load" });
  const email = `design${Date.now()}@example.com`;
  await page.fill('input[autocomplete="name"]', "Design Check");
  await page.fill('input[type="email"]', email);
  await page.fill('input[type="password"]', "correct horse battery");
  await Promise.all([page.waitForURL("**/dashboard", { timeout: 20000 }), page.click('button[type="submit"]')]);
  await page.waitForTimeout(1200);
  report.forms.signup = { ok: page.url().includes("/dashboard"), email };
  await page.screenshot({ path: `${OUT}/dashboard-authed-desktop.png`, fullPage: true });
  report.shots.push({ label: "dashboard-authed-desktop", status: 200, file: `${OUT}/dashboard-authed-desktop.png` });

  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${OUT}/dashboard-authed-mobile.png`, fullPage: true });
  report.shots.push({ label: "dashboard-authed-mobile", status: 200, file: `${OUT}/dashboard-authed-mobile.png` });

  const tabs = await page.$$eval('[role="tab"]', (t) => t.map((x) => x.textContent?.trim()));
  report.forms.tabs = tabs;

  await page.click('button:has-text("Security checks")');
  await page.waitForTimeout(1200);
  await page.screenshot({ path: `${OUT}/dashboard-checks-mobile.png`, fullPage: true });
  report.shots.push({ label: "dashboard-checks-mobile", status: 200, file: `${OUT}/dashboard-checks-mobile.png` });
  await ctx.close();
}

{
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  attach(page, "login-form");
  await page.goto(BASE + "/login", { waitUntil: "load" });
  report.forms.loginFormInputs = await page.$$eval("form input", (i) => i.length);
  await ctx.close();
}

await browser.close();
fs.writeFileSync(`${OUT}/design-audit.json`, JSON.stringify(report, null, 2));

console.log(
  JSON.stringify(
    {
      shots: report.shots.map((s) => `${s.label} ${s.status}`),
      consoleErrors: report.console,
      pageErrors: report.pageErrors,
      failedRequests: report.failedRequests,
      brokenImages: report.brokenImages,
      overflow: report.overflow,
      badLinks: report.links.filter((l) => !l.ok),
      linkCount: report.links.length,
      contrastFails: report.contrast.filter((c) => !c.ok),
      contrastSamples: report.contrast.length,
      forms: report.forms,
    },
    null,
    2,
  ),
);
