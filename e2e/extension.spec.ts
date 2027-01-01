// Test build: scans are forwarded to the live scanner through a local server,
// which also plays robodeebo.online's session endpoint so Pro can be switched.
import { expect, test, type BrowserContext, type Page, type Worker } from "@playwright/test";
import { join } from "node:path";
import { packExtension } from "../scripts/pack-extension";
import { badge, launchWithExtension, SHOT_DIR } from "./helpers";
import { GOOGLE, MALWARE, PHISHING, startServer, type TestServer } from "./server";

// Minimal shape of the extension APIs used inside evaluate() callbacks.
declare const chrome: {
  tabs: { query(q: object): Promise<{ id?: number; url?: string }[]> };
  runtime: { sendMessage(msg: object): Promise<{ ok: boolean; error?: string }> };
};

const PORT = 4599;
let server: TestServer;
let context: BrowserContext;
let worker: Worker;
let extensionId: string;
let page: Page;

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  const built = packExtension({ out: ".extension-test", zipPath: "", apiBase: "http://127.0.0.1:" + PORT });
  server = await startServer(PORT);
  ({ context, worker, extensionId } = await launchWithExtension(built.out));
  page = await context.newPage();
});

test.afterAll(async () => {
  await context?.close();
  await server?.close();
});

const warningUrl = () => "chrome-extension://" + extensionId + "/warning.html";

async function open(url: string) {
  // The extension swaps the tab to its warning page mid-navigation, which aborts goto.
  await page.goto(url).catch(() => undefined);
}

async function untilUrl(match: (url: string) => boolean) {
  // Polls instead of waitForURL: the swapped-out navigation reports ERR_ABORTED.
  await expect.poll(() => match(page.url()), { timeout: 30_000 }).toBe(true);
  await page.waitForLoadState("domcontentloaded").catch(() => undefined);
}

async function tabIdOf(urlPrefix: string): Promise<number> {
  return worker.evaluate(async (prefix) => {
    const tabs = await chrome.tabs.query({});
    const tab = tabs.find((t) => (t.url || "").startsWith(prefix));
    return tab?.id ?? -1;
  }, urlPrefix);
}

test("badges: Google is Safe, the malware test page is Avoid, skipped links get none", async () => {
  await page.goto(server.base + "/test.html");
  await expect(badge(page, GOOGLE)).toHaveAttribute("data-verdict", "safe", { timeout: 45_000 });
  await expect(badge(page, MALWARE)).toHaveAttribute("data-verdict", "avoid", { timeout: 45_000 });
  await expect(page.locator("#same robodeebo-badge")).toHaveCount(0);
  await expect(page.locator("#mail robodeebo-badge")).toHaveCount(0);
  const title = await badge(page, MALWARE).getAttribute("title");
  expect(title).toContain("Robo Deebo: Avoid");
  expect(title).toMatch(/• .+/);
  expect(await badge(page, GOOGLE).getAttribute("title")).toContain("Robo Deebo: Safe");

  // Only URLs were sent: every request body is exactly { url }, and no page text.
  expect(server.scanBodies.length).toBeGreaterThanOrEqual(2);
  for (const body of server.scanBodies) {
    expect(Object.keys(body as object)).toEqual(["url"]);
    expect(JSON.stringify(body)).not.toContain("TOP-SECRET");
  }
  await page.locator("ul").screenshot({ path: join(SHOT_DIR, "badges.png") });

  // Verdicts are cached: a reload scans nothing new.
  const before = server.scanBodies.length;
  await page.reload();
  await expect(badge(page, MALWARE)).toHaveAttribute("data-verdict", "avoid", { timeout: 10_000 });
  await expect(badge(page, GOOGLE)).toHaveAttribute("data-verdict", "safe");
  expect(server.scanBodies.length).toBe(before);
});

test("warning page stops the malware URL, Go back returns, Proceed anyway lets you through", async () => {
  await page.goto(server.base + "/test.html");
  await open(MALWARE);
  await untilUrl((u) => u.startsWith(warningUrl()));
  await expect(page.locator("h1")).toHaveText("Robo Deebo stopped this site.");
  await expect(page.locator("#url")).toHaveText(MALWARE);
  await expect(page.locator("#reasons li").first()).not.toBeEmpty();
  await expect(page.locator("#proceed")).toBeVisible();
  await page.screenshot({ path: join(SHOT_DIR, "warning.png") });

  await page.locator("#back").click();
  await untilUrl((u) => u === server.base + "/test.html");

  await open(MALWARE);
  await untilUrl((u) => u.startsWith(warningUrl()));
  await page.locator("#proceed").click();
  await untilUrl((u) => u === MALWARE);
  expect(page.url()).toBe(MALWARE);
});

test("popup: Scan this page reports the page and its links", async () => {
  await page.goto(server.base + "/test.html");
  const tabId = await tabIdOf(server.base + "/test.html");
  expect(tabId).toBeGreaterThan(0);
  const popup = await context.newPage();
  await popup.setViewportSize({ width: 340, height: 440 });
  await popup.goto("chrome-extension://" + extensionId + "/popup.html?tab=" + tabId);
  await popup.locator("#scan").click();
  await expect(popup.locator("#links")).toHaveText("2 links on this page are being checked.", { timeout: 20_000 });
  // The test page lives on 127.0.0.1, which the extension never sends anywhere.
  await expect(popup.locator("#verdict")).toContainText("Not checked");
  await expect(popup.locator("#reasons")).toContainText("only checks public");
  await popup.screenshot({ path: join(SHOT_DIR, "popup.png"), animations: "disabled" });

  // On a public page the page itself gets a verdict.
  await page.goto(GOOGLE);
  // Same tab as before (the extension has no "tabs" permission, so it can't read Google's URL from the tab list).
  await popup.goto("chrome-extension://" + extensionId + "/popup.html?tab=" + tabId);
  await popup.locator("#scan").click();
  await expect(popup.locator("#verdict")).toContainText("Safe", { timeout: 45_000 });
  await popup.screenshot({ path: join(SHOT_DIR, "popup-safe.png"), animations: "disabled" });
  await popup.close();
});

test("auto-block toggle: refused without Pro; with Pro, Avoid sites are blocked with no way through", async () => {
  const popup = await context.newPage();
  await popup.setViewportSize({ width: 340, height: 440 });
  const popupUrl = "chrome-extension://" + extensionId + "/popup.html";

  server.setPro(false);
  await popup.goto(popupUrl);
  await popup.locator(".toggle").click();
  await expect(popup.locator("#pro-note")).toContainText("part of Robo Deebo Pro");
  await expect(popup.locator("#autoblock")).not.toBeChecked();
  await popup.screenshot({ path: join(SHOT_DIR, "popup-pro-required.png"), animations: "disabled" });

  server.setPro(true);
  await popup.locator(".toggle").click();
  await expect(popup.locator("#autoblock")).toBeChecked();
  await expect(popup.locator("#pro-note")).toContainText("On.");
  await popup.screenshot({ path: join(SHOT_DIR, "popup-autoblock-on.png"), animations: "disabled" });
  await popup.reload();
  await expect(popup.locator("#autoblock")).toBeChecked();

  await page.goto(server.base + "/test.html");
  await open(PHISHING);
  await untilUrl((u) => u.startsWith(warningUrl()));
  await expect(page.locator("h1")).toHaveText("Robo Deebo blocked this site.");
  await expect(page.locator("#proceed")).toHaveCount(0);
  await expect(page.locator("#blocked-note")).toBeVisible();
  await page.screenshot({ path: join(SHOT_DIR, "warning-autoblock.png") });

  // A forged proceed message is refused while auto-block is on.
  const forged = await page.evaluate((u) => chrome.runtime.sendMessage({ type: "proceed", url: u }), PHISHING);
  expect(forged.ok).toBe(false);

  // Turning it off brings Proceed anyway back.
  await popup.locator(".toggle").click();
  await expect(popup.locator("#autoblock")).not.toBeChecked();
  await page.goto(server.base + "/test.html");
  await open(PHISHING);
  await untilUrl((u) => u.startsWith(warningUrl()));
  await expect(page.locator("#proceed")).toBeVisible();
  await popup.close();
});
