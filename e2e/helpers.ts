import { chromium, type BrowserContext, type Page, type Worker } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { join } from "node:path";

export const SHOT_DIR = process.env.SHOT_DIR || join(__dirname, "..", "test-results", "shots");
mkdirSync(SHOT_DIR, { recursive: true });

export async function launchWithExtension(extensionPath: string): Promise<{ context: BrowserContext; worker: Worker; extensionId: string }> {
  const context = await chromium.launchPersistentContext("", {
    channel: "chromium",
    headless: process.env.HEADLESS === "1",
    viewport: { width: 1100, height: 720 },
    args: ["--disable-extensions-except=" + extensionPath, "--load-extension=" + extensionPath],
  });
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
  const extensionId = new URL(worker.url()).host;
  return { context, worker, extensionId };
}

export function badge(page: Page, url: string) {
  return page.locator('robodeebo-badge[data-robodeebo-url="' + url + '"]');
}
