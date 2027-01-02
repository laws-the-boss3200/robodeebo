import { defineConfig } from "@playwright/test";

// Browser tests for the standalone security app pages. They run against a local
// server (npm run dev on port 4097 by default) and never touch production.
// Start the server first, then run: npm run test:security
const baseURL = process.env.E2E_BASE_URL || "http://127.0.0.1:4097";

export default defineConfig({
  testDir: ".",
  testMatch: /security-app\.spec\.ts$/,
  timeout: 90_000,
  workers: 1,
  fullyParallel: false,
  retries: 0,
  reporter: [["list"]],
  outputDir: "../test-results/security",
  expect: { timeout: 20_000 },
  use: {
    baseURL,
    headless: true,
    screenshot: "off",
    trace: "off",
  },
  projects: [
    { name: "desktop", use: { viewport: { width: 1280, height: 800 } } },
    { name: "mobile", use: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true } },
  ],
});
