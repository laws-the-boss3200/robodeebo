import { defineConfig } from "@playwright/test";

// Loads the unpacked extension in Chromium. Talks to the live scanner at
// www.robodeebo.online, so it is run on demand (npm run test:extension), not in CI.
export default defineConfig({
  testDir: ".",
  testMatch: /.*\.spec\.ts$/,
  timeout: 120_000,
  workers: 1,
  fullyParallel: false,
  retries: 0,
  reporter: [["list"]],
  outputDir: "../test-results",
});
