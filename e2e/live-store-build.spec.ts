// The store build, unchanged, talking straight to the live scanner.
import { expect, test, type BrowserContext } from "@playwright/test";
import { join } from "node:path";
import { packExtension } from "../scripts/pack-extension";
import { badge, launchWithExtension, SHOT_DIR } from "./helpers";
import { GOOGLE, MALWARE, startServer, type TestServer } from "./server";

let server: TestServer;
let context: BrowserContext;

test.beforeAll(async () => {
  const built = packExtension({ out: ".extension-build", zipPath: "public/downloads/robodeebo-extension.zip" });
  server = await startServer(4598);
  ({ context } = await launchWithExtension(built.out));
});

test.afterAll(async () => {
  await context?.close();
  await server?.close();
});

test("store build badges links from the live scanner: Google Safe, malware test page Avoid", async () => {
  const page = await context.newPage();
  await page.goto(server.base + "/test.html");
  await expect(badge(page, GOOGLE)).toHaveAttribute("data-verdict", "safe", { timeout: 45_000 });
  await expect(badge(page, MALWARE)).toHaveAttribute("data-verdict", "avoid", { timeout: 45_000 });
  await expect(page.locator("robodeebo-badge")).toHaveCount(2);
  expect(await badge(page, MALWARE).getAttribute("title")).toMatch(/Robo Deebo: Avoid\n• /);
  await page.locator("ul").screenshot({ path: join(SHOT_DIR, "badges-live.png") });
});
