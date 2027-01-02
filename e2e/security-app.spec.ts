import { expect, test, type Page, type TestInfo } from "@playwright/test";
import crypto from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { deflateSync } from "node:zlib";
import QRCode from "qrcode";

const SHOT_DIR = join(__dirname, "..", "screenshots", "security");
mkdirSync(SHOT_DIR, { recursive: true });

let counter = 0;

function nextIp(): string {
  counter += 1;
  return `198.51.100.${(counter % 200) + 10}`;
}

async function shot(page: Page, testInfo: TestInfo, name: string): Promise<void> {
  await page.screenshot({ path: join(SHOT_DIR, `${name}-${testInfo.project.name}.png`), fullPage: true });
}

/** Create a fresh account through the real signup route; the browser context keeps the session cookies. */
async function signup(page: Page): Promise<string> {
  counter += 1;
  const email = `e2e-${Date.now()}-${counter}@example.com`;
  const res = await page.request.post("/api/auth/signup", {
    headers: { "x-real-ip": nextIp() },
    data: { name: "E2E Tester", email, password: "correct horse battery" },
  });
  expect(res.status(), await res.text()).toBe(201);
  return email;
}

/** Role=alert elements in the page content, excluding Next's empty route announcer. */
function alerts(page: Page) {
  return page.locator('[role="alert"]').filter({ hasText: /\S/ });
}

/** Call an API route from inside the page so the browser sends the session cookies. */
async function browserPost(page: Page, path: string, data: unknown): Promise<{ status: number; text: string }> {
  return page.evaluate(
    async (input) => {
      const res = await fetch(input.path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(input.data) });
      return { status: res.status, text: await res.text() };
    },
    { path, data },
  );
}

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of buf) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/** A valid plain white PNG with no QR code in it. */
function blankPng(width = 96, height = 96): Buffer {
  const chunk = (type: string, data: Buffer): Buffer => {
    const typeAndData = Buffer.concat([Buffer.from(type, "ascii"), data]);
    const out = Buffer.alloc(8 + data.length + 4);
    out.writeUInt32BE(data.length, 0);
    typeAndData.copy(out, 4);
    out.writeUInt32BE(crc32(typeAndData), 8 + data.length);
    return out;
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const rows: Buffer[] = [];
  for (let y = 0; y < height; y++) rows.push(Buffer.concat([Buffer.from([0]), Buffer.alloc(width * 3, 0xff)]));
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(Buffer.concat(rows))),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

function reportFixture() {
  return {
    ok: true,
    domain: "example.com",
    finalUrl: "https://example.com/",
    checkedAt: Date.now(),
    https: {
      usesHttps: true,
      certificate: { ok: true, issuer: "Example CA", validTo: "2027-06-01T00:00:00.000Z", daysLeft: 151, detail: "valid certificate" },
    },
    headers: {
      findings: [
        { id: "hsts", label: "Strict-Transport-Security", state: "pass", value: "max-age=31536000", detail: "Long-lived HSTS is set.", fix: null },
        { id: "csp", label: "Content-Security-Policy", state: "fail", value: null, detail: "No Content-Security-Policy header was sent.", fix: "Add a Content-Security-Policy header that allows only the scripts and styles your site needs." },
      ],
      passed: 4,
      total: 5,
      grade: "B",
      summary: "4 of 5 recommended headers are set. 1 needs work.",
      raw: {},
    },
    domainAge: { source: "rdap", ageDays: 11000, createdAt: "1995-08-14T04:00:00.000Z", registrar: "RESERVED-Internet Assigned Numbers Authority", detail: "registered 11000 days ago", young: false },
    safeBrowsing: { status: "not_configured", detail: "Google Safe Browsing is not configured on this deployment, so the site was not checked against its list." },
    redirects: { hops: 0, chain: ["https://example.com/"] },
    fixes: ["Add a Content-Security-Policy header that allows only the scripts and styles your site needs."],
    summary: "example.com has 1 header issue(s). Fixes are listed below.",
  };
}

// ---------------------------------------------------------------- overview

test("overview: signed out explains what needs an account and what does not", async ({ page }, testInfo) => {
  await page.goto("/security");
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
  await expect(page.getByText("Sign in to see your security score, alerts and history.")).toBeVisible();
  await expect(page.getByRole("link", { name: "password leak check" })).toHaveAttribute("href", "/security/password");
  await expect(page.getByRole("link", { name: "QR scanner" })).toHaveAttribute("href", "/security/qr");
  // The live-site cop art is on every security page: desktop backdrop, or the phone hero band.
  const cop = page.locator(testInfo.project.name === "mobile" ? ".cop-band img" : ".cop-bg img");
  await expect(cop).toBeVisible();
  await expect(cop).toHaveAttribute("src", "/img/IMG_1888-832.webp");
  await expect.poll(() => cop.evaluate((img) => (img as HTMLImageElement).complete && (img as HTMLImageElement).naturalWidth)).toBeGreaterThan(0);
  const visorMark = await page.locator(".brand-visor").evaluate((el) => getComputedStyle(el).backgroundImage);
  expect(visorMark).toContain("IMG_1887-400.webp");
  await shot(page, testInfo, "01-overview-signed-out");
});

test("overview: signed in with no data shows No score yet and never a fake number", async ({ page }, testInfo) => {
  await signup(page);
  await page.goto("/security");
  const score = page.getByTestId("security-score");
  await expect(score).toContainText("No score yet");
  await expect(score).toContainText("Deebo never shows a made-up number");
  await expect(page.getByRole("heading", { name: "How this score is calculated" })).toBeVisible();
  await expect(page.getByText("The score starts at 100 and subtracts points only for real findings")).toBeVisible();
  await expect(page.getByTestId("alerts-feed")).toContainText("No alerts right now.");
  await expect(page.getByTestId("history-timeline")).toContainText("Nothing recorded yet.");
  await shot(page, testInfo, "02-overview-empty");
});

test("overview: loading state appears while the overview request is in flight", async ({ page }, testInfo) => {
  await signup(page);
  await page.route("**/api/security/overview", async (route) => {
    await new Promise((r) => setTimeout(r, 1500));
    await route.continue();
  });
  await page.goto("/security");
  await expect(page.getByRole("status")).toContainText("Loading your security overview…");
  await shot(page, testInfo, "03-overview-loading");
  await expect(page.getByTestId("security-score")).toContainText("No score yet", { timeout: 15_000 });
});

test("overview: real events produce a score, alerts and history", async ({ page }, testInfo) => {
  const email = await signup(page);
  await page.goto("/security");
  const events = await browserPost(page, "/api/extension/events", {
    events: [
      { type: "block", verdict: "avoid", host: "phish.example" },
      { type: "scan", verdict: "safe", host: "example.com" },
    ],
  });
  expect(events.status, events.text).toBe(200);
  const pw = await browserPost(page, "/api/security/password/record", { strength: 1, pwned: true, breachedCount: 4200 });
  expect(pw.status, pw.text).toBe(200);
  await page.reload();
  await expect(page.getByText(`Signed in as ${email}`)).toBeVisible();
  const score = page.getByTestId("security-score");
  // extension: 1 blocked of 2 checks = -15; compromised password = -20; total 100 - 35 = 65.
  await expect(score).toContainText("65");
  await expect(score).toContainText("Needs attention");
  await expect(score).toContainText("3 recorded event(s) feed this score.");
  await expect(page.getByText("100 − 35 points from 2 area(s) = 65.")).toBeVisible();
  const alerts = page.getByTestId("alerts-feed");
  await expect(alerts).toContainText("Blocked phish.example");
  await expect(alerts).toContainText("Password found in a breach");
  const timeline = page.getByTestId("history-timeline");
  await expect(timeline).toContainText("Extension scan cleared example.com");
  // A normal account never gets the admin badge or owner alerts.
  await expect(page.getByTestId("admin-badge")).toHaveCount(0);
  await expect(page.getByTestId("owner-alerts")).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText("3twobuilder@gmail.com");
  await shot(page, testInfo, "04-overview-data");
});

test("overview: the owner account sees the Admin badge and Owner alerts", async ({ page }, testInfo) => {
  await signup(page);
  // The API test proves the server gives these fields only to 3twobuilder@gmail.com; here the response is mocked to check the UI.
  await page.route("**/api/security/overview", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        ok: true,
        account: { email: "3twobuilder@gmail.com", role: "admin", admin: true },
        owner: {
          email: "3twobuilder@gmail.com",
          role: "admin",
          alertEmail: "3twobuilder@gmail.com",
          alerts: [
            { id: "hibp", severity: "warn", message: "Breach monitoring needs HIBP_API_KEY. Breach checks show as not configured until then." },
            { id: "cron", severity: "danger", message: "The daily breach cron cannot send push alerts until CRON_SECRET is set on Vercel and Convex." },
          ],
        },
        backend: "memory",
        generatedAt: Date.now(),
        score: { score: null, grade: "no_data", gradeLabel: "No data yet", factors: [], explanation: ["The score starts at 100 and subtracts points only for real findings recorded on your account."], hasData: false },
        inputs: {},
        alerts: [],
        timeline: [],
        totalEvents: 0,
        configured: { hibp: false, virustotal: false, push: false },
      }),
    }),
  );
  await page.goto("/security");
  await expect(page.getByTestId("admin-badge")).toHaveText("Admin");
  const ownerPanel = page.getByTestId("owner-alerts");
  await expect(ownerPanel).toContainText("Owner alerts");
  await expect(ownerPanel).toContainText("Admin access");
  await expect(ownerPanel).toContainText("Owner account 3twobuilder@gmail.com. Owner alerts go to 3twobuilder@gmail.com.");
  await expect(ownerPanel).toContainText("Breach monitoring needs HIBP_API_KEY.");
  await expect(ownerPanel).toContainText("CRON_SECRET");
  await shot(page, testInfo, "27-owner-alerts");
});

test("overview: server error shows a message and Try again", async ({ page }, testInfo) => {
  await signup(page);
  await page.route("**/api/security/overview", (route) =>
    route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ ok: false, error: "The security overview is down for this test." }) }),
  );
  await page.goto("/security");
  await expect(alerts(page)).toContainText("The security overview is down for this test.");
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  await shot(page, testInfo, "05-overview-error");
});

// ---------------------------------------------------------------- breach alerts

test("breach: signed out asks to log in", async ({ page }, testInfo) => {
  await page.goto("/security/breach");
  await expect(page.getByText("Sign in to monitor emails you own and get alerts when a new breach appears.")).toBeVisible();
  await expect(page.getByRole("main").getByRole("link", { name: "Log in" })).toHaveAttribute("href", "/login");
  await shot(page, testInfo, "06-breach-signed-out");
});

test("breach: not-configured state, verify the signed-in email, and the check-now refusal", async ({ page }, testInfo) => {
  const email = await signup(page);
  await page.goto("/security/breach");
  const banner = page.getByTestId("hibp-not-configured");
  await expect(banner).toContainText("Breach monitoring isn't configured yet");
  await expect(banner).toContainText("HIBP_API_KEY");
  await expect(page.getByText("No emails monitored yet.")).toBeVisible();

  await page.locator("#breach-email").fill(email);
  await page.getByRole("button", { name: "Add email" }).click();
  await expect(page.getByRole("status")).toContainText("Email verified and added.");
  await expect(page.getByText("Verified (account)")).toBeVisible();
  await expect(page.getByText("Verified · not checked yet")).toBeVisible();

  await page.getByRole("button", { name: "Check now" }).click();
  await expect(alerts(page)).toContainText("isn't configured yet");
  await expect(alerts(page)).toContainText("HIBP_API_KEY");
  await shot(page, testInfo, "07-breach-not-configured");
});

test("breach: another address without a mail transport is refused honestly", async ({ page }) => {
  await signup(page);
  await page.goto("/security/breach");
  await page.locator("#breach-email").fill("someone-else@example.com");
  await page.getByRole("button", { name: "Add email" }).click();
  await expect(alerts(page)).toContainText("isn't configured");
  await expect(alerts(page)).toContainText("RESEND_API_KEY");
  await expect(page.getByText("No emails monitored yet.")).toBeVisible();
});

test("breach: configured state shows real breaches and the emailed code flow", async ({ page }, testInfo) => {
  const email = await signup(page);
  let listMode: "flagged" | "error" = "flagged";
  await page.route("**/api/security/breach-monitors", async (route) => {
    if (route.request().method() === "GET") {
      if (listMode === "error") {
        await route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ ok: false, error: "Breach alerts storage is down for this test." }) });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          configured: true,
          mailConfigured: true,
          accountEmail: email,
          gmailEmail: null,
          monitors: [
            {
              id: "m1",
              email,
              verified: true,
              method: "account",
              createdAt: Date.now() - 86_400_000,
              verifiedAt: Date.now() - 86_400_000,
              lastCheckedAt: Date.now() - 3600_000,
              verdict: "flagged",
              breaches: [{ name: "Adobe", date: "2013-10-04", domain: "adobe.com" }],
              pending: false,
            },
          ],
        }),
      });
      return;
    }
    const body = route.request().postDataJSON() as { email?: string };
    if (body.email === "other@example.com") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          verified: false,
          verification: "code_sent",
          expiresInMinutes: 15,
          monitor: { id: "m2", email: "other@example.com", verified: false, method: "email_code", createdAt: Date.now(), verifiedAt: null, lastCheckedAt: null, verdict: null, breaches: [], pending: true },
        }),
      });
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, verified: true, alreadyVerified: true, monitor: null }) });
  });
  await page.route("**/api/security/breach-monitors/verify", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, verified: true, configured: true, report: { verdict: "safe" } }) }),
  );
  await page.route("**/api/security/breach-monitors/remove", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true }) }),
  );

  await page.goto("/security/breach");
  await expect(page.getByTestId("hibp-not-configured")).toHaveCount(0);
  await expect(page.getByText("Found in 1 breach(es)")).toBeVisible();
  await expect(page.getByText("Adobe", { exact: true })).toBeVisible();
  await expect(page.getByText("2013-10-04")).toBeVisible();
  await shot(page, testInfo, "08-breach-configured");

  await page.locator("#breach-email").fill("other@example.com");
  await page.getByRole("button", { name: "Add email" }).click();
  await expect(page.getByText("Enter the 6-digit code sent to other@example.com")).toBeVisible();
  await page.getByLabel("6-digit verification code").fill("123456");
  await page.getByRole("button", { name: "Verify email" }).click();
  await expect(page.getByRole("status")).toContainText("Email verified. It will be checked daily for new breaches.");

  listMode = "error";
  await page.getByRole("button", { name: "Remove" }).first().click();
  await expect(alerts(page)).toContainText("Breach alerts storage is down for this test.");

  await page.reload();
  await expect(alerts(page)).toContainText("Breach alerts storage is down for this test.");
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  await shot(page, testInfo, "09-breach-error");
});

// ---------------------------------------------------------------- password check

test("password: strength meter, k-anonymity check via range prefix, and errors", async ({ page }, testInfo) => {
  let mode: "pwned" | "clean" | "error" = "pwned";
  const seenUrls: string[] = [];
  const seenBodies: string[] = [];
  await page.route("**/api/security/password/range*", (route) => {
    seenUrls.push(route.request().url());
    if (mode === "error") {
      return route.fulfill({ status: 502, contentType: "application/json", body: JSON.stringify({ ok: false, error: "The leak service is down for this test." }) });
    }
    // sha1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8 (prefix 5BAA6)
    const range = mode === "pwned" ? "1E4C9B93F3F0682250B6CF8331B7EE68FD8:123\r\n003D68EB55068C33ACE09247EE4C639306B:3" : "0000000000000000000000000000000000:5";
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, prefix: "5BAA6", range }) });
  });
  await page.route("**/api/security/password/record", (route) => {
    seenBodies.push(String(route.request().postData() ?? ""));
    return route.fulfill({ status: 401, contentType: "application/json", body: JSON.stringify({ ok: false, error: "signed out" }) });
  });

  await page.goto("/security/password");
  await expect(page.getByRole("heading", { name: "Password leak check" })).toBeVisible();
  await page.locator("#pw-input").fill("password");
  await expect(page.getByTestId("strength-label")).toContainText("Weak");
  await page.getByRole("button", { name: "Check for leaks" }).click();
  const result = page.getByTestId("password-result");
  await expect(result).toContainText("This password appeared in known data breaches");
  await expect(result).toContainText("123 time(s)");
  await expect(result).toContainText("5BAA6");
  await expect(page.getByText("The password itself was never sent, stored or logged.")).toBeVisible();
  expect(seenUrls).toHaveLength(1);
  expect(seenUrls[0]).toMatch(/\/api\/security\/password\/range\?prefix=5BAA6$/);
  expect(seenUrls[0]).not.toContain("1E4C9B93F3F0682250B6CF8331B7EE68FD8");
  // Signed out: the result is not recorded and the password is not in any recorded body.
  expect(seenBodies.join(" ")).not.toContain("password\"");
  await shot(page, testInfo, "10-password-breached");

  mode = "clean";
  await page.locator("#pw-input").fill("cobalt-lantern-porcupine-42!");
  await expect(page.getByTestId("strength-label")).toContainText("Very strong");
  await page.getByRole("button", { name: "Check for leaks" }).click();
  await expect(result).toContainText("Not found in known data breaches");
  await shot(page, testInfo, "11-password-clean");

  mode = "error";
  await page.getByRole("button", { name: "Check for leaks" }).click();
  await expect(alerts(page)).toContainText("The leak service is down for this test.");
  await shot(page, testInfo, "12-password-error");
});

// ---------------------------------------------------------------- QR scanner

test("qr: decodes an uploaded image, scans links, refuses non-images and handles no-QR, text and camera errors", async ({ page }, testInfo) => {
  const link = "https://evil.example/claim-reward";
  const qrLink = await QRCode.toBuffer(link, { type: "png", width: 320, margin: 4, errorCorrectionLevel: "M" });
  const qrText = await QRCode.toBuffer("Meet me at 5", { type: "png", width: 320, margin: 4, errorCorrectionLevel: "M" });

  let scanCalls = 0;
  let scanBody: unknown = null;
  await page.route("**/api/scan", async (route) => {
    scanCalls += 1;
    scanBody = route.request().postDataJSON();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        ok: true,
        verdict: "avoid",
        destination: link,
        confidence: "This link shows several warning signs.",
        redFlags: ["The domain is very new"],
        notes: [],
      }),
    });
  });

  await page.goto("/security/qr");
  await expect(page.getByRole("heading", { name: "QR scanner" })).toBeVisible();
  const input = page.getByLabel("QR image file");

  await input.setInputFiles({ name: "qr.png", mimeType: "image/png", buffer: qrLink });
  const result = page.getByTestId("qr-result");
  await expect(result).toContainText(link);
  await expect(result).toContainText("Avoid");
  await expect(result).toContainText("The domain is very new");
  await expect(page.getByText("fresh scan")).toBeVisible();
  expect(scanCalls).toBe(1);
  expect(scanBody).toEqual({ url: link });
  await shot(page, testInfo, "13-qr-result");

  // Text QR: shown as text, never sent to the scanner.
  await input.setInputFiles({ name: "text.png", mimeType: "image/png", buffer: qrText });
  await expect(result).toContainText("Meet me at 5");
  await expect(result).toContainText("This QR code contains text, not a web link.");
  expect(scanCalls).toBe(1);

  // Image without a QR code.
  await input.setInputFiles({ name: "blank.png", mimeType: "image/png", buffer: blankPng() });
  await expect(page.getByRole("status")).toContainText("No QR code was found in that image.");
  await expect(result).toHaveCount(0);

  // Non-image file is refused before any decoding.
  await input.setInputFiles({ name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("just text") });
  await expect(alerts(page)).toContainText("not an image");
  await shot(page, testInfo, "14-qr-error");

  // Camera unavailable: a clear error, never a silent failure.
  await page.getByRole("tab", { name: "Use camera" }).click();
  await page.getByRole("button", { name: "Start camera" }).click();
  await expect(alerts(page)).toContainText(/Camera access was denied|does not support camera/);
  await shot(page, testInfo, "15-qr-camera-denied");
});

// ---------------------------------------------------------------- file scanner

test("file: signed out gets a login prompt after hashing locally", async ({ page }, testInfo) => {
  await page.goto("/security/file");
  await expect(page.getByRole("heading", { name: "File scanner" })).toBeVisible();
  await page.getByLabel("File to hash").setInputFiles({ name: "invoice.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.4 test") });
  await expect(page.getByText("Sign in to check a file hash and save it to your security history.")).toBeVisible();
  await expect(page.getByText(/SHA-256 [a-f0-9]{64}/)).toBeVisible();
  await shot(page, testInfo, "16-file-signed-out");
});

test("file: hashes in the browser, shows the not-configured state, then mocked flagged and unsupported type", async ({ page }, testInfo) => {
  await signup(page);
  const content = Buffer.from("%PDF-1.4 real test bytes");
  const expectedHash = crypto.createHash("sha256").update(content).digest("hex");
  let mode: "real" | "flagged" = "real";
  const sent: string[] = [];
  await page.route("**/api/security/file-hash", async (route) => {
    sent.push(String(route.request().postData() ?? ""));
    if (mode === "real") {
      await route.continue();
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        ok: true,
        configured: true,
        result: { status: "malicious", malicious: 4, total: 70, detail: "4 of 70 engines flagged this exact file hash.", checkedAt: Date.now(), hash: expectedHash },
      }),
    });
  });

  await page.goto("/security/file");
  const input = page.getByLabel("File to hash");
  await input.setInputFiles({ name: "invoice.pdf", mimeType: "application/pdf", buffer: content });
  await expect(page.getByText(`SHA-256 ${expectedHash}`)).toBeVisible();
  await expect(page.getByTestId("vt-not-configured")).toContainText("File hash scanning isn't configured yet");
  await expect(page.getByTestId("vt-not-configured")).toContainText("VIRUSTOTAL_API_KEY");
  await shot(page, testInfo, "17-file-not-configured");
  // Only the hash leaves the browser.
  expect(JSON.parse(sent[0]!)).toEqual({ sha256: expectedHash });

  mode = "flagged";
  await input.setInputFiles({ name: "invoice.pdf", mimeType: "application/pdf", buffer: content });
  const result = page.getByTestId("file-result");
  await expect(result).toContainText("Flagged");
  await expect(result).toContainText("4 of 70 engines flagged this exact file hash.");
  await expect(result).toContainText("Do not open this file unless you are certain what it is.");
  await shot(page, testInfo, "18-file-flagged");

  await input.setInputFiles({ name: "mystery.xyz", mimeType: "application/octet-stream", buffer: Buffer.from("abc") });
  await expect(alerts(page)).toContainText("not supported for scanning");
});

// ---------------------------------------------------------------- website check

test("website: signed out asks to log in, then signed in blocks localhost and shows a report and an error", async ({ page }, testInfo) => {
  await page.goto("/security/website");
  await page.locator("#site-domain").fill("example.com");
  await page.getByRole("button", { name: "Check website" }).click();
  await expect(page.getByText("Sign in to run a website security check and save it to your history.")).toBeVisible();
  await shot(page, testInfo, "19-website-signed-out");

  await signup(page);
  let mode: "real" | "report" | "error" = "real";
  await page.route("**/api/security/website-check", async (route) => {
    if (mode === "real") {
      await route.continue();
      return;
    }
    if (mode === "report") {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, report: reportFixture(), configured: { safeBrowsing: false } }) });
      return;
    }
    await route.fulfill({ status: 502, contentType: "application/json", body: JSON.stringify({ ok: false, code: "timeout", error: "The site did not answer in time." }) });
  });

  await page.reload();
  await page.locator("#site-domain").fill("localhost");
  await page.getByRole("button", { name: "Check website" }).click();
  await expect(alerts(page)).toContainText(/Only public hostnames|domain name like/);
  await expect(page.getByTestId("site-report")).toHaveCount(0);
  await shot(page, testInfo, "20-website-blocked");

  mode = "report";
  await page.locator("#site-domain").fill("example.com");
  await page.getByRole("button", { name: "Check website" }).click();
  const report = page.getByTestId("site-report");
  await expect(report).toContainText("Report for example.com");
  await expect(report).toContainText("Security headers · grade B");
  await expect(report).toContainText("Valid");
  await expect(report).toContainText("Registered 11000 day(s) ago");
  await expect(page.getByTestId("sb-not-configured")).toContainText("Safe Browsing is not configured yet");
  await expect(report).toContainText("What to fix");
  await expect(report).toContainText("Add a Content-Security-Policy header");
  await shot(page, testInfo, "21-website-report");

  mode = "error";
  await page.getByRole("button", { name: "Check website" }).click();
  await expect(alerts(page)).toContainText("The site did not answer in time.");
  await expect(report).toHaveCount(0);
  await shot(page, testInfo, "22-website-error");
});

// ---------------------------------------------------------------- install / PWA

test("install: iOS instructions, push state, install prompt and PWA assets", async ({ page }, testInfo) => {
  await signup(page);
  await page.goto("/security/install");
  await expect(page.getByRole("heading", { name: "Install the phone app" })).toBeVisible();
  const ios = page.getByTestId("ios-instructions");
  await expect(ios).toContainText("Add to Home Screen");
  await expect(ios).toContainText("iOS 16.4 or newer");
  await expect(ios).toContainText("Safari");
  // VAPID keys are present in the local server env, so alerts can be switched on.
  await expect(page.getByRole("button", { name: "Turn on alerts" })).toBeEnabled();
  await expect(page.getByText("Alerts are off.")).toBeVisible();
  await expect(page.getByTestId("push-not-configured")).toHaveCount(0);
  await shot(page, testInfo, "23-install");

  // A beforeinstallprompt event makes the install button appear and call prompt().
  await page.evaluate(() => {
    const w = window as unknown as { __deeboInstallPrompt?: unknown; __prompted?: boolean };
    w.__deeboInstallPrompt = {
      prompt: async () => {
        w.__prompted = true;
      },
      userChoice: Promise.resolve({ outcome: "accepted" }),
    };
    window.dispatchEvent(new Event("deebo-install-ready"));
  });
  const installButton = page.getByRole("button", { name: "Install Robo Deebo" });
  await expect(installButton).toBeVisible();
  await installButton.click();
  await expect.poll(() => page.evaluate(() => Boolean((window as unknown as { __prompted?: boolean }).__prompted))).toBe(true);
  await shot(page, testInfo, "24-install-prompt");

  // The PWA is served: manifest, service worker and icons.
  const manifest = await page.request.get("/manifest.webmanifest");
  expect(manifest.status()).toBe(200);
  const manifestJson = (await manifest.json()) as { name: string; display: string; start_url: string; icons: { sizes: string }[] };
  expect(manifestJson.name).toBe("Robo Deebo · Security");
  expect(manifestJson.display).toBe("standalone");
  expect(manifestJson.icons.some((i) => i.sizes === "512x512")).toBe(true);
  const sw = await page.request.get("/sw.js");
  expect(sw.status()).toBe(200);
  const swText = await sw.text();
  expect(swText).toContain('addEventListener("push"');
  expect(swText).toContain("offline.html");
  expect(swText).toContain("notificationclick");
  for (const icon of ["/icons/icon-192.png", "/icons/icon-512.png", "/icons/icon-180.png", "/icons/badge-96.png", "/icons/icon-32.png"]) {
    const res = await page.request.get(icon);
    expect(res.status(), icon).toBe(200);
    expect(res.headers()["content-type"], icon).toContain("image/png");
  }
  const offline = await page.request.get("/offline.html");
  expect(offline.status()).toBe(200);
  expect(await offline.text()).toContain("Robo Deebo");
});

test("install: push not-configured state when VAPID keys are missing", async ({ page }, testInfo) => {
  await signup(page);
  await page.route("**/api/push/key", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, configured: false, publicKey: null }) }));
  await page.goto("/security/install");
  const banner = page.getByTestId("push-not-configured");
  await expect(banner).toContainText("Push alerts aren't configured yet");
  await expect(banner).toContainText("VAPID_PUBLIC_KEY");
  await expect(banner).toContainText("VAPID_PRIVATE_KEY");
  await expect(page.getByRole("button", { name: "Turn on alerts" })).toHaveCount(0);
  await shot(page, testInfo, "25-install-push-not-configured");
});

test("install: text alerts show the coming-soon state when Sent.dm keys are missing", async ({ page }, testInfo) => {
  await signup(page);
  await page.goto("/security/install");
  const banner = page.getByTestId("sms-not-configured");
  await expect(banner).toBeVisible();
  await expect(banner).toContainText("Text alerts coming soon");
  await expect(banner).toContainText("SENT_DM_API_KEY");
  // The phone form and consent checkbox stay hidden until the owner adds the Sent.dm keys.
  await expect(page.locator("#sms-phone")).toHaveCount(0);
  await expect(page.getByTestId("sms-consent")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Send code" })).toHaveCount(0);
  await shot(page, testInfo, "28-sms-coming-soon");
});

test("install: text alert opt-in checks the consent box, asks for phone verification and saves toggles", async ({ page }, testInfo) => {
  await signup(page);
  interface MockSms {
    phone: string;
    verified: boolean;
    pending: boolean;
    optIn: boolean;
    alertBreach: boolean;
    alertGmail: boolean;
    alertBlocked: boolean;
    lastKeyword: string;
    lastKeywordAt: number;
    lastDeliveryStatus: string;
  }
  let current: MockSms | null = null;
  let phoneBody: Record<string, unknown> | null = null;
  let verifyBody: Record<string, unknown> | null = null;
  const consentBodies: Record<string, unknown>[] = [];
  const save = (next: MockSms) => {
    current = next;
  };
  await page.route("**/api/sms/settings", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, configured: true, settings: current }) }),
  );
  await page.route("**/api/sms/phone", (route) => {
    phoneBody = route.request().postDataJSON() as Record<string, unknown>;
    save({ phone: "+••••1234", verified: false, pending: true, optIn: false, alertBreach: true, alertGmail: true, alertBlocked: true, lastKeyword: "", lastKeywordAt: 0, lastDeliveryStatus: "" });
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, verification: "code_sent", settings: current }) });
  });
  await page.route("**/api/sms/verify", (route) => {
    verifyBody = route.request().postDataJSON() as Record<string, unknown>;
    if (verifyBody.code !== "123456") {
      return route.fulfill({ status: 400, contentType: "application/json", body: JSON.stringify({ ok: false, error: "That code is not correct. Check the text and try again." }) });
    }
    save({ ...(current as MockSms), verified: true, pending: false });
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, verified: true, settings: current }) });
  });
  await page.route("**/api/sms/consent", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    consentBodies.push(body);
    // Mirror the server rules so the UI error paths are exercised.
    if (body.optIn === true && body.consent !== true) {
      return route.fulfill({ status: 400, contentType: "application/json", body: JSON.stringify({ ok: false, error: "Check the consent box to turn on text alerts." }) });
    }
    if (body.optIn === true && !body.breach && !body.gmail && !body.blocked) {
      return route.fulfill({ status: 400, contentType: "application/json", body: JSON.stringify({ ok: false, error: "Choose at least one alert type." }) });
    }
    save({
      ...(current as MockSms),
      optIn: body.optIn === true,
      alertBreach: body.breach === true,
      alertGmail: body.gmail === true,
      alertBlocked: body.blocked === true,
    });
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, settings: current }) });
  });

  await page.goto("/security/install");
  await expect(page.getByTestId("sms-not-configured")).toHaveCount(0);
  await expect(page.locator("#sms-phone")).toBeVisible();
  await page.locator("#sms-phone").fill("+1 (415) 555-1234");
  await page.getByRole("button", { name: "Send code" }).click();
  await expect(page.getByRole("status")).toContainText("We sent a 6-digit code to +••••1234.");
  expect(phoneBody).toEqual({ phone: "+1 (415) 555-1234" });
  await expect(page.getByTestId("sms-phone-status")).toContainText("Enter the 6-digit code sent to +••••1234.");

  // Wrong code is refused; the right code verifies the phone but does not opt in yet.
  await page.locator("#sms-code").fill("000000");
  await page.getByRole("button", { name: "Verify phone" }).click();
  await expect(alerts(page)).toContainText("That code is not correct.");
  await page.locator("#sms-code").fill("123456");
  await page.getByRole("button", { name: "Verify phone" }).click();
  await expect(page.getByRole("status")).toContainText("Phone verified.");
  expect(verifyBody).toEqual({ code: "123456" });
  await expect(page.getByTestId("sms-phone-status")).toContainText("Verified phone: +••••1234");
  await expect(page.getByText("Text alerts are off.")).toBeVisible();
  await expect(page.locator("label[for=\"sms-consent\"]")).toContainText("Reply STOP to opt out");
  await expect(page.locator("#sms-consent")).not.toBeChecked();

  // Saving with the consent box unchecked leaves text alerts off.
  await page.getByTestId("sms-save").click();
  await expect(page.getByRole("status")).toContainText("Text alerts are off.");
  expect(consentBodies).toHaveLength(1);
  expect(consentBodies[0]).toMatchObject({ optIn: false, consent: false });

  // Consent on but every alert type unchecked: refused before any request.
  await page.locator("#sms-consent").check();
  await page.getByTestId("sms-toggle-breach").uncheck();
  await page.getByTestId("sms-toggle-gmail").uncheck();
  await page.getByTestId("sms-toggle-blocked").uncheck();
  await page.getByTestId("sms-save").click();
  await expect(alerts(page)).toContainText("Choose at least one alert type.");
  expect(consentBodies).toHaveLength(1);

  // Consent on, breaches and blocked threats on, Gmail findings off: saved explicitly.
  await page.getByTestId("sms-toggle-breach").check();
  await page.getByTestId("sms-toggle-blocked").check();
  await page.getByTestId("sms-save").click();
  await expect(page.getByRole("status")).toContainText("Text alerts are on.");
  await expect(page.getByTestId("sms-status")).toContainText("Text alerts are on.");
  expect(consentBodies[1]).toEqual({ optIn: true, breach: true, gmail: false, blocked: true, consent: true });
  await page.evaluate(() => window.scrollTo(0, 0));
  await shot(page, testInfo, "29-sms-opt-in");

  // Turning consent off saves optIn false and turns the status off.
  await page.locator("#sms-consent").uncheck();
  await page.getByTestId("sms-save").click();
  await expect(page.getByRole("status")).toContainText("Text alerts are off.");
  await expect(page.getByTestId("sms-status")).toContainText("Text alerts are off.");
  expect(consentBodies[2]).toMatchObject({ optIn: false, consent: false });
  await page.evaluate(() => window.scrollTo(0, 0));
  await shot(page, testInfo, "30-sms-opt-out");
});

// ---------------------------------------------------------------- extension download page

test("extension page still offers the rebuilt zip", async ({ page }, testInfo) => {
  await page.goto("/extension");
  const link = page.locator('a[href="/downloads/robodeebo-extension.zip"]').first();
  await expect(link).toBeVisible();
  const res = await page.request.get("/downloads/robodeebo-extension.zip");
  expect(res.status()).toBe(200);
  const zip = await res.body();
  expect(zip.subarray(0, 2).toString()).toBe("PK");
  expect(zip.length).toBeGreaterThan(10_000);
  await shot(page, testInfo, "26-extension-page");
});
