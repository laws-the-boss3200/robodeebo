// Live smoke checks for production (www.robodeebo.online). Each check is a real
// HTTP request; a single miss fails the whole smoke run.

export const EXPECTED_TITLE = "Robo Deebo — link scanner and Gmail phishing guard";
export const HARMLESS_URL = "https://example.com";
export const PHISHING_URL = "https://testsafebrowsing.appspot.com/s/phishing.html";
export const APPROVED_IMAGES = [
  "/img/IMG_1884-832.webp",
  "/img/IMG_1885-832.webp",
  "/img/IMG_1886-1248.webp",
  "/img/IMG_1887-832.webp",
  "/img/IMG_1888-832.webp",
  "/img/og-image.jpg",
];

export type SmokeCheckResult = { name: string; ok: boolean; detail: string };

export type SmokeReport = {
  baseUrl: string;
  startedAt: string;
  finishedAt: string;
  ok: boolean;
  passed: number;
  failed: number;
  checks: SmokeCheckResult[];
};

const REQUEST_TIMEOUT_MS = 25_000;
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

async function request(base: string, path: string, init?: RequestInit): Promise<Response> {
  return fetch(`${base}${path}`, { redirect: "follow", ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
}

async function expectStatus(res: Response, expected: number): Promise<void> {
  if (res.status !== expected) throw new Error(`expected HTTP ${expected}, got ${res.status}`);
}

async function expectPage(base: string, path: string): Promise<string> {
  const res = await request(base, path);
  await expectStatus(res, 200);
  const type = res.headers.get("content-type") ?? "";
  assert(type.includes("text/html"), `expected text/html, got ${type || "no content-type"}`);
  return `200 ${type.split(";")[0]}`;
}

async function scan(base: string, url: string): Promise<{ ok?: boolean; verdict?: string }> {
  const res = await request(base, "/api/scan", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url }),
  });
  await expectStatus(res, 200);
  return (await res.json()) as { ok?: boolean; verdict?: string };
}

type Check = { name: string; run: (base: string) => Promise<string> };

const checks: Check[] = [
  {
    name: "GET / homepage 200 with scanner title",
    async run(base) {
      const res = await request(base, "/");
      await expectStatus(res, 200);
      const html = await res.text();
      assert((res.headers.get("content-type") ?? "").includes("text/html"), `expected text/html, got ${res.headers.get("content-type")}`);
      assert(html.includes(`<title>${EXPECTED_TITLE}</title>`), `scanner <title> "${EXPECTED_TITLE}" not found`);
      return "200, scanner title present";
    },
  },
  { name: "GET /scan 200", run: (base) => expectPage(base, "/scan") },
  {
    name: `POST /api/scan harmless link (${HARMLESS_URL})`,
    async run(base) {
      const data = await scan(base, HARMLESS_URL);
      assert(data.ok === true, `ok was not true: ${JSON.stringify(data).slice(0, 200)}`);
      assert(
        typeof data.verdict === "string" && ["safe", "caution"].includes(data.verdict),
        `expected verdict safe or caution, got ${String(data.verdict)}`,
      );
      return `200 verdict=${data.verdict}`;
    },
  },
  {
    name: `POST /api/scan phishing link (${PHISHING_URL})`,
    async run(base) {
      const data = await scan(base, PHISHING_URL);
      assert(data.ok === true, `ok was not true: ${JSON.stringify(data).slice(0, 200)}`);
      assert(data.verdict === "avoid", `expected verdict avoid, got ${String(data.verdict)}`);
      return "200 verdict=avoid";
    },
  },
  {
    name: "GET /api/status 200",
    async run(base) {
      const res = await request(base, "/api/status");
      await expectStatus(res, 200);
      const data = (await res.json()) as Record<string, unknown>;
      assert(data && typeof data === "object" && typeof data.website === "string", "expected JSON with a website status");
      return `200 ${JSON.stringify(data)}`;
    },
  },
  { name: "GET /dashboard 200", run: (base) => expectPage(base, "/dashboard") },
  { name: "GET /login 200", run: (base) => expectPage(base, "/login") },
  { name: "GET /signup 200", run: (base) => expectPage(base, "/signup") },
  ...APPROVED_IMAGES.map((path) => ({
    name: `GET ${path} 200`,
    async run(base: string) {
      const res = await request(base, path);
      await expectStatus(res, 200);
      const type = res.headers.get("content-type") ?? "";
      assert(type.startsWith("image/"), `expected an image, got ${type || "no content-type"}`);
      return `200 ${type}`;
    },
  })),
];

export async function runLiveSmoke(options: {
  baseUrl: string;
  attempts?: number;
  delayMs?: number;
  log?: (line: string) => void;
}): Promise<SmokeReport> {
  const baseUrl = options.baseUrl.replace(/\/+$/, "");
  const attempts = Math.max(1, options.attempts ?? 1);
  const delayMs = Math.max(0, options.delayMs ?? 0);
  const log = options.log ?? (() => {});
  let report: SmokeReport | null = null;

  for (let attempt = 1; attempt <= attempts; attempt++) {
    const startedAt = new Date().toISOString();
    const results: SmokeCheckResult[] = [];
    for (const check of checks) {
      try {
        results.push({ name: check.name, ok: true, detail: await check.run(baseUrl) });
      } catch (error) {
        results.push({ name: check.name, ok: false, detail: error instanceof Error ? error.message : String(error) });
      }
    }
    const passed = results.filter((result) => result.ok).length;
    report = {
      baseUrl,
      startedAt,
      finishedAt: new Date().toISOString(),
      ok: passed === results.length,
      passed,
      failed: results.length - passed,
      checks: results,
    };
    log(`Attempt ${attempt}/${attempts} against ${baseUrl}: ${passed}/${results.length} checks passed`);
    for (const result of results) log(`${result.ok ? "PASS" : "FAIL"}  ${result.name} - ${result.detail}`);
    if (report.ok || attempt === attempts) break;
    log(`Waiting ${delayMs}ms before retry`);
    await sleep(delayMs);
  }

  return report!;
}
