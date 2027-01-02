import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import {
  addGoodDeployment,
  failedCheckLines,
  formatRollbackSummary,
  parseRecord,
  pickRollbackTarget,
  type GoodDeployment,
  type GoodDeploymentsRecord,
} from "../scripts/deploy/lib";
import { APPROVED_IMAGES, EXPECTED_TITLE, HARMLESS_URL, PHISHING_URL, runLiveSmoke } from "../scripts/deploy/live-smoke-lib";
import { getDeploymentBuildLogTail, readVercelConfig, redactSecrets, rollbackProduction, waitForDeploymentReady } from "../scripts/deploy/vercel";

type Handler = (req: IncomingMessage, body: string, res: ServerResponse) => void | Promise<void>;

function listen(handler: Handler): Promise<{ server: Server; base: string }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => {
        body += String(chunk);
      });
      req.on("end", () => {
        Promise.resolve(handler(req, body, res)).catch(() => {
          res.writeHead(500);
          res.end("handler error");
        });
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      resolve({ server, base: `http://127.0.0.1:${port}` });
    });
  });
}

const closeServer = (server: Server) =>
  new Promise<void>((resolve) => {
    server.close(() => resolve());
  });

const entry = (deploymentId: string, sha = "a".repeat(40)): GoodDeployment => ({
  deploymentId,
  sha,
  url: `https://${deploymentId}.vercel.app`,
  verifiedAt: "2026-12-21T00:00:00.000Z",
});

describe("good-deployments record", () => {
  it("parses a valid record", () => {
    const record: GoodDeploymentsRecord = { updatedAt: "2026-12-21T00:00:00.000Z", good: [entry("dpl_good")] };
    expect(parseRecord(JSON.stringify(record))).toEqual(record);
  });

  it("rejects malformed records", () => {
    expect(() => parseRecord("not json")).toThrow(/not valid JSON/);
    expect(() => parseRecord(JSON.stringify({ good: "nope" }))).toThrow(/malformed/);
    expect(() => parseRecord(JSON.stringify({ good: [{ deploymentId: "bad-id" }] }))).toThrow(/invalid entry/);
  });

  it("puts the newest good deployment first, drops duplicates and keeps the last 10", () => {
    let record: GoodDeploymentsRecord = { updatedAt: "2026-01-01T00:00:00.000Z", good: [entry("dpl_old")] };
    record = addGoodDeployment(record, entry("dpl_new"), "2026-12-21T01:00:00.000Z");
    expect(record.good.map((item) => item.deploymentId)).toEqual(["dpl_new", "dpl_old"]);
    expect(record.updatedAt).toBe("2026-12-21T01:00:00.000Z");

    record = addGoodDeployment(record, entry("dpl_old"), "2026-12-21T02:00:00.000Z");
    expect(record.good.map((item) => item.deploymentId)).toEqual(["dpl_old", "dpl_new"]);
    expect(record.good).toHaveLength(2);

    for (let i = 0; i < 15; i++) record = addGoodDeployment(record, entry(`dpl_${i}`));
    expect(record.good).toHaveLength(10);
    expect(record.good[0]!.deploymentId).toBe("dpl_14");
    expect(record.good[9]!.deploymentId).toBe("dpl_5");
  });

  it("picks the newest good deployment that is not the one that failed", () => {
    const record: GoodDeploymentsRecord = { updatedAt: "2026-12-21T00:00:00.000Z", good: [entry("dpl_new"), entry("dpl_prev")] };
    expect(pickRollbackTarget(record, "dpl_new")?.deploymentId).toBe("dpl_prev");
    expect(pickRollbackTarget(record, "dpl_other")?.deploymentId).toBe("dpl_new");
    expect(pickRollbackTarget(record, "dpl_new")).not.toBeNull();
    expect(pickRollbackTarget({ updatedAt: record.updatedAt, good: [entry("dpl_new")] }, "dpl_new")).toBeNull();
  });
});

describe("rollback summary", () => {
  it("names the failed checks, the rollback target and the post-rollback smoke result", () => {
    const summary = formatRollbackSummary({
      failedDeploymentId: "dpl_bad",
      failedSha: "b".repeat(40),
      failedChecks: ["GET /scan 200: expected HTTP 200, got 502"],
      target: entry("dpl_good", "a".repeat(40)),
      method: "Vercel rollback API",
      rollbackOk: true,
      postSmokePassed: true,
      postSmokePassedCount: 12,
      postSmokeTotal: 12,
      postSmokeFailedChecks: [],
    });
    expect(summary).toContain("Failed smoke on deployment `dpl_bad`");
    expect(summary).toContain("GET /scan 200: expected HTTP 200, got 502");
    expect(summary).toContain("Last good deployment: `dpl_good`");
    expect(summary).toContain("Rolled back to `dpl_good` via Vercel rollback API.");
    expect(summary).toContain("Post-rollback live smoke: PASS (12/12 checks).");
  });

  it("says loudly when the rollback itself failed", () => {
    const summary = formatRollbackSummary({
      failedDeploymentId: "dpl_bad",
      failedSha: "",
      failedChecks: [],
      target: entry("dpl_good"),
      method: "",
      rollbackOk: false,
      rollbackError: "HTTP 500",
      postSmokePassed: false,
      postSmokePassedCount: 0,
      postSmokeTotal: 0,
      postSmokeFailedChecks: [],
    });
    expect(summary).toContain("**Rollback FAILED**: HTTP 500");
    expect(summary).toContain("Manual action is required.");
  });
});

describe("rollbackProduction", () => {
  type MockOptions = { rollbackStatus?: number; flipOnRollback?: boolean; flipOnAssign?: boolean };
  let mock: { server: Server; base: string; calls: string[]; reset: (deploymentId?: string) => void };
  let options: MockOptions;

  beforeAll(async () => {
    options = {};
    const calls: string[] = [];
    const state = { aliasDeployment: "dpl_old", calls };
    const { server, base } = await listen((req, body, res) => {
      const url = new URL(req.url ?? "/", "http://localhost");
      const path = url.pathname;
      calls.push(`${req.method} ${path}`);
      const json = (status: number, payload: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(payload));
      };
      if (req.method === "POST" && /^\/v1\/projects\/prj_[^/]+\/rollback\/dpl_[^/]+$/.test(path)) {
        const status = options.rollbackStatus ?? 200;
        if (status === 200 && options.flipOnRollback !== false) state.aliasDeployment = path.split("/").pop()!;
        json(status, status === 200 ? {} : { error: { message: "rollback rejected" } });
        return;
      }
      if (req.method === "POST" && /^\/v2\/deployments\/dpl_[^/]+\/aliases$/.test(path)) {
        const alias = (JSON.parse(body) as { alias: string }).alias;
        if (options.flipOnAssign !== false && alias === "www.robodeebo.online") state.aliasDeployment = path.split("/")[3]!;
        json(200, { alias });
        return;
      }
      if (req.method === "GET" && path === "/v4/aliases/www.robodeebo.online") {
        json(200, { alias: "www.robodeebo.online", deploymentId: state.aliasDeployment });
        return;
      }
      json(404, { error: { message: "not found" } });
    });
    mock = { server, base, calls, reset: (deploymentId = "dpl_old") => { state.aliasDeployment = deploymentId; } };
  });

  afterAll(async () => {
    await closeServer(mock.server);
  });

  const config = () =>
    readVercelConfig({ VERCEL_TOKEN: "test-token", VERCEL_API_BASE: mock.base, VERCEL_PROJECT_ID: "prj_test", VERCEL_TEAM_ID: "team_test" });

  it("uses project and team defaults when env does not override them", () => {
    const cfg = readVercelConfig({ VERCEL_TOKEN: "t" });
    expect(cfg.projectId).toBe("prj_gS2YE7RLv7e3gqPhJ2nQ0Z7rX2cq");
    expect(cfg.teamId).toBe("team_0yUEoyyhxXZmzItCWBUTAX6y");
    expect(() => readVercelConfig({})).toThrow(/Missing VERCEL_TOKEN/);
  });

  it("uses the Vercel rollback API when it works", async () => {
    mock.calls.length = 0;
    mock.reset();
    options = { rollbackStatus: 200, flipOnRollback: true };
    const result = await rollbackProduction(config(), { deploymentId: "dpl_good" }, { aliasTimeoutMs: 500, aliasIntervalMs: 10 });
    expect(result.method).toBe("Vercel rollback API");
    expect(result.aliasesAssigned).toEqual([]);
    expect(mock.calls).toContain("POST /v1/projects/prj_test/rollback/dpl_good");
  });

  it("falls back to direct alias assignment when the rollback API rejects the request", async () => {
    mock.calls.length = 0;
    mock.reset();
    options = { rollbackStatus: 400, flipOnAssign: true };
    const result = await rollbackProduction(config(), { deploymentId: "dpl_good" }, { aliasTimeoutMs: 500, aliasIntervalMs: 10 });
    expect(result.method).toBe("direct alias assignment");
    expect(result.aliasesAssigned).toEqual(["www.robodeebo.online", "robodeebo.online", "robodeebo.vercel.app"]);
    expect(mock.calls).toContain("POST /v2/deployments/dpl_good/aliases");
  });

  it("throws when production never routes to the target deployment", async () => {
    mock.reset();
    options = { rollbackStatus: 500, flipOnAssign: false };
    await expect(
      rollbackProduction(config(), { deploymentId: "dpl_good" }, { aliasTimeoutMs: 60, aliasIntervalMs: 10 }),
    ).rejects.toThrow(/Rollback to dpl_good failed/);
  });
});

describe("failed deployment build logs", () => {
  it("redacts the API token and secret-looking env values", () => {
    const out = redactSecrets("token=tok_12345678 secret=verysecretvalue ok", "tok_12345678", { MY_SECRET: "verysecretvalue", SMALL: "keepme" });
    expect(out).toBe("token=*** secret=*** ok");
  });

  it("prints the tail of the build log when a deployment fails", async () => {
    const seenQueries: string[] = [];
    const { server, base } = await listen((req, _body, res) => {
      const url = new URL(req.url ?? "/", "http://localhost");
      const json = (status: number, payload: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(payload));
      };
      if (url.pathname === "/v13/deployments/dpl_bad") {
        json(200, { id: "dpl_bad", url: "dpl_bad.vercel.app", readyState: "ERROR", errorMessage: "Command failed" });
        return;
      }
      if (url.pathname === "/v3/deployments/dpl_bad/events") {
        seenQueries.push(url.search);
        json(200, {
          events: [
            { payload: { text: "Convex typecheck failed with token tok_12345678" } },
            { payload: { text: "second line\nthird line" } },
          ],
        });
        return;
      }
      json(404, { error: { message: "not found" } });
    });
    try {
      const cfg = readVercelConfig({ VERCEL_TOKEN: "tok_12345678", VERCEL_API_BASE: base, VERCEL_PROJECT_ID: "prj_test", VERCEL_TEAM_ID: "team_test" });
      const lines: string[] = [];
      await expect(
        waitForDeploymentReady(cfg, "dpl_bad", { timeoutMs: 1000, intervalMs: 5, log: (line) => lines.push(line) }),
      ).rejects.toThrow(/ended in state ERROR: Command failed/);
      expect(seenQueries.some((q) => q.includes("builds=1"))).toBe(true);
      expect(lines.join("\n")).toContain("Convex typecheck failed with token ***");
      expect(lines.join("\n")).toContain("third line");
      expect(lines.join("\n")).not.toContain("tok_12345678");
      const tail = await getDeploymentBuildLogTail(cfg, "dpl_bad", 1);
      expect(tail).toEqual(["third line"]);
    } finally {
      await closeServer(server);
    }
  });
});

describe("live smoke checks", () => {
  let server: Server;
  let base: string;
  let phishingVerdict = "avoid";

  beforeAll(async () => {
    const started = await listen((req, body, res) => {
      const path = new URL(req.url ?? "/", "http://localhost").pathname;
      const send = (status: number, type: string, payload: string) => {
        res.writeHead(status, { "content-type": type });
        res.end(payload);
      };
      if (path === "/") {
        send(200, "text/html; charset=utf-8", `<html><head><title>${EXPECTED_TITLE}</title></head><body>ok</body></html>`);
        return;
      }
      if (["/scan", "/dashboard", "/login", "/signup"].includes(path)) {
        send(200, "text/html; charset=utf-8", "<html><body>ok</body></html>");
        return;
      }
      if (path === "/api/status") {
        send(200, "application/json", JSON.stringify({ website: "up", server: "up", assistant: "up" }));
        return;
      }
      if (path === "/api/scan" && req.method === "POST") {
        const url = (JSON.parse(body) as { url?: string }).url ?? "";
        send(200, "application/json", JSON.stringify({ ok: true, verdict: url === PHISHING_URL ? phishingVerdict : "caution" }));
        return;
      }
      if (APPROVED_IMAGES.includes(path)) {
        const type = path.endsWith(".webp") ? "image/webp" : path.endsWith(".avif") ? "image/avif" : path.endsWith(".png") ? "image/png" : "image/jpeg";
        send(200, type, "x");
        return;
      }
      send(404, "text/plain", "not found");
    });
    server = started.server;
    base = started.base;
  });

  afterAll(async () => {
    await closeServer(server);
  });

  it("passes when every route answers correctly", async () => {
    phishingVerdict = "avoid";
    const report = await runLiveSmoke({ baseUrl: base });
    expect(report.ok).toBe(true);
    expect(report.checks).toHaveLength(14);
    expect(report.passed).toBe(14);
    expect(report.failed).toBe(0);
    expect(report.checks.some((check) => check.name.includes(HARMLESS_URL))).toBe(true);
    expect(report.checks.some((check) => check.name.includes(PHISHING_URL))).toBe(true);
  });

  it("fails on a wrong phishing verdict and on a missing image", async () => {
    phishingVerdict = "safe";
    const report = await runLiveSmoke({ baseUrl: base, attempts: 2, delayMs: 5 });
    expect(report.ok).toBe(false);
    expect(report.failed).toBe(1);
    const failed = failedCheckLines(report.checks);
    expect(failed).toHaveLength(1);
    expect(failed[0]).toContain("expected verdict avoid, got safe");

    phishingVerdict = "avoid";
    const missing = await runLiveSmoke({ baseUrl: `${base}/missing` });
    expect(missing.ok).toBe(false);
    expect(missing.failed).toBe(missing.checks.length);
  });
});
