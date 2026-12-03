import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { GET as healthGET } from "@/app/api/copilot/health/route";

const root = join(__dirname, "..");
const read = (path: string) => readFileSync(join(root, path), "utf8");

describe("copilot health route", () => {
  it("answers 200 with a small JSON body and no dependencies", async () => {
    const res = healthGET();
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toMatchObject({ ok: true, service: "robodeebo-copilot", status: "up" });
    expect(JSON.stringify(body).length).toBeLessThan(200);
  });
});

describe("ecosystem monitoring", () => {
  const sites = read("lib/sites.ts");

  it("monitors the copilot on its permanent health route", () => {
    expect(sites).toContain("`${SITE_URL}/api/copilot/health`");
    expect(sites).toContain("robodeebo-copilot");
  });

  it("keeps the temporary preview host out of the config entirely", () => {
    expect(sites).not.toMatch(/ctonew/i);
    expect(read("public/ecosystem.html")).not.toMatch(/ctonew/i);
    expect(read("public/index.html")).not.toMatch(/ctonew/i);
    expect(read("README.md")).not.toMatch(/ctonew/i);
  });

  it("keeps retries, the circuit breaker and a manual refresh", () => {
    expect(sites).toContain("THRESHOLD");
    expect(sites).toContain("COOLDOWN_MS");
    expect(sites).toContain("refresh");
    expect(read("app/api/status/route.ts")).toContain('searchParams.get("refresh")');
  });

  it("shows only Website, Server and Assistant with up or down", () => {
    const hub = read("public/ecosystem.html");
    for (const label of ["Website", "Server", "Assistant"]) expect(hub).toContain(`<h2>${label}</h2>`);
    expect(hub).toContain("'UP'");
    expect(hub).toContain("'DOWN'");
    expect(hub).toContain("/api/status");
    for (const gone of ["127.0.0.1", "npm run dev", "CREAO", "OpenCode", "AlphaSignal", "Orchestrator", "Copilot Beta"]) {
      expect(hub).not.toContain(gone);
    }
  });
});
