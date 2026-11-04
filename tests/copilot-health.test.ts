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

  it("gives the hub a graceful offline state with retry and last-seen-up", () => {
    const hub = read("public/ecosystem.html");
    expect(hub).toContain("Offline, retrying automatically.");
    expect(hub).toContain("Retry now");
    expect(hub).toContain("Last seen up");
    expect(hub).toContain("lastUpAt");
  });
});
