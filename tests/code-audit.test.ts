import { describe, expect, it } from "vitest";
import { mutatingRouteEnforcesBodyLimit, runCodeAudit } from "../scripts/code-audit";

describe("code audit mutating-route body limit rule", () => {
  it("accepts a route that parses JSON with readJson", () => {
    expect(mutatingRouteEnforcesBodyLimit("export async function POST(req) { const body = await readJson(req); }")).toBe(true);
  });

  it("accepts a raw-body route that enforces a MAX_*BYTES limit with a 413", () => {
    const source = `
      const MAX_WEBHOOK_BYTES = 64 * 1024;
      export async function POST(req) {
        const raw = await req.text();
        if (Buffer.byteLength(raw, "utf8") > MAX_WEBHOOK_BYTES) return json({ ok: false }, 413);
      }
    `;
    expect(mutatingRouteEnforcesBodyLimit(source)).toBe(true);
  });

  it("rejects a raw-body route without a byte limit or a 413", () => {
    expect(mutatingRouteEnforcesBodyLimit("export async function POST(req) { const raw = await req.text(); }")).toBe(false);
    expect(mutatingRouteEnforcesBodyLimit("const MAX_BYTES = 10; export async function POST(req) { const raw = await req.text(); if (raw.length > MAX_BYTES) return new Response(null, { status: 400 }); }")).toBe(false);
    expect(mutatingRouteEnforcesBodyLimit("const MAX_WEBHOOK_BYTES = 10; export async function POST(req) { const raw = await req.text(); }")).toBe(false);
  });

  it("passes the live repo audit check for mutating routes", () => {
    const check = runCodeAudit().find((c) => c.name === "Mutating routes enforce body size limits");
    expect(check).toBeDefined();
    expect(check!.passed, check!.detail).toBe(true);
  });
});
