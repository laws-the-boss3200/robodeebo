import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { QueryCtx } from "@/convex/_generated/server";
import { readSecurityState } from "@/convex/inspections";
import { __resetMemoryForTests, inspect, securityState } from "@/lib/mesh";

const SECRET = "mesh-secret-for-tests-0123456789abcdef";

type Row = {
  _id: string;
  createdAt: number;
  clientKey: string;
  method: string;
  path: string;
  verdict: "allow" | "flag" | "block";
  score: number;
  categories: string[];
  findings: [];
  trafficSignals: string[];
  source: string;
};

function row(over: Partial<Row> & { path: string; createdAt: number; clientKey: string }): Row {
  return {
    _id: over.path,
    method: "POST",
    verdict: "allow",
    score: 0,
    categories: [],
    findings: [],
    trafficSignals: [],
    source: "api",
    ...over,
  };
}

/** Minimal Convex db double that records which index and limit each read used. */
function fakeCtx(rows: Row[]) {
  const reads: { index: string; limit: number; clientKey?: string }[] = [];
  const db = {
    query(table: string) {
      let index = "";
      let clientKey: string | undefined;
      let since = 0;
      const chain = {
        withIndex(name: string, range?: (q: unknown) => unknown) {
          index = name;
          const q = {
            eq(field: string, value: string) {
              if (field === "clientKey") clientKey = value;
              return q;
            },
            gte(_field: string, value: number) {
              since = value;
              return q;
            },
            lt() {
              return q;
            },
          };
          range?.(q);
          return chain;
        },
        order() {
          return chain;
        },
        async take(limit: number) {
          if (table === "buildAudits") return [];
          reads.push({ index, limit, clientKey });
          return rows
            .filter((r) => r.createdAt >= since && (!clientKey || r.clientKey === clientKey))
            .sort((a, b) => b.createdAt - a.createdAt)
            .slice(0, limit);
        },
        async first() {
          return null;
        },
      };
      return chain;
    },
  };
  return { ctx: { db } as unknown as QueryCtx, reads };
}

const original = process.env.MESH_SHARED_SECRET;

beforeEach(() => {
  __resetMemoryForTests();
  process.env.MESH_SHARED_SECRET = SECRET;
});

afterEach(() => {
  if (original === undefined) delete process.env.MESH_SHARED_SECRET;
  else process.env.MESH_SHARED_SECRET = original;
});

describe("convex securityState", () => {
  it("refuses callers without the mesh secret before reading any rows", async () => {
    const { ctx, reads } = fakeCtx([row({ path: "/secret", createdAt: Date.now(), clientKey: "owner" })]);
    await expect(readSecurityState(ctx, { secret: "wrong" })).rejects.toThrow(/Unauthorized/);
    expect(reads).toEqual([]);
  });

  it("never returns a request feed without a client key", async () => {
    const now = Date.now();
    const { ctx } = fakeCtx([row({ path: "/secret-admin", createdAt: now, clientKey: "someone" })]);
    const state = await readSecurityState(ctx, { secret: SECRET });
    expect(state.recent).toEqual([]);
    expect(state.totals.inspected).toBe(1);
    expect(JSON.stringify(state)).not.toContain("/secret-admin");
  });

  it("scopes to the caller by index before taking 25 rows", async () => {
    const now = Date.now();
    const owner = row({ path: "/mine", createdAt: now - 10 * 60_000, clientKey: "owner" });
    const others = Array.from({ length: 30 }, (_, i) =>
      row({ path: `/other/${i}`, createdAt: now - i * 1_000, clientKey: `other-${i}` }),
    );
    const { ctx, reads } = fakeCtx([owner, ...others]);

    const state = await readSecurityState(ctx, { secret: SECRET, clientKey: "owner" });
    // The owner's row is older than all 30 others, so a global top 25 would miss it.
    expect(state.recent.map((r) => r.path)).toEqual(["/mine"]);
    expect(state.totals.inspected).toBe(31);
    expect(reads).toContainEqual({ index: "by_client_createdAt", limit: 25, clientKey: "owner" });
  });
});

describe("securityState adapter", () => {
  it("returns only the caller's own rows, and none when anonymous", async () => {
    await inspect({ path: "/mine" }, "owner", "api");
    for (let i = 0; i < 30; i++) await inspect({ path: `/other/${i}` }, `other-${i}`, "api");

    const mine = await securityState("owner");
    expect(mine.recent.map((r) => r.path)).toEqual(["/mine"]);
    expect(mine.totals.inspected).toBe(31);

    const anon = await securityState(null);
    expect(anon.recent).toEqual([]);
    expect(JSON.stringify(anon)).not.toContain("/mine");
  });
});
