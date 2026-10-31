import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import { assertMeshSecret } from "./lib";

/** CI posts the security benchmark result for each build. */
export const record = mutation({
  args: {
    secret: v.string(),
    commit: v.string(),
    branch: v.string(),
    environment: v.string(),
    passed: v.boolean(),
    detectionRate: v.number(),
    falsePositiveRate: v.number(),
    p95Ms: v.number(),
    checks: v.array(v.object({ name: v.string(), passed: v.boolean(), detail: v.string() })),
  },
  handler: async (ctx, { secret, ...audit }) => {
    assertMeshSecret(secret);
    return ctx.db.insert("buildAudits", { ...audit, createdAt: Date.now() });
  },
});

export const latest = query({
  args: {},
  handler: async (ctx) => ctx.db.query("buildAudits").withIndex("by_createdAt").order("desc").take(10),
});
