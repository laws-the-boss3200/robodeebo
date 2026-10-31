import type { MutationCtx } from "./_generated/server";
import { consumeToken, type RateLimitConfig } from "../lib/security/traffic";

/** Constant-time comparison of the shared mesh secret. */
export function assertMeshSecret(provided: string | undefined): void {
  const expected = process.env.MESH_SHARED_SECRET;
  if (!expected) throw new Error("MESH_SHARED_SECRET is not set on this Convex deployment");
  const a = provided ?? "";
  let diff = a.length ^ expected.length;
  for (let i = 0; i < Math.max(a.length, expected.length); i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (expected.charCodeAt(i) || 0);
  }
  if (diff !== 0) throw new Error("Unauthorized");
}

/** Persistent token bucket stored in the rateBuckets table. */
export async function rateLimit(ctx: MutationCtx, key: string, config: RateLimitConfig, now: number) {
  const existing = await ctx.db.query("rateBuckets").withIndex("by_key", (q) => q.eq("key", key)).unique();
  const decision = consumeToken(existing ? { tokens: existing.tokens, updatedAt: existing.updatedAt } : null, config, now);
  if (existing) await ctx.db.patch(existing._id, decision.state);
  else await ctx.db.insert("rateBuckets", { key, ...decision.state });
  return decision;
}
