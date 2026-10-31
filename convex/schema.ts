import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

export const verdict = v.union(v.literal("allow"), v.literal("flag"), v.literal("block"));

export const finding = v.object({
  ruleId: v.string(),
  category: v.string(),
  severity: v.string(),
  description: v.string(),
  location: v.string(),
  evidence: v.string(),
});

export default defineSchema({
  // One row per inspected payload.
  inspections: defineTable({
    clientKey: v.string(),
    source: v.string(), // "edge", "api", "http-action", "probe"
    method: v.string(),
    path: v.string(),
    verdict,
    score: v.number(),
    categories: v.array(v.string()),
    findings: v.array(finding),
    trafficSignals: v.array(v.string()),
    bytes: v.number(),
    durationMs: v.number(),
    engineVersion: v.string(),
    createdAt: v.number(),
  })
    .index("by_createdAt", ["createdAt"])
    .index("by_client_createdAt", ["clientKey", "createdAt"])
    .index("by_verdict_createdAt", ["verdict", "createdAt"]),

  // Token buckets for distributed rate limiting.
  rateBuckets: defineTable({
    key: v.string(),
    tokens: v.number(),
    updatedAt: v.number(),
  }).index("by_key", ["key"]),

  // Results of CI / release security audits, shown on the dashboard.
  buildAudits: defineTable({
    commit: v.string(),
    branch: v.string(),
    environment: v.string(),
    passed: v.boolean(),
    detectionRate: v.number(),
    falsePositiveRate: v.number(),
    p95Ms: v.number(),
    checks: v.array(v.object({ name: v.string(), passed: v.boolean(), detail: v.string() })),
    createdAt: v.number(),
  }).index("by_createdAt", ["createdAt"]),
});
