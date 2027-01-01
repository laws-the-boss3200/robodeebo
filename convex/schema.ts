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

  // ---- Robo Deebo inbox (added in the go-live release) ----
  // Existing tables above are untouched; these are new and additive.

  accounts: defineTable({
    email: v.string(),
    name: v.string(),
    passwordHash: v.string(),
    createdAt: v.number(),
  }).index("by_email", ["email"]),

  sessions: defineTable({
    userId: v.string(),
    tokenHash: v.string(),
    deviceId: v.string(),
    deviceLabel: v.string(),
    createdAt: v.number(),
    lastSeenAt: v.number(),
    revokedAt: v.optional(v.number()),
  })
    .index("by_tokenHash", ["tokenHash"])
    .index("by_user", ["userId"]),

  devices: defineTable({
    userId: v.string(),
    deviceId: v.string(),
    label: v.string(),
    fingerprint: v.string(),
    firstSeenAt: v.number(),
    lastSeenAt: v.number(),
  }).index("by_user", ["userId"]),

  signIns: defineTable({
    userId: v.string(),
    at: v.number(),
    ipKey: v.string(),
    deviceId: v.string(),
    succeeded: v.boolean(),
    reason: v.optional(v.string()),
  }).index("by_user_at", ["userId", "at"]),

  mailAccounts: defineTable({
    userId: v.string(),
    provider: v.string(),
    email: v.string(),
    scope: v.string(),
    connectedAt: v.number(),
    sealedAccess: v.string(),
    sealedRefresh: v.string(),
    tokenExpiresAt: v.number(),
    lastSyncAt: v.number(),
  }).index("by_user", ["userId"]),

  mailMessages: defineTable({
    userId: v.string(),
    messageId: v.string(),
    fromName: v.string(),
    fromAddress: v.string(),
    fromDomain: v.string(),
    replyTo: v.union(v.string(), v.null()),
    subject: v.string(),
    snippet: v.string(),
    receivedAt: v.number(),
    linkCount: v.number(),
    verdict: v.string(),
    quarantined: v.boolean(),
    tactics: v.array(v.object({ id: v.string(), label: v.string(), evidence: v.string() })),
    sender: v.object({
      spf: v.string(),
      dkim: v.string(),
      dmarc: v.string(),
      aligned: v.boolean(),
      displayNameSpoof: v.boolean(),
      newDomain: v.boolean(),
      knownSender: v.boolean(),
      reasons: v.array(v.string()),
    }),
    links: v.array(v.object({
      original: v.string(),
      finalUrl: v.string(),
      verdict: v.string(),
      reason: v.string(),
      sources: v.array(v.string()),
      hops: v.number(),
    })),
    reasons: v.array(v.string()),
    scannedAt: v.number(),
  })
    .index("by_user", ["userId"])
    .index("by_user_message", ["userId", "messageId"]),

  releases: defineTable({
    userId: v.string(),
    messageId: v.string(),
    method: v.string(),
    phrase: v.string(),
    at: v.number(),
  }).index("by_user", ["userId"]),

  // Copilot working state: profile, calendar, forms, files, approvals and task
  // memories, stored as one bounded JSON document per account.
  // Paid plan access bought through PayPal. One row per completed order.
  entitlements: defineTable({
    userId: v.string(),
    plan: v.string(),
    paypalOrderId: v.string(),
    status: v.string(),
    periodStart: v.number(),
    periodEnd: v.number(),
    createdAt: v.number(),
  })
    .index("by_user", ["userId"])
    .index("by_order", ["paypalOrderId"]),

  copilotState: defineTable({
    userId: v.string(),
    doc: v.string(),
    updatedAt: v.number(),
  }).index("by_user", ["userId"]),

  activity: defineTable({
    userId: v.string(),
    at: v.number(),
    actor: v.string(),
    action: v.string(),
    detail: v.string(),
  }).index("by_user_at", ["userId", "at"]),

  senderHistory: defineTable({
    userId: v.string(),
    domain: v.string(),
    seen: v.number(),
    firstSeenAt: v.number(),
    lastSeenAt: v.number(),
  }).index("by_user_domain", ["userId", "domain"]),

  // ---- Security app (added in feat/security-app) ----
  // Append-only user security events: history, alerts feed and score inputs.
  securityEvents: defineTable({
    userId: v.string(),
    at: v.number(),
    kind: v.string(),
    severity: v.string(), // info | good | warn | danger
    title: v.string(),
    detail: v.string(),
  }).index("by_user_at", ["userId", "at"]),

  // Emails the user owns and monitors for breaches (after ownership verification).
  breachMonitors: defineTable({
    userId: v.string(),
    email: v.string(),
    verified: v.boolean(),
    method: v.string(), // account | google | email_code
    codeHash: v.string(),
    codeExpiresAt: v.number(),
    codeAttempts: v.number(),
    createdAt: v.number(),
    verifiedAt: v.number(),
    lastCheckedAt: v.number(),
    verdict: v.string(), // "" | safe | flagged | unchecked
    breaches: v.array(v.object({ name: v.string(), date: v.string(), domain: v.optional(v.string()) })),
    lastAlertAt: v.number(),
  })
    .index("by_user", ["userId"])
    .index("by_user_email", ["userId", "email"])
    .index("by_verified", ["verified"]),

  // Web Push subscriptions (one row per browser/device endpoint).
  pushSubscriptions: defineTable({
    userId: v.string(),
    endpoint: v.string(),
    p256dh: v.string(),
    auth: v.string(),
    createdAt: v.number(),
    userAgent: v.optional(v.string()),
  })
    .index("by_user", ["userId"])
    .index("by_endpoint", ["endpoint"]),

  // Text alert settings (Sent.dm): verified phone, explicit consent, per-type toggles and delivery state.
  smsSettings: defineTable({
    userId: v.string(),
    phone: v.string(),
    verified: v.boolean(),
    verifiedAt: v.number(),
    optIn: v.boolean(),
    optInAt: v.number(),
    consentVersion: v.string(),
    alertBreach: v.boolean(),
    alertGmail: v.boolean(),
    alertBlocked: v.boolean(),
    codeHash: v.string(),
    codeExpiresAt: v.number(),
    codeAttempts: v.number(),
    lastSentAt: v.number(),
    lastMessageId: v.string(),
    lastDeliveryStatus: v.string(),
    lastKeyword: v.string(),
    lastKeywordAt: v.number(),
    updatedAt: v.number(),
  })
    .index("by_user", ["userId"])
    .index("by_phone", ["phone"]),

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
