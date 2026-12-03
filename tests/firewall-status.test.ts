import { describe, expect, it } from "vitest";
import {
  AUDIT_MAX_AGE_MS,
  auditIsStale,
  postureLabel,
  summarizeState,
  type AuditRecord,
  type InspectionRecord,
  type Posture,
} from "@/lib/security/state";

const NOW = Date.UTC(2026, 11, 3, 12, 0, 0);

function record(i: number, verdict: InspectionRecord["verdict"], at: number): InspectionRecord {
  return {
    id: `r${i}`,
    at,
    clientKey: `client-${i}`,
    method: "POST",
    path: "/inspect",
    verdict,
    score: verdict === "block" ? 95 : 0,
    categories: verdict === "allow" ? [] : ["sqli"],
    findings: [],
    trafficSignals: [],
    source: "test",
  };
}

function audit(createdAt: number, passed = true): AuditRecord {
  return {
    id: "a1",
    commit: "abcdef1234567890",
    branch: "main",
    environment: "test",
    passed,
    detectionRate: 0.99,
    falsePositiveRate: 0.01,
    p95Ms: 1.2,
    checks: [],
    createdAt,
  };
}

const stateWith = (records: InspectionRecord[], a: AuditRecord | null) => summarizeState(records, a, NOW, "memory");
const healthy = Array.from({ length: 10 }, (_, i) => record(i, "allow", NOW - 60_000));

describe("firewall headline", () => {
  it("never reports SECURE when nothing was inspected", () => {
    const state = stateWith([], audit(NOW - 60_000));
    expect(state.posture).toBe("secure");
    expect(postureLabel(state, NOW)).toBe("No traffic yet");
  });

  it("reports SECURE for real traffic with a fresh audit", () => {
    expect(postureLabel(stateWith(healthy, audit(NOW - 60_000)), NOW)).toBe("SECURE");
  });

  it("reports an out-of-date audit once the newest one is older than 7 days", () => {
    const stale = audit(NOW - AUDIT_MAX_AGE_MS - 24 * 60 * 60_000);
    expect(postureLabel(stateWith(healthy, stale), NOW)).toBe("Audit out of date");
  });

  it("treats a missing audit as out of date rather than secure", () => {
    expect(postureLabel(stateWith(healthy, null), NOW)).toBe("Audit out of date");
  });

  it("keeps the attack posture when the audit is current", () => {
    const attacked = Array.from({ length: 10 }, (_, i) => record(i, "block", NOW - 30_000));
    const state = stateWith(attacked, audit(NOW - 60_000));
    expect(state.posture).toBe<Posture>("under_attack");
    expect(postureLabel(state, NOW)).toBe("UNDER ATTACK");
  });

  it("maps elevated and unverified without inventing new states", () => {
    const flagged = [record(1, "flag", NOW - 60_000)];
    expect(postureLabel(stateWith(flagged, audit(NOW - 60_000)), NOW)).toBe("ELEVATED");
    expect(postureLabel({ posture: "unverified", totals: { inspected: 5, allowed: 5, flagged: 0, blocked: 0 }, audit: audit(NOW) }, NOW)).toBe("UNVERIFIED");
  });

  it("treats exactly 7 days as still current and one second past as stale", () => {
    expect(auditIsStale(audit(NOW - AUDIT_MAX_AGE_MS), NOW)).toBe(false);
    expect(auditIsStale(audit(NOW - AUDIT_MAX_AGE_MS - 1000), NOW)).toBe(true);
  });
});
