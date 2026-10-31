// Release security benchmark: detection quality, false positives, latency,
// rate limiting and code-audit rubric. Fails the build if any gate fails, and
// records the result on the Convex dashboard when credentials are available.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { inspectPayload } from "../lib/security/engine";
import { consumeToken, RATE_LIMITS } from "../lib/security/traffic";
import { BENIGN, MALICIOUS } from "../tests/fixtures/corpus";
import { runCodeAudit, type Check } from "./code-audit";

export const GATES = { minDetection: 0.95, maxFalsePositive: 0.02, maxP95Ms: 2 };

function percentile(xs: number[], p: number) {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))];
}

export function runBenchmark() {
  const missed = MALICIOUS.filter((s) => inspectPayload(s.input).verdict === "allow").map((s) => s.name);
  const falsePos = BENIGN.filter((s) => inspectPayload(s.input).verdict !== "allow").map((s) => s.name);
  const detectionRate = 1 - missed.length / MALICIOUS.length;
  const falsePositiveRate = falsePos.length / BENIGN.length;

  const timings: number[] = [];
  const all = [...MALICIOUS, ...BENIGN];
  for (let i = 0; i < 20; i++) for (const s of all) { const t = performance.now(); inspectPayload(s.input); timings.push(performance.now() - t); }
  const p95Ms = percentile(timings, 95);

  let state = null; let allowed = 0;
  for (let i = 0; i < RATE_LIMITS.api.capacity * 2; i++) { const d = consumeToken(state, RATE_LIMITS.api, 0); state = d.state; if (d.allowed) allowed++; }

  const checks: Check[] = [
    { name: "Detection rate", passed: detectionRate >= GATES.minDetection, detail: `${(detectionRate * 100).toFixed(1)}% of ${MALICIOUS.length} attacks (gate ≥ ${GATES.minDetection * 100}%)${missed.length ? "; missed: " + missed.join(", ") : ""}` },
    { name: "False-positive rate", passed: falsePositiveRate <= GATES.maxFalsePositive, detail: `${(falsePositiveRate * 100).toFixed(1)}% of ${BENIGN.length} benign (gate ≤ ${GATES.maxFalsePositive * 100}%)${falsePos.length ? "; flagged: " + falsePos.join(", ") : ""}` },
    { name: "Inspection latency p95", passed: p95Ms <= GATES.maxP95Ms, detail: `${p95Ms.toFixed(3)}ms (gate ≤ ${GATES.maxP95Ms}ms)` },
    { name: "Rate limiter enforces burst cap", passed: allowed === RATE_LIMITS.api.capacity, detail: `${allowed}/${RATE_LIMITS.api.capacity * 2} burst requests admitted` },
    ...runCodeAudit(),
  ];
  return { passed: checks.every((c) => c.passed), detectionRate, falsePositiveRate, p95Ms, checks };
}

async function recordToConvex(result: ReturnType<typeof runBenchmark>) {
  const url = process.env.NEXT_PUBLIC_CONVEX_URL;
  const secret = process.env.MESH_SHARED_SECRET;
  if (!url || !secret || (url.includes("127.0.0.1") && !process.env.ALLOW_LOCAL_AUDIT)) return "skipped (no Convex credentials)";
  const { ConvexHttpClient } = await import("convex/browser");
  const { api } = await import("../convex/_generated/api");
  const client = new ConvexHttpClient(url);
  await client.mutation(api.audits.record, {
    secret,
    commit: process.env.VERCEL_GIT_COMMIT_SHA || process.env.GITHUB_SHA || "local",
    branch: process.env.VERCEL_GIT_COMMIT_REF || process.env.GITHUB_REF_NAME || "local",
    environment: process.env.VERCEL_ENV || (process.env.GITHUB_ACTIONS ? "ci" : "local"),
    passed: result.passed,
    detectionRate: result.detectionRate,
    falsePositiveRate: result.falsePositiveRate,
    p95Ms: result.p95Ms,
    checks: result.checks.map((c) => ({ ...c, detail: c.detail.slice(0, 300) })),
  });
  return "recorded";
}

if (require.main === module) {
  (async () => {
    const result = runBenchmark();
    for (const c of result.checks) console.log(`${c.passed ? "PASS" : "FAIL"}  ${c.name} - ${c.detail}`);
    mkdirSync(join(__dirname, "..", "reports"), { recursive: true });
    writeFileSync(join(__dirname, "..", "reports", "security-benchmark.json"), JSON.stringify({ ...result, at: new Date().toISOString() }, null, 2));
    try { console.log(`Convex audit record: ${await recordToConvex(result)}`); } catch (e) { console.warn("Convex audit record failed:", e instanceof Error ? e.message : e); }
    console.log(result.passed ? "\nSecurity benchmark PASSED" : "\nSecurity benchmark FAILED");
    process.exit(result.passed ? 0 : 1);
  })();
}
