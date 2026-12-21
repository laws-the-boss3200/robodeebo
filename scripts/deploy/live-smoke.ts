// VERIFY stage: real smoke checks against https://www.robodeebo.online.
//   npx tsx scripts/deploy/live-smoke.ts --base-url https://www.robodeebo.online --report reports/smoke-live.json
// Exits 1 when any check misses, and prints every failed check.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEPLOY } from "./lib";
import { runLiveSmoke } from "./live-smoke-lib";

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

(async () => {
  const baseUrl = arg("base-url") || process.env.SMOKE_BASE_URL || DEPLOY.liveUrl;
  const attempts = Number(arg("attempts") || "1");
  const delayMs = Number(arg("delay-ms") || "0");
  const reportPath = arg("report");

  const report = await runLiveSmoke({ baseUrl, attempts, delayMs, log: (line) => console.log(line) });

  if (reportPath) {
    mkdirSync(dirname(reportPath), { recursive: true });
    writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
  }

  if (report.ok) {
    console.log(`\nLIVE SMOKE PASSED: ${report.passed}/${report.checks.length} checks against ${report.baseUrl}`);
    process.exit(0);
  }

  console.error(`\nLIVE SMOKE FAILED: ${report.failed} of ${report.checks.length} checks failed against ${report.baseUrl}`);
  for (const check of report.checks.filter((item) => !item.ok)) console.error(`  FAILED ${check.name}: ${check.detail}`);
  console.error(`::error title=Live smoke failed::${report.failed} of ${report.checks.length} smoke checks failed against ${report.baseUrl}`);
  process.exit(1);
})();
