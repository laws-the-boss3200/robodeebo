// SELF-HEAL stage: when live smoke fails, restore production to the newest
// deployment in deploy/good-deployments.json that passed smoke, then verify it.
//   npx tsx scripts/deploy/rollback.ts --failed-id dpl_... --failed-sha <sha> --record <path> --smoke-report reports/smoke-live.json
// Add --dry-run to show the chosen rollback target and change nothing.
//
// A run of this script never exits 0 (except --dry-run): a live smoke failure
// must fail the Actions run even after a clean rollback.
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { DEPLOY, RECORD_PATH, failedCheckLines, formatRollbackSummary, parseRecord, pickRollbackTarget } from "./lib";
import { runLiveSmoke, type SmokeReport } from "./live-smoke-lib";
import { readVercelConfig, rollbackProduction } from "./vercel";

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function writeSummary(markdown: string) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (file) appendFileSync(file, `${markdown}\n`);
}

async function main() {
  const failedId = (arg("failed-id") || process.env.FAILED_DEPLOYMENT_ID || "").trim();
  const failedSha = (arg("failed-sha") || process.env.FAILED_SHA || "").trim();
  const recordPath = arg("record") || RECORD_PATH;
  const smokeReportPath = arg("smoke-report");
  const dryRun = process.argv.includes("--dry-run");

  const record = parseRecord(readFileSync(recordPath, "utf8"));
  const target = pickRollbackTarget(record, failedId);
  let failedChecks: string[] = [];
  if (smokeReportPath && existsSync(smokeReportPath)) {
    const report = JSON.parse(readFileSync(smokeReportPath, "utf8")) as SmokeReport;
    failedChecks = failedCheckLines(report.checks ?? []);
  }

  if (!target) {
    const summary = [
      "## Production rollback",
      "",
      `- Failed smoke on deployment \`${failedId || "unknown"}\` (commit \`${failedSha || "unknown"}\`).`,
      "- Failed checks:",
      ...(failedChecks.length ? failedChecks.map((check) => `  - ${check}`) : ["  - see the Verify job log"]),
      `- **NO ROLLBACK TARGET**: \`${recordPath}\` has no good deployment other than the failed one. Manual action is required.`,
      "",
    ].join("\n");
    console.error(summary);
    writeSummary(summary);
    process.exit(2);
  }

  if (dryRun) {
    const summary = formatRollbackSummary({
      failedDeploymentId: failedId,
      failedSha,
      failedChecks,
      target,
      method: "(dry run)",
      rollbackOk: true,
      postSmokePassed: true,
      postSmokePassedCount: 0,
      postSmokeTotal: 0,
      postSmokeFailedChecks: [],
    });
    console.log(`DRY RUN: would roll production back from ${failedId || "(unknown)"} to ${target.deploymentId} (${target.sha}, ${target.url}). No Vercel changes made.`);
    console.log(summary);
    process.exit(0);
  }

  const cfg = readVercelConfig();
  let rollbackOk = true;
  let rollbackError = "";
  let method = "";
  try {
    const result = await rollbackProduction(cfg, target, { log: (line) => console.log(`[rollback] ${line}`) });
    method = result.method;
  } catch (error) {
    rollbackOk = false;
    rollbackError = error instanceof Error ? error.message : String(error);
    console.error(`[rollback] FAILED: ${rollbackError}`);
  }

  let postSmokePassed = false;
  let postSmokePassedCount = 0;
  let postSmokeTotal = 0;
  let postSmokeFailedChecks: string[] = [];
  if (rollbackOk) {
    console.log(`[rollback] Verifying rolled-back production at ${DEPLOY.liveUrl}`);
    const report = await runLiveSmoke({
      baseUrl: DEPLOY.liveUrl,
      attempts: 6,
      delayMs: 10_000,
      log: (line) => console.log(`[post-smoke] ${line}`),
    });
    postSmokePassed = report.ok;
    postSmokePassedCount = report.passed;
    postSmokeTotal = report.checks.length;
    postSmokeFailedChecks = failedCheckLines(report.checks);
  }

  const summary = formatRollbackSummary({
    failedDeploymentId: failedId,
    failedSha,
    failedChecks,
    target,
    method,
    rollbackOk,
    rollbackError,
    postSmokePassed,
    postSmokePassedCount,
    postSmokeTotal,
    postSmokeFailedChecks,
  });
  console.log(`\n${summary}`);
  writeSummary(summary);
  console.error(`::error title=Production rollback::Live smoke failed on ${failedId || "the new deployment"}; rolled back to ${target.deploymentId}. See the job summary.`);

  // Always fail the run: the new deployment did not pass live smoke.
  process.exit(rollbackOk && postSmokePassed ? 1 : 2);
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`::error title=Rollback error::${message}`);
  writeSummary(`## Production rollback\n\n- **Rollback script error**: ${message}. Manual action is required.\n`);
  process.exit(2);
});
