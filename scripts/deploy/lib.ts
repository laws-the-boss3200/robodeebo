// Pure helpers for the production deploy pipeline (promote, verify, roll back).
// No network and no filesystem here, so the logic is easy to test.

export const VERCEL_API = "https://api.vercel.com";

export const DEPLOY = {
  projectName: "robodeebo",
  projectId: "prj_gS2YE7RLv7e3gqPhJ2nQ0Z7rX2cq",
  teamId: "team_0yUEoyyhxXZmzItCWBUTAX6y",
  githubRepoId: 1421540375,
  productionBranch: "main",
  liveUrl: "https://www.robodeebo.online",
  productionAliases: ["www.robodeebo.online", "robodeebo.online", "robodeebo.vercel.app"],
} as const;

export const RECORD_PATH = "deploy/good-deployments.json";
export const MAX_GOOD_DEPLOYMENTS = 10;

export type GoodDeployment = {
  deploymentId: string;
  sha: string;
  url: string;
  verifiedAt: string;
};

export type GoodDeploymentsRecord = {
  updatedAt: string;
  good: GoodDeployment[];
};

function isGoodDeployment(value: unknown): value is GoodDeployment {
  if (!value || typeof value !== "object") return false;
  const entry = value as Record<string, unknown>;
  return (
    typeof entry.deploymentId === "string" &&
    entry.deploymentId.startsWith("dpl_") &&
    typeof entry.sha === "string" &&
    entry.sha.length > 0 &&
    typeof entry.url === "string" &&
    typeof entry.verifiedAt === "string"
  );
}

export function parseRecord(raw: string): GoodDeploymentsRecord {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new Error("good-deployments record is not valid JSON");
  }
  if (!data || typeof data !== "object" || !Array.isArray((data as { good?: unknown }).good)) {
    throw new Error("good-deployments record is malformed: expected { good: [...] }");
  }
  const good = (data as { good: unknown[] }).good;
  if (!good.every(isGoodDeployment)) throw new Error("good-deployments record has an invalid entry");
  const updatedAt = (data as { updatedAt?: unknown }).updatedAt;
  return { updatedAt: typeof updatedAt === "string" ? updatedAt : new Date(0).toISOString(), good };
}

/** Put the newest verified deployment first, drop duplicates, keep the last MAX entries. */
export function addGoodDeployment(
  record: GoodDeploymentsRecord,
  entry: GoodDeployment,
  now = new Date().toISOString(),
): GoodDeploymentsRecord {
  if (!isGoodDeployment(entry)) throw new Error("invalid good deployment entry");
  const good = [entry, ...record.good.filter((item) => item.deploymentId !== entry.deploymentId)].slice(0, MAX_GOOD_DEPLOYMENTS);
  return { updatedAt: now, good };
}

/** Newest recorded deployment that passed smoke, skipping the deployment that just failed. */
export function pickRollbackTarget(record: GoodDeploymentsRecord, failedDeploymentId: string): GoodDeployment | null {
  return record.good.find((item) => item.deploymentId !== failedDeploymentId) ?? null;
}

export function failedCheckLines(checks: { name: string; ok: boolean; detail: string }[]): string[] {
  return checks.filter((check) => !check.ok).map((check) => `${check.name}: ${check.detail}`);
}

export function formatRollbackSummary(input: {
  failedDeploymentId: string;
  failedSha: string;
  failedChecks: string[];
  target: GoodDeployment;
  method: string;
  rollbackOk: boolean;
  rollbackError?: string;
  postSmokePassed: boolean;
  postSmokePassedCount: number;
  postSmokeTotal: number;
  postSmokeFailedChecks: string[];
}): string {
  const lines: string[] = ["## Production rollback", ""];
  lines.push(`- Failed smoke on deployment \`${input.failedDeploymentId || "unknown"}\` (commit \`${input.failedSha || "unknown"}\`).`);
  if (input.failedChecks.length) {
    lines.push("- Failed checks:");
    for (const check of input.failedChecks) lines.push(`  - ${check}`);
  } else {
    lines.push("- The smoke report did not list failed checks. See the Verify job log.");
  }
  lines.push(`- Last good deployment: \`${input.target.deploymentId}\` (commit \`${input.target.sha}\`, verified ${input.target.verifiedAt}).`);
  if (!input.rollbackOk) {
    lines.push(`- **Rollback FAILED**: ${input.rollbackError ?? "unknown error"}. Production may still serve the failed deployment. Manual action is required.`);
  } else {
    lines.push(`- Rolled back to \`${input.target.deploymentId}\` via ${input.method}.`);
    if (input.postSmokePassed) {
      lines.push(`- Post-rollback live smoke: PASS (${input.postSmokePassedCount}/${input.postSmokeTotal} checks).`);
    } else {
      lines.push(`- **Post-rollback live smoke FAILED** (${input.postSmokePassedCount}/${input.postSmokeTotal} checks passed). Manual action is required.`);
      for (const check of input.postSmokeFailedChecks) lines.push(`  - ${check}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}
