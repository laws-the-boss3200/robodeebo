// Record a deployment that just passed live smoke as the newest "last good".
//   DEPLOYMENT_ID=dpl_... DEPLOY_SHA=... DEPLOYMENT_URL=https://... npx tsx scripts/deploy/record-good.ts
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { RECORD_PATH, addGoodDeployment, parseRecord, type GoodDeploymentsRecord } from "./lib";

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

(async () => {
  const deploymentId = (arg("id") || process.env.DEPLOYMENT_ID || "").trim();
  const sha = (arg("sha") || process.env.DEPLOY_SHA || "").trim();
  const url = (arg("url") || process.env.DEPLOYMENT_URL || "").trim();
  const path = arg("record") || RECORD_PATH;
  if (!deploymentId.startsWith("dpl_")) throw new Error(`deployment id is missing or invalid: "${deploymentId}"`);
  if (!/^[0-9a-f]{7,40}$/.test(sha)) throw new Error(`commit SHA is missing or invalid: "${sha}"`);
  if (!/^https?:\/\//.test(url)) throw new Error(`deployment URL is missing or invalid: "${url}"`);

  const record: GoodDeploymentsRecord = existsSync(path)
    ? parseRecord(readFileSync(path, "utf8"))
    : { updatedAt: new Date(0).toISOString(), good: [] };
  const next = addGoodDeployment(record, { deploymentId, sha, url, verifiedAt: new Date().toISOString() });
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(next, null, 2)}\n`);
  console.log(`Recorded ${deploymentId} (${sha}) as good. ${next.good.length} good deployment(s) kept in ${path}.`);
})().catch((error) => {
  console.error(`::error::${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
