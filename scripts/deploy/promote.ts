// PROMOTE stage: create a Vercel production deployment for the tested commit and
// wait until it is READY and the live production alias routes to it.
//   DEPLOY_SHA=<commit> VERCEL_TOKEN=<token> npx tsx scripts/deploy/promote.ts
import { appendFileSync } from "node:fs";
import { DEPLOY } from "./lib";
import { createProductionDeployment, readVercelConfig, waitForAlias, waitForDeploymentReady } from "./vercel";

const log = (message: string) => console.log(`[promote] ${message}`);

function setOutputs(values: Record<string, string>) {
  for (const [key, value] of Object.entries(values)) console.log(`${key}=${value}`);
  const file = process.env.GITHUB_OUTPUT;
  if (file) appendFileSync(file, Object.entries(values).map(([key, value]) => `${key}=${value}\n`).join(""));
}

async function main() {
  const sha = (process.env.DEPLOY_SHA || process.env.GITHUB_SHA || "").trim();
  if (!/^[0-9a-f]{7,40}$/.test(sha)) throw new Error(`DEPLOY_SHA is missing or not a commit SHA: "${sha}"`);
  const cfg = readVercelConfig();
  log(`Creating a production deployment for ${DEPLOY.projectName} at commit ${sha}`);
  const created = await createProductionDeployment(cfg, sha);
  log(`Created deployment ${created.id} (${created.url})`);
  const ready = await waitForDeploymentReady(cfg, created.id, { log });
  log(`Deployment ${ready.id} is READY (${created.url})`);
  const primary = DEPLOY.productionAliases[0]!;
  if (!(await waitForAlias(cfg, primary, ready.id, { timeoutMs: 180_000, log }))) {
    throw new Error(`Deployment ${ready.id} is READY, but ${primary} is not routed to it after 3 minutes. Live was not verified.`);
  }
  log(`${primary} now routes to ${ready.id}`);
  setOutputs({ deployment_id: ready.id, deployment_url: created.url, sha });
}

main().catch((error) => {
  console.error(`::error::${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
