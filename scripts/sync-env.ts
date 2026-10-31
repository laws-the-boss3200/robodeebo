// Push one env file to both Vercel and Convex so the two never drift.
//   npx tsx scripts/sync-env.ts --file .env.production            (dry run: prints the plan)
//   npx tsx scripts/sync-env.ts --file .env.production --apply    (requires VERCEL_TOKEN + CONVEX_DEPLOY_KEY)
// Vercel values are piped via stdin; Convex values go through `convex env set`.
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { envSchema, productionIssues, SHARED_WITH_CONVEX } from "../lib/env";

const args = process.argv.slice(2);
const file = args.includes("--file") ? args[args.indexOf("--file") + 1] : ".env.production";
const apply = args.includes("--apply");
const target = args.includes("--target") ? args[args.indexOf("--target") + 1] : "production";

const vars: Record<string, string> = {};
for (const line of readFileSync(file, "utf8").split("\n")) {
  const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
  if (m && m[2] !== "") vars[m[1]] = m[2].replace(/^["']|["']$/g, "");
}
const check = envSchema.safeParse({ ...vars, VERCEL_ENV: target === "production" ? "production" : "preview", NEXT_PUBLIC_CONVEX_URL: vars.NEXT_PUBLIC_CONVEX_URL || "https://placeholder.convex.cloud" });
if (check.success && target === "production" && productionIssues(check.data).length) {
  console.error("Refusing to sync: " + productionIssues(check.data).join("; "));
  process.exit(1);
}
if (!check.success) {
  console.error("Refusing to sync invalid env:\n" + check.error.issues.map((i) => `  - ${i.path.join(".")}: ${i.message}`).join("\n"));
  process.exit(1);
}

const vercelVars = Object.keys(vars).filter((k) => k !== "NEXT_PUBLIC_CONVEX_URL"); // injected by convex deploy at build time
const convexVars = Object.keys(vars).filter((k) => (SHARED_WITH_CONVEX as readonly string[]).includes(k));

console.log(`Vercel (${target}): ${vercelVars.join(", ")}`);
console.log(`Convex: ${convexVars.join(", ")}`);
if (!apply) { console.log("\nDry run. Re-run with --apply to push."); process.exit(0); }

if (!process.env.VERCEL_TOKEN || !process.env.CONVEX_DEPLOY_KEY) {
  console.error("Set VERCEL_TOKEN and CONVEX_DEPLOY_KEY in your shell to apply.");
  process.exit(1);
}
const sh = (cmd: string, argv: string[], input?: string) => {
  const r = spawnSync(cmd, argv, { input, stdio: ["pipe", "inherit", "inherit"], env: process.env });
  if (r.status !== 0) throw new Error(`${cmd} ${argv.slice(0, 3).join(" ")} failed`);
};
for (const k of vercelVars) {
  spawnSync("npx", ["vercel", "env", "rm", k, target, "--yes", "--token", process.env.VERCEL_TOKEN], { stdio: "ignore" });
  sh("npx", ["vercel", "env", "add", k, target, "--token", process.env.VERCEL_TOKEN], vars[k]);
}
for (const k of convexVars) sh("npx", ["convex", "env", "set", k, "--", vars[k]]);
console.log("\nSynced.");
