// Vercel build entrypoint. Every build release:
//   1. type-checks and runs the full test suite,
//   2. runs the security benchmark (detection, false positives, latency, code audit),
//   3. deploys Convex functions (when CONVEX_DEPLOY_KEY is set) and builds Next.js
//      with NEXT_PUBLIC_CONVEX_URL injected by `convex deploy`,
//   4. records the audit result on the Convex dashboard.
// Any failing gate fails the build, so Vercel never promotes it.
import { execFileSync, execSync } from "node:child_process";
import { getEnv, productionIssues } from "../lib/env";

const run = (cmd: string) => {
  console.log(`\n$ ${cmd}`);
  execSync(cmd, { stdio: "inherit", env: process.env });
};

const env = getEnv(); // throws on invalid configuration
if (process.env.VERCEL_ENV === "production") {
  const issues = productionIssues(env);
  if (issues.length) {
    console.error("Production environment is not ready:\n" + issues.map((i) => `  - ${i}`).join("\n"));
    console.error("Set these in Vercel -> Settings -> Environment Variables (see .env.example). The current deployment stays live.");
    process.exit(1);
  }
}

run("npm run typecheck");
run("npm run test");
run("npm run bench:security");

const deployKey = process.env.CONVEX_DEPLOY_KEY ?? "";
// A production key must never be used by preview builds (they would overwrite production Convex).
const useConvex =
  deployKey !== "" && (process.env.VERCEL_ENV === "production" || deployKey.startsWith("preview:") || !process.env.VERCEL_ENV);
if (deployKey && !useConvex) console.log("\nCONVEX_DEPLOY_KEY is a production key; skipping Convex on this non-production build.");

if (useConvex) {
  // Mirror the [convex] secrets onto the Convex deployment. Values are passed as args, never logged.
  for (const name of ["MESH_SHARED_SECRET", "CLIENT_KEY_SALT"] as const) {
    const value = process.env[name];
    if (!value) continue;
    console.log(`\n$ npx convex env set ${name} ***`);
    execFileSync("npx", ["convex", "env", "set", name, value], { stdio: ["ignore", "ignore", "inherit"], env: process.env });
  }
  run(`npx convex deploy --cmd "npm run bench:security && npm run build" --cmd-url-env-var-name NEXT_PUBLIC_CONVEX_URL`);
} else {
  console.log("\nCONVEX_DEPLOY_KEY not set: building without Convex (dashboard uses the in-memory backend).");
  run("npm run build");
}
