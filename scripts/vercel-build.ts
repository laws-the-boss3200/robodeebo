// Vercel build entrypoint. Every build release:
//   1. type-checks and runs the full test suite,
//   2. runs the security benchmark (detection, false positives, latency, code audit),
//   3. deploys Convex functions (when CONVEX_DEPLOY_KEY is set) and builds Next.js
//      with NEXT_PUBLIC_CONVEX_URL injected by `convex deploy`,
//   4. records the audit result on the Convex dashboard.
// Any failing gate fails the build, so Vercel never promotes it.
import { execSync } from "node:child_process";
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

if (process.env.CONVEX_DEPLOY_KEY) {
  run(`npx convex deploy --cmd "npm run bench:security && npm run build" --cmd-url-env-var-name NEXT_PUBLIC_CONVEX_URL`);
} else {
  console.log("\nCONVEX_DEPLOY_KEY not set: building without Convex (dashboard uses the in-memory backend).");
  run("npm run build");
}
