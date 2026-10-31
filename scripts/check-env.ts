// Validate the unified environment (process env + .env.local) and show what is configured.
import { existsSync, readFileSync } from "node:fs";
import { envSchema, SHARED_WITH_CONVEX } from "../lib/env";

const file = process.argv.includes("--file") ? process.argv[process.argv.indexOf("--file") + 1] : ".env.local";
const fromFile: Record<string, string> = {};
if (existsSync(file)) {
  for (const line of readFileSync(file, "utf8").split("\n")) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m) fromFile[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
}
const merged = { ...fromFile, ...process.env } as Record<string, string | undefined>;
const parsed = envSchema.safeParse(merged);
const keys = Object.keys(envSchema.shape);
for (const k of keys) console.log(`${merged[k] ? "set  " : "unset"}  ${k}${(SHARED_WITH_CONVEX as readonly string[]).includes(k) ? "  [vercel+convex]" : ""}`);
console.log(`${merged.CONVEX_DEPLOY_KEY ? "set  " : "unset"}  CONVEX_DEPLOY_KEY  [vercel build only]`);
if (!parsed.success) {
  console.error("\nInvalid environment:\n" + parsed.error.issues.map((i) => `  - ${i.path.join(".")}: ${i.message}`).join("\n"));
  process.exit(1);
}
console.log("\nEnvironment OK");
