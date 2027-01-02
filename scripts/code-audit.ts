// Static code-security rubric. Runs in CI and inside every Vercel build.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

export interface Check { name: string; passed: boolean; detail: string }

const ROOT = join(__dirname, "..");
const SKIP = new Set(["node_modules", ".next", ".git", "_generated", "reports", "backend", ".vercel"]);

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx|js|mjs|html|json|ya?ml)$/.test(name) && !name.endsWith("package-lock.json")) out.push(p);
  }
  return out;
}

const SECRET_PATTERNS: [string, RegExp][] = [
  ["AWS access key", /AKIA[0-9A-Z]{16}/],
  ["GitHub token", /gh[pousr]_[A-Za-z0-9]{36,}/],
  ["Slack token", /xox[baprs]-[A-Za-z0-9-]{10,}/],
  ["Private key", /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/],
  ["Stripe live key", /sk_live_[A-Za-z0-9]{20,}/],
  ["Convex deploy key", /(prod|preview|dev):[a-z0-9-]+\|[A-Za-z0-9+/=]{20,}/],
  ["OpenAI key", /sk-(proj-)?[A-Za-z0-9_-]{32,}/],
];

// A mutating route is guarded when it parses JSON through readJson() or reads the
// raw body itself (for signature checks) while enforcing a MAX_*BYTES limit with a 413.
export function mutatingRouteEnforcesBodyLimit(source: string): boolean {
  if (/readJson\(/.test(source)) return true;
  return /\.(text|arrayBuffer)\(\)/.test(source) && /\bMAX_[A-Z0-9_]*BYTES\b/.test(source) && /\b413\b/.test(source);
}

export function runCodeAudit(): Check[] {
  const files = walk(ROOT);
  const checks: Check[] = [];
  const rel = (f: string) => relative(ROOT, f);
  const src = (f: string) => readFileSync(f, "utf8");
  const tsFiles = files.filter((f) => /\.(ts|tsx)$/.test(f) && !rel(f).startsWith("tests/") && !rel(f).startsWith("scripts/"));

  const leaks = files.flatMap((f) => SECRET_PATTERNS.filter(([, re]) => re.test(src(f))).map(([n]) => `${n} in ${rel(f)}`));
  checks.push({ name: "No hardcoded secrets", passed: leaks.length === 0, detail: leaks.length ? leaks.join(", ") : `${files.length} files scanned` });

  const dangerous = tsFiles.filter((f) => /\beval\s*\(|new Function\s*\(|dangerouslySetInnerHTML/.test(src(f))).map(rel);
  checks.push({ name: "No dynamic code execution / raw HTML injection", passed: dangerous.length === 0, detail: dangerous.join(", ") || "eval, new Function, dangerouslySetInnerHTML absent" });

  const routes = tsFiles.filter((f) => rel(f).startsWith("app/api/") && f.endsWith("route.ts"));
  const unguarded = routes.filter((f) => {
    const s = src(f);
    const mutates = /export (async function|function|\{[^}]*handle as) ?(POST|PUT|PATCH|DELETE)/.test(s) || /handle as (POST|PUT|PATCH|DELETE)/.test(s);
    return mutates && !mutatingRouteEnforcesBodyLimit(s);
  }).map(rel);
  checks.push({ name: "Mutating routes enforce body size limits", passed: unguarded.length === 0, detail: unguarded.join(", ") || `${routes.length} routes checked` });

  const uninspected = routes.filter((f) => {
    const s = src(f);
    return /readJson\(/.test(s) && !/guardBody\(|inspect\(/.test(s);
  }).map(rel);
  checks.push({ name: "Request bodies pass threat inspection", passed: uninspected.length === 0, detail: uninspected.join(", ") || "all body-reading routes inspect payloads" });

  const mw = src(join(ROOT, "middleware.ts"));
  checks.push({ name: "Edge rate limiting + security headers", passed: /consumeToken\(/.test(mw) && /securityHeaders\(\)/.test(mw), detail: "middleware.ts applies token-bucket limiter and CSP/HSTS headers" });

  const convexFns = readdirSync(join(ROOT, "convex")).filter((f) => f.endsWith(".ts") && !["schema.ts", "lib.ts", "http.ts", "crons.ts"].includes(f));
  const openWrites = convexFns.filter((f) => {
    const s = src(join(ROOT, "convex", f));
    const publicMutations = s.match(/export const \w+ = mutation\(\{[\s\S]*?\n\}\);/g) ?? [];
    return publicMutations.some((m) => !/assertMeshSecret\(/.test(m));
  });
  checks.push({ name: "Convex public mutations require mesh secret", passed: openWrites.length === 0, detail: openWrites.join(", ") || `${convexFns.length} function modules checked` });

  const gi = src(join(ROOT, ".gitignore"));
  checks.push({ name: "Env files are git-ignored", passed: /^\.env$/m.test(gi) && /\.env\*\.local/.test(gi), detail: ".env and .env*.local ignored" });

  return checks;
}

if (require.main === module) {
  const checks = runCodeAudit();
  for (const c of checks) console.log(`${c.passed ? "PASS" : "FAIL"}  ${c.name} - ${c.detail}`);
  process.exit(checks.every((c) => c.passed) ? 0 : 1);
}
