import { z } from "zod";

// Single source of truth for configuration across Vercel (Next.js) and Convex.
// Variables marked [convex] must also be set on the Convex deployment
// (`npx convex env set NAME value`); scripts/sync-env.ts does both.

const optionalUrl = z.preprocess((v) => (v === "" ? undefined : v), z.string().url().optional());
const optionalStr = z.preprocess((v) => (v === "" ? undefined : v), z.string().optional());

export const envSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    VERCEL_ENV: z.enum(["development", "preview", "production"]).optional(),

    // Convex
    NEXT_PUBLIC_CONVEX_URL: optionalUrl, // set automatically by `convex deploy` during Vercel builds
    MESH_SHARED_SECRET: optionalStr, // [convex] authenticates Next.js -> Convex and mesh sites -> /inspect
    CLIENT_KEY_SALT: z.string().min(8).default("robodeebo-dev-salt"), // [convex] hashes client IPs

    // Canonical domain
    NEXT_PUBLIC_SITE_HOST: z.string().regex(/^[a-z0-9.-]+$/i).default("www.robodeebo.online"),
    CANONICAL_REDIRECT: z.enum(["on", "off"]).default("off"), // on = redirect robodeebo.vercel.app -> www.robodeebo.online in production

    // Mail connection and link reputation
    GOOGLE_CLIENT_ID: optionalStr,
    GOOGLE_CLIENT_SECRET: optionalStr,
    GOOGLE_REDIRECT_URI: optionalUrl,
    GOOGLE_SAFE_BROWSING_API_KEY: optionalStr,
    // Optional. URLhaus (abuse.ch) Auth-Key; when unset, the scanner skips URLhaus.
    URLHAUS_AUTH_KEY: optionalStr,

    // Breach monitoring, attachment reputation and scheduled rescans
    HIBP_API_KEY: optionalStr,
    VIRUSTOTAL_API_KEY: optionalStr,
    CRON_SECRET: optionalStr,
    // Web Push (VAPID). Generate with `npx web-push generate-vapid-keys`.
    VAPID_PUBLIC_KEY: optionalStr,
    VAPID_PRIVATE_KEY: optionalStr,
    VAPID_SUBJECT: optionalStr,
    // [convex] Public site origin; the daily Convex cron calls it to send push.
    APP_ORIGIN: optionalUrl,

    // PayPal (server-only; the secret must never reach the browser)
    PAYPAL_ENV: z.enum(["sandbox", "live"]).default("sandbox"),
    PAYPAL_CLIENT_ID: optionalStr,
    PAYPAL_CLIENT_SECRET: optionalStr,

    // Security behavior
    SECURITY_MODE: z.enum(["monitor", "enforce"]).default("enforce"),

    // Existing orchestrator integrations
    INVITE_WEBHOOK_URL: optionalUrl,
    CREAO_RUN_URL: optionalUrl,
    CREAO_API_KEY: optionalStr,
    OPENCODE_URL: z.string().url().default("http://127.0.0.1:4096"),
    ALPHASIGNAL_BASE_URL: optionalUrl,
    ALPHASIGNAL_API_KEY: optionalStr,
    REQUEST_TIMEOUT_MS: z.coerce.number().int().positive().default(15000),
  })
  .superRefine((env, ctx) => {
    if (env.NEXT_PUBLIC_CONVEX_URL && !env.MESH_SHARED_SECRET) {
      ctx.addIssue({ code: "custom", path: ["MESH_SHARED_SECRET"], message: "required when NEXT_PUBLIC_CONVEX_URL is set" });
    }
    if (env.MESH_SHARED_SECRET && env.MESH_SHARED_SECRET.length < 32) {
      ctx.addIssue({ code: "custom", path: ["MESH_SHARED_SECRET"], message: "must be at least 32 characters" });
    }
  });

export type Env = z.infer<typeof envSchema>;

let cached: Env | null = null;

/**
 * NEXT_PUBLIC_* values injected by `convex deploy` exist only at build time. Next.js inlines
 * literal `process.env.NEXT_PUBLIC_X` references into server bundles, so read them literally
 * here; otherwise the runtime falls back to the in-memory backend.
 */
function buildInlined(): Record<string, string | undefined> {
  const v: Record<string, string | undefined> = {
    NEXT_PUBLIC_CONVEX_URL: process.env.NEXT_PUBLIC_CONVEX_URL,
    NEXT_PUBLIC_SITE_HOST: process.env.NEXT_PUBLIC_SITE_HOST,
  };
  return Object.fromEntries(Object.entries(v).filter(([, x]) => x));
}

export function getEnv(source: Record<string, string | undefined> = process.env): Env {
  if (source === process.env && cached) return cached;
  const input = source === process.env ? { ...buildInlined(), ...process.env } : source;
  const parsed = envSchema.safeParse(input);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
    throw new Error(`Invalid environment: ${issues}`);
  }
  if (source === process.env) cached = parsed.data;
  return parsed.data;
}

/**
 * Build-time production gate (run by scripts/vercel-build.ts when VERCEL_ENV=production).
 * Failing here fails the Vercel build, so the previous production deployment stays live.
 */
export function productionIssues(env: Env): string[] {
  const issues: string[] = [];
  if (env.SECURITY_MODE !== "enforce") issues.push("SECURITY_MODE should be 'enforce' in production");
  return issues;
}

/**
 * Non-fatal production notes. CLIENT_KEY_SALT is not blocked at build time because the
 * runtime derives a deployment-unique salt from MESH_SHARED_SECRET whenever Convex is
 * configured (see resolveClientSalt). Only a deployment with neither, which therefore
 * persists nothing, falls back to the development salt.
 */
export function productionWarnings(env: Env, options: { convexDeploy?: boolean } = {}): string[] {
  const warnings: string[] = [];
  if (env.CLIENT_KEY_SALT === "robodeebo-dev-salt") {
    warnings.push(
      env.MESH_SHARED_SECRET
        ? "CLIENT_KEY_SALT is not set; deriving one from MESH_SHARED_SECRET."
        : "CLIENT_KEY_SALT is not set and no MESH_SHARED_SECRET exists: client keys use the development salt. Set CLIENT_KEY_SALT before hosting a Convex deployment.",
    );
  }
  // `convex deploy` injects NEXT_PUBLIC_CONVEX_URL into the Next build only, so it is absent from this
  // process even when Convex runs. Warn about the in-memory backend only when the build skips Convex.
  if (!env.NEXT_PUBLIC_CONVEX_URL && !options.convexDeploy) {
    warnings.push("NEXT_PUBLIC_CONVEX_URL is not set: this deployment uses the in-memory backend and stores no data.");
  }
  return warnings;
}

/** Names of variables that must exist on both Vercel and Convex. */
export const SHARED_WITH_CONVEX = ["MESH_SHARED_SECRET", "CLIENT_KEY_SALT"] as const;
