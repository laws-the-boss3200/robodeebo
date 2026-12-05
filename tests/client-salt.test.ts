import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { clientKey, DEV_CLIENT_KEY_SALT, resolveClientSalt } from "@/lib/security/traffic";
import { envSchema, productionIssues, productionWarnings } from "@/lib/env";

const MESH_A = "mesh-secret-for-deployment-a-aaaaaaaa";
const MESH_B = "mesh-secret-for-deployment-b-bbbbbbbb";

// resolveClientSalt falls back to process.env when no secret argument is given,
// and a real deployment (including the Vercel build) sets MESH_SHARED_SECRET.
// Each test therefore starts from a known-empty salt environment, and the real
// values are restored afterwards so nothing else in the run sees them changed.
const SALT_ENV = ["MESH_SHARED_SECRET", "CLIENT_KEY_SALT"] as const;
let savedEnv: Record<string, string | undefined> = {};

beforeEach(() => {
  savedEnv = {};
  for (const key of SALT_ENV) {
    savedEnv[key] = process.env[key];
    delete process.env[key];
  }
});

afterEach(() => {
  for (const key of SALT_ENV) {
    const value = savedEnv[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

describe("client key salt resolution", () => {
  it("uses an explicit salt verbatim", async () => {
    expect(await resolveClientSalt("a-real-salt", MESH_A)).toBe("a-real-salt");
  });

  it("derives a stable 32-character salt from the mesh secret when unset", async () => {
    const unset = await resolveClientSalt(undefined, MESH_A);
    const devDefault = await resolveClientSalt(DEV_CLIENT_KEY_SALT, MESH_A);
    expect(unset).toMatch(/^[0-9a-f]{32}$/);
    expect(unset).toBe(devDefault);
    expect(unset).not.toBe(DEV_CLIENT_KEY_SALT);
  });

  it("derives a different salt per deployment", async () => {
    expect(await resolveClientSalt(undefined, MESH_A)).not.toBe(await resolveClientSalt(undefined, MESH_B));
  });

  it("falls back to the development salt only when no secret exists at all", async () => {
    // Cleared by beforeEach: a MESH_SHARED_SECRET inherited from the build
    // environment must not leak into this case.
    expect(process.env.MESH_SHARED_SECRET).toBeUndefined();
    expect(await resolveClientSalt(undefined, undefined)).toBe(DEV_CLIENT_KEY_SALT);
    expect(await resolveClientSalt(undefined, "")).toBe(DEV_CLIENT_KEY_SALT);
  });

  it("still hashes distinct clients to distinct keys", async () => {
    const salt = await resolveClientSalt(undefined, MESH_A);
    expect(await clientKey("203.0.113.9", salt)).not.toBe(await clientKey("203.0.113.10", salt));
    expect(await clientKey("203.0.113.9", salt)).toBe(await clientKey("203.0.113.9", salt));
  });
});

describe("production env gate", () => {
  it("passes and reports derivation when the salt comes from the mesh secret", () => {
    const env = envSchema.parse({ VERCEL_ENV: "production", NEXT_PUBLIC_CONVEX_URL: "https://x.convex.cloud", MESH_SHARED_SECRET: "m".repeat(40) });
    expect(productionIssues(env)).toHaveLength(0);
    expect(productionWarnings(env)).toEqual(["CLIENT_KEY_SALT is not set; deriving one from MESH_SHARED_SECRET."]);
  });

  it("passes an in-memory production build but warns that the salt is missing", () => {
    const env = envSchema.parse({ VERCEL_ENV: "production" });
    expect(productionIssues(env)).toHaveLength(0);
    expect(productionWarnings(env).join(" ")).toContain("CLIENT_KEY_SALT is not set");
  });

  it("warns about the in-memory backend only when the build skips Convex", () => {
    const env = envSchema.parse({ VERCEL_ENV: "production", CLIENT_KEY_SALT: "a-unique-production-salt" });
    expect(productionWarnings(env).join(" ")).toContain("in-memory backend");
    expect(productionWarnings(env, { convexDeploy: true }).join(" ")).not.toContain("in-memory backend");
  });

  it("stays quiet when an explicit salt is set", () => {
    const env = envSchema.parse({ VERCEL_ENV: "production", CLIENT_KEY_SALT: "a-unique-production-salt" });
    expect(productionWarnings(env).join(" ")).not.toContain("CLIENT_KEY_SALT");
  });

  it("still fails production when SECURITY_MODE is not enforce", () => {
    const env = envSchema.parse({ VERCEL_ENV: "production", SECURITY_MODE: "monitor" });
    expect(productionIssues(env)).toEqual(["SECURITY_MODE should be 'enforce' in production"]);
  });
});
