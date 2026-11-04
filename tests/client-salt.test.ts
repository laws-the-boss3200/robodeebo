import { describe, expect, it } from "vitest";
import { clientKey, DEV_CLIENT_KEY_SALT, resolveClientSalt } from "@/lib/security/traffic";
import { envSchema, productionIssues, productionWarnings } from "@/lib/env";

const MESH_A = "mesh-secret-for-deployment-a-aaaaaaaa";
const MESH_B = "mesh-secret-for-deployment-b-bbbbbbbb";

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

  it("stays quiet when an explicit salt is set", () => {
    const env = envSchema.parse({ VERCEL_ENV: "production", CLIENT_KEY_SALT: "a-unique-production-salt" });
    expect(productionWarnings(env).join(" ")).not.toContain("CLIENT_KEY_SALT");
  });

  it("still fails production when SECURITY_MODE is not enforce", () => {
    const env = envSchema.parse({ VERCEL_ENV: "production", SECURITY_MODE: "monitor" });
    expect(productionIssues(env)).toEqual(["SECURITY_MODE should be 'enforce' in production"]);
  });
});
