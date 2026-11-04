import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

// The account store (Convex) is down: the auth helpers throw instead of returning a result.
vi.mock("@/lib/workspace/auth", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/workspace/auth")>();
  return {
    ...actual,
    signIn: async () => {
      throw new Error("convex unreachable");
    },
    signUp: async () => {
      throw new Error("convex unreachable");
    },
  };
});

import { POST as loginPOST } from "@/app/api/auth/login/route";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { __resetMemoryForTests } from "@/lib/mesh";

let ip = 0;

function req(path: string, body: unknown) {
  return new NextRequest(`http://localhost${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": `198.51.100.${++ip % 250}`, "user-agent": "Mozilla/5.0 Chrome/131.0 Mac OS X" },
    body: JSON.stringify(body),
  });
}

beforeEach(() => {
  __resetMemoryForTests();
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("auth routes when the account store fails", () => {
  it("login answers JSON 503 instead of an empty 500", async () => {
    const res = await loginPOST(req("/api/auth/login", { email: "nobody@example.com", password: "wrongpassword" }));
    expect(res.status).toBe(503);
    expect(res.headers.get("content-type")).toContain("application/json");
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toContain("temporarily unavailable");
    expect(console.error).toHaveBeenCalledWith("auth login: account store failed:", "convex unreachable");
  });

  it("signup answers JSON 503 instead of an empty 500", async () => {
    const res = await signupPOST(req("/api/auth/signup", { name: "Ada", email: "ada@example.com", password: "correct horse battery" }));
    expect(res.status).toBe(503);
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toContain("temporarily unavailable");
    expect(console.error).toHaveBeenCalledWith("auth signup: account store failed:", "convex unreachable");
  });
});
