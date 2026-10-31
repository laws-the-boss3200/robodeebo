import { describe, expect, it } from "vitest";
import { NextRequest, type NextFetchEvent } from "next/server";
import { canonicalRedirect, CANONICAL_HOST, SITE_URL } from "@/lib/site";
import { middleware } from "@/middleware";

describe("canonical domain", () => {
  it("is robodeebo.space", () => {
    expect(CANONICAL_HOST).toBe("robodeebo.space");
    expect(SITE_URL).toBe("https://robodeebo.space");
  });
  it("always sends www to the apex", () => {
    expect(canonicalRedirect("www.robodeebo.space", { redirectVercel: false })).toBe("https://robodeebo.space");
  });
  it("redirects the production vercel.app alias only when switched on", () => {
    expect(canonicalRedirect("robodeebo.vercel.app", { redirectVercel: false, vercelEnv: "production" })).toBeNull();
    expect(canonicalRedirect("robodeebo.vercel.app", { redirectVercel: true, vercelEnv: "production" })).toBe("https://robodeebo.space");
  });
  it("never redirects previews or the canonical host itself", () => {
    expect(canonicalRedirect("robodeebo-abc-cephaura.vercel.app", { redirectVercel: true, vercelEnv: "preview" })).toBeNull();
    expect(canonicalRedirect("robodeebo.space", { redirectVercel: true, vercelEnv: "production" })).toBeNull();
  });
  it("middleware issues a 308 that keeps path and query", () => {
    const ev = { waitUntil: () => undefined } as unknown as NextFetchEvent;
    const res = middleware(new NextRequest("https://www.robodeebo.space/dashboard?x=1", { headers: { host: "www.robodeebo.space" } }), ev);
    expect(res.status).toBe(308);
    expect(res.headers.get("location")).toBe("https://robodeebo.space/dashboard?x=1");
  });
});
