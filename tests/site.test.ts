import { describe, expect, it } from "vitest";
import { NextRequest, type NextFetchEvent } from "next/server";
import { canonicalRedirect, CANONICAL_HOST, SITE_URL } from "@/lib/site";
import { middleware } from "@/middleware";

describe("canonical domain", () => {
  it("is robodeebo.online", () => {
    expect(CANONICAL_HOST).toBe("robodeebo.online");
    expect(SITE_URL).toBe("https://robodeebo.online");
  });
  it("always sends www to the apex", () => {
    expect(canonicalRedirect("www.robodeebo.online", { redirectVercel: false })).toBe("https://robodeebo.online");
  });
  it("redirects the production vercel.app alias only when switched on", () => {
    expect(canonicalRedirect("robodeebo.vercel.app", { redirectVercel: false, vercelEnv: "production" })).toBeNull();
    expect(canonicalRedirect("robodeebo.vercel.app", { redirectVercel: true, vercelEnv: "production" })).toBe("https://robodeebo.online");
  });
  it("never redirects previews or the canonical host itself", () => {
    expect(canonicalRedirect("robodeebo-abc-cephaura.vercel.app", { redirectVercel: true, vercelEnv: "preview" })).toBeNull();
    expect(canonicalRedirect("robodeebo.online", { redirectVercel: true, vercelEnv: "production" })).toBeNull();
  });
  it("middleware issues a 308 that keeps path and query", () => {
    const ev = { waitUntil: () => undefined } as unknown as NextFetchEvent;
    const res = middleware(new NextRequest("https://www.robodeebo.online/dashboard?x=1", { headers: { host: "www.robodeebo.online" } }), ev);
    expect(res.status).toBe(308);
    expect(res.headers.get("location")).toBe("https://robodeebo.online/dashboard?x=1");
  });
});
