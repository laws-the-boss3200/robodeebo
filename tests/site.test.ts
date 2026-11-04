import { describe, expect, it } from "vitest";
import { NextRequest, type NextFetchEvent } from "next/server";
import { APEX_HOST, canonicalRedirect, CANONICAL_HOST, SITE_URL } from "@/lib/site";
import { middleware } from "@/middleware";

describe("canonical domain", () => {
  it("is www.robodeebo.online", () => {
    expect(CANONICAL_HOST).toBe("www.robodeebo.online");
    expect(APEX_HOST).toBe("robodeebo.online");
    expect(SITE_URL).toBe("https://www.robodeebo.online");
  });
  it("sends the apex to www", () => {
    expect(canonicalRedirect("robodeebo.online", { redirectVercel: false })).toBe("https://www.robodeebo.online");
  });
  it("never redirects www, so it cannot loop with Vercel's apex -> www redirect", () => {
    expect(canonicalRedirect("www.robodeebo.online", { redirectVercel: true, vercelEnv: "production" })).toBeNull();
  });
  it("redirects the production vercel.app alias only when switched on", () => {
    expect(canonicalRedirect("robodeebo.vercel.app", { redirectVercel: false, vercelEnv: "production" })).toBeNull();
    expect(canonicalRedirect("robodeebo.vercel.app", { redirectVercel: true, vercelEnv: "production" })).toBe("https://www.robodeebo.online");
  });
  it("never redirects previews", () => {
    expect(canonicalRedirect("robodeebo-abc-cephaura.vercel.app", { redirectVercel: true, vercelEnv: "preview" })).toBeNull();
  });
  it("middleware issues a 308 that keeps path and query", () => {
    const ev = { waitUntil: () => undefined } as unknown as NextFetchEvent;
    const res = middleware(new NextRequest("https://robodeebo.online/dashboard?x=1", { headers: { host: "robodeebo.online" } }), ev);
    expect(res.status).toBe(308);
    expect(res.headers.get("location")).toBe("https://www.robodeebo.online/dashboard?x=1");
  });
  it("middleware serves www directly instead of redirecting it", () => {
    const ev = { waitUntil: () => undefined } as unknown as NextFetchEvent;
    const res = middleware(new NextRequest("https://www.robodeebo.online/dashboard", { headers: { host: "www.robodeebo.online" } }), ev);
    expect(res.status).not.toBe(308);
    expect(res.headers.get("location")).toBeNull();
  });
});
