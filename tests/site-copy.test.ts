import { describe, expect, it } from "vitest";
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

const root = join(__dirname, "..");
const read = (path: string) => readFileSync(join(root, path), "utf8");

const LANDING = read("public/index.html");
const PRIVACY = read("public/privacy.html");
const ENGINE = read("public/threat-engine.html");
const ECOSYSTEM = read("public/ecosystem.html");
const MIDDLEWARE = read("middleware.ts");
const NEXT_CONFIG = read("next.config.ts");

describe("going live copy", () => {
  it("has no beta, invite or grandfathered pricing language", () => {
    for (const page of [LANDING, PRIVACY, ECOSYSTEM]) {
      expect(page.toLowerCase()).not.toMatch(/private beta|invite[- ]only|invite code|request an invite|beta access|beta queue/);
    }
    expect(LANDING.toLowerCase()).not.toContain("grandfathered");
    expect(LANDING).not.toMatch(/RD-A60A191085/);
  });

  it("offers normal signup and login", () => {
    expect(LANDING).toContain('href="/signup"');
    expect(LANDING).toContain('href="/login"');
    expect(existsSync(join(root, "app/signup/page.tsx"))).toBe(true);
    expect(existsSync(join(root, "app/login/page.tsx"))).toBe(true);
  });

  it("says Robo Deebo is free for now", () => {
    expect(LANDING).toMatch(/free for now/i);
    expect(LANDING).not.toMatch(/during the private beta/i);
  });

  it("only claims what was built", () => {
    expect(LANDING).not.toMatch(/DeepSeek/i);
    expect(LANDING).toContain("Google Safe Browsing");
    expect(LANDING).toContain("URLhaus");
    expect(LANDING).toMatch(/Cleared at the door/);
    expect(LANDING).toMatch(/Not getting in/);
    expect(PRIVACY).toMatch(/30 days/);
    expect(PRIVACY).toMatch(/read-only/);
    expect(ENGINE).toMatch(/does not present a risk score/i);
  });
});

describe("navigation and links", () => {
  it("has a threat engine page instead of a dead link", () => {
    expect(existsSync(join(root, "public/threat-engine.html"))).toBe(true);
    expect(LANDING).toContain('href="/threat-engine"');
    expect(NEXT_CONFIG).toContain('source: "/threat-engine"');
  });

  it("every internal landing-page link resolves", () => {
    const links = [...LANDING.matchAll(/href="([^"]+)"/g)].map((m) => m[1]!).filter((h) => !/^(#|mailto:|https?:)/.test(h));
    const exists = (href: string) => {
      const clean = href.replace(/\/$/, "") || "/";
      if (clean === "/" || clean === "/dashboard" || clean === "/login" || clean === "/signup" || clean === "/threat-engine" || clean === "/privacy" || clean === "/ecosystem") return true;
      const file = clean.startsWith("/") ? `public${clean}` : `public/${clean}`;
      return existsSync(join(root, file));
    };
    for (const link of links) expect(exists(link), `broken link: ${link}`).toBe(true);
  });

  it("keeps the firewall monitor reachable as its own tab", () => {
    const workspace = read("components/Workspace.tsx");
    expect(workspace).toContain("Firewall monitor");
    expect(workspace).toContain("Activity log");
    expect(workspace).toContain("Inbox");
  });
});

describe("search visibility", () => {
  it("serves robots.txt and a sitemap", () => {
    expect(read("public/robots.txt")).toContain("Sitemap: https://www.robodeebo.online/sitemap.xml");
    const sitemap = read("public/sitemap.xml");
    expect(sitemap).toContain("<loc>https://www.robodeebo.online/</loc>");
    expect(sitemap).toContain("/threat-engine");
  });

  it("has canonical and Open Graph tags on every public page", () => {
    for (const page of [LANDING, PRIVACY, ENGINE, ECOSYSTEM]) {
      expect(page).toContain('rel="canonical" href="https://www.robodeebo.online');
      expect(page).toContain('property="og:url"');
      expect(page).toContain('property="og:title"');
    }
  });

  it("does not send a noindex header and does not leak the verdict header", () => {
    expect(MIDDLEWARE).not.toMatch(/x-robots-tag/i);
    expect(MIDDLEWARE.toLowerCase()).not.toContain("x-deebo-verdict");
  });
});
