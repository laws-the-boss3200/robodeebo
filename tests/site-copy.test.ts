import { describe, expect, it } from "vitest";
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

const root = join(__dirname, "..");
const read = (path: string) => readFileSync(join(root, path), "utf8");

const LANDING = read("public/index.html");
const SCAN = read("public/scan.html");
const PRIVACY = read("public/privacy.html");
const ENGINE = read("public/threat-engine.html");
const ECOSYSTEM = read("public/ecosystem.html");
const MIDDLEWARE = read("middleware.ts");
const NEXT_CONFIG = read("next.config.ts");
const AUTH_FORM = read("components/AuthForm.tsx");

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
  it("has a public scan route with the blueprint title and FAQ schema", () => {
    expect(SCAN).toContain('rel="canonical" href="https://www.robodeebo.online/scan"');
    expect(SCAN).toContain("data-scan-form");
    expect(SCAN).toContain("scan.js");
    expect(LANDING).toContain("<title>Robo Deebo — link scanner and Gmail phishing guard</title>");
    expect(LANDING).toContain('"@type": "FAQPage"');
    expect(LANDING).toContain("Paste the link. See the trap before you click.");
    expect(NEXT_CONFIG).toContain('source: "/scan"');
    expect(NEXT_CONFIG).toContain('source: "/scan.html"');
    expect(read("public/sitemap.xml")).toContain("/scan");
  });

  it("has a threat engine page instead of a dead link", () => {
    expect(existsSync(join(root, "public/threat-engine.html"))).toBe(true);
    expect(LANDING).toContain('href="/threat-engine"');
    expect(NEXT_CONFIG).toContain('source: "/threat-engine"');
  });

  it("every internal landing-page link resolves", () => {
    const links = [...LANDING.matchAll(/href="([^"]+)"/g)].map((m) => m[1]!).filter((h) => !/^(#|mailto:|https?:)/.test(h));
    const exists = (href: string) => {
      const clean = href.replace(/\/$/, "") || "/";
      if (clean === "/" || clean === "/dashboard" || clean === "/login" || clean === "/signup" || clean === "/threat-engine" || clean === "/privacy" || clean === "/ecosystem" || clean === "/scan") return true;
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

describe("review wording", () => {
  it("uses the approved porch and mail wording", () => {
    expect(LANDING).toContain("FRONT PORCH · ON WATCH");
    expect(LANDING).not.toContain("OPEN ALL NIGHT");
    expect(LANDING).toContain("Sign in, then connect Gmail from your dashboard. Deebo only reads your mail.");
    expect(LANDING).not.toContain("Sign in with Google for read access first.");
  });

  it("records blocked attacks in the dashboard only after sign-in", () => {
    expect(ENGINE).toContain("Blocked attacks are recorded in your dashboard once you sign in.");
    expect(ENGINE).not.toContain("Attacked payloads are recorded");
  });

  it("uses the approved activity-log wording on the threat engine page", () => {
    expect(ENGINE).toContain("written to your activity log, which can't be edited and is kept for 7 days");
    expect(ENGINE).not.toContain("append-only activity log");
  });

  it("keeps the privacy link in the status page footer", () => {
    expect(ECOSYSTEM).toContain('<footer class="footer">');
    expect(ECOSYSTEM).toContain('<a href="/privacy">Privacy Policy</a>');
  });

  it("never renders a new-device confirmation link on the login page", () => {
    expect(AUTH_FORM).not.toContain("confirmUrl");
    expect(AUTH_FORM).not.toContain("device/confirm");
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
    for (const page of [LANDING, SCAN, PRIVACY, ENGINE, ECOSYSTEM]) {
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
