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
  it("has a threat engine page instead of a dead link", () => {
    expect(existsSync(join(root, "public/threat-engine.html"))).toBe(true);
    expect(LANDING).toContain('href="/threat-engine"');
    expect(NEXT_CONFIG).toContain('source: "/threat-engine"');
  });

  it("every internal landing-page link resolves", () => {
    const links = [...LANDING.matchAll(/href="([^"]+)"/g)].map((m) => m[1]!).filter((h) => !/^(#|mailto:|https?:)/.test(h));
    const exists = (href: string) => {
      const clean = href.replace(/\/$/, "") || "/";
      if (clean === "/extension" || clean === "/" || clean === "/dashboard" || clean === "/login" || clean === "/signup" || clean === "/threat-engine" || clean === "/privacy" || clean === "/ecosystem" || clean === "/scan") return true;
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

describe("public link scanner", () => {
  const SCAN = read("public/scan.html");

  it("puts the scanner on the homepage with the approved title and hero copy", () => {
    expect(LANDING).toContain("<title>Robo Deebo — link scanner and Gmail phishing guard</title>");
    expect(LANDING).toContain("Paste the link. See the trap before you click.");
    expect(LANDING).toContain("Paste any link");
    expect(LANDING).toContain("Scan it");
    expect(LANDING).toContain("Free. No account. Nothing you scan is stored with your identity.");
    expect(LANDING).toContain("bit.ly/free-gift-card-claim");
    expect(LANDING).toContain("data-scan-form");
    expect(LANDING).toContain("data-verdict-card");
    expect(LANDING).toContain("data-scan-ticker");
    expect(LANDING).toContain('src="scan.js"');
    expect(LANDING).toContain('href="scan.css"');
  });

  it("keeps the homepage sections in blueprint order", () => {
    const order = [
      "Paste the link. See the trap before you click.",
      "RECENT SCANS",
      "Six checks. One plain verdict.",
      "Safe, Caution or Avoid.",
      "The same brain, watching your mail.",
      "From signal to resolution.",
      "Your mail is not the product.",
      "Scan links free. Inbox guard free for now.",
      "Before you paste a link",
      "Run every link through it before you click.",
    ];
    let last = -1;
    for (const marker of order) {
      const at = LANDING.indexOf(marker);
      expect(at, `missing or out of order: ${marker}`).toBeGreaterThan(last);
      last = at;
    }
  });

  it("names the six checks and the three verdicts", () => {
    for (const check of ["Real destination", "Domain age", "WHOIS signals", "Reputation", "Lookalike check", "Connection"]) {
      expect(LANDING).toContain(check);
    }
    expect(LANDING).toContain("Google Safe Browsing");
    expect(LANDING).toContain("URLhaus");
    expect(LANDING).toMatch(/never calls a link safe when it could not check it/i);
    expect(LANDING).toContain("No card on file today.");
    expect(LANDING).toContain("Inbox guard Pro");
    expect(LANDING).toContain("Join the waitlist");
  });

  it("serves /scan and redirects the old .html path", () => {
    expect(existsSync(join(root, "public/scan.html"))).toBe(true);
    expect(NEXT_CONFIG).toContain('source: "/scan", destination: "/scan.html"');
    expect(NEXT_CONFIG).toContain('source: "/scan.html", destination: "/scan", statusCode: 301');
    expect(SCAN).toContain("data-scan-form");
    expect(SCAN).toContain("Six checks. One plain verdict.");
    expect(SCAN).toContain('rel="canonical" href="https://www.robodeebo.online/scan"');
    expect(read("public/sitemap.xml")).toContain("<loc>https://www.robodeebo.online/scan</loc>");
  });

  it("has FAQPage JSON-LD that parses and matches the visible FAQ", () => {
    const match = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(LANDING);
    expect(match).not.toBeNull();
    const data = JSON.parse(match![1]!) as { "@type": string; mainEntity: { name: string }[] };
    expect(data["@type"]).toBe("FAQPage");
    expect(data.mainEntity.map((q) => q.name)).toEqual([
      "How fast is a scan?",
      "Do you keep the links I paste?",
      "What is a Caution verdict for?",
      "Does the scanner share my mail data?",
      "What does Robo Deebo cost?",
    ]);
    for (const q of data.mainEntity) expect(LANDING).toContain(`<summary>${q.name}</summary>`);
  });

  it("uses only the five approved images as optimized webp/avif, with a jpg social preview", () => {
    const approved = [
      ["IMG_1884", [480, 832]],
      ["IMG_1885", [480, 832]],
      ["IMG_1886", [640, 1248]],
      ["IMG_1887", [400, 832]],
      ["IMG_1888", [480, 832]],
    ] as const;
    for (const [base, widths] of approved) {
      for (const width of widths) {
        for (const ext of ["webp", "avif"]) {
          expect(existsSync(join(root, `public/img/${base}-${width}.${ext}`)), `${base}-${width}.${ext}`).toBe(true);
        }
      }
      expect(LANDING).toContain(`img/${base}-`);
    }
    for (const old of ["IMG_1884.jpeg", "IMG_1885.png", "IMG_1886.png", "IMG_1887.png", "IMG_1888.png"]) {
      expect(existsSync(join(root, "public/img", old)), `${old} should be removed`).toBe(false);
    }
    const fallback = approved.map(([base, widths]) => `img/${base}-${widths[widths.length - 1]}.webp`).sort();
    const srcs = [...LANDING.matchAll(/<img[^>]+src="([^"]+)"/g)].map((m) => m[1]!).sort();
    expect(srcs).toEqual(fallback);
    expect(SCAN).toContain("img/IMG_1888-832.webp");
    expect(SCAN).toContain("img/IMG_1888-480.avif 480w, img/IMG_1888-832.avif 832w");
    expect(LANDING).toContain('type="image/avif"');
    expect(LANDING).toContain('type="image/webp"');
    expect(LANDING).toContain('property="og:image" content="https://www.robodeebo.online/img/og-image.jpg"');
    expect(SCAN).toContain('property="og:image" content="https://www.robodeebo.online/img/og-image.jpg"');
    expect(existsSync(join(root, "public/img/og-image.jpg"))).toBe(true);
    for (const page of [LANDING, SCAN]) {
      expect(page).not.toMatch(/robo-deebo-\d|porch-night|<svg|IMG_18\d\d\.(png|jpeg)/i);
    }
    const css = read("public/scan.css");
    expect(css).toContain('url("img/IMG_1887-400.webp")');
    expect(css).toContain('url("img/IMG_1887-400.avif")');
    expect(css).not.toContain("IMG_1887.png");
  });
});

describe("pricing page matches the homepage plan names", () => {
  it("names the plans the same way as the homepage", () => {
    const pricing = read("app/pricing/page.tsx");
    for (const name of ["Link scanner", "Inbox guard", "Inbox guard Pro"]) expect(LANDING).toContain(name);
    expect(pricing).toContain("Inbox guard Pro");
    expect(pricing).toContain("Everything in Inbox guard, with room to grow.");
    expect(pricing).not.toContain("Everything in Watched");
    expect(pricing).not.toContain(">Pro</h1>");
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

describe("browser extension pages", () => {
  const EXT = read("public/extension.html");

  it("links the homepage to the install page", () => {
    expect(LANDING).toContain("Install the extension");
    expect(LANDING).toContain('href="/extension"');
    expect(NEXT_CONFIG).toContain('source: "/extension", destination: "/extension.html"');
    expect(NEXT_CONFIG).toContain('source: "/extension.html", destination: "/extension", statusCode: 301');
    expect(read("public/sitemap.xml")).toContain("<loc>https://www.robodeebo.online/extension</loc>");
  });

  it("offers the packaged zip with install steps and no fake store link", () => {
    expect(EXT).toContain('href="/downloads/robodeebo-extension.zip"');
    expect(EXT).toContain("The Chrome Web Store listing is coming.");
    expect(EXT).toContain("chrome://extensions");
    expect(EXT).toContain("edge://extensions");
    expect(EXT).toContain("Load unpacked");
    expect(EXT).not.toMatch(/chromewebstore\.google\.com|chrome\.google\.com\/webstore|lorem ipsum/i);
    expect(EXT).toContain('rel="canonical" href="https://www.robodeebo.online/extension"');
    expect(EXT).toContain('property="og:title"');
  });

  it("explains the extension in the privacy policy", () => {
    expect(PRIVACY).toContain('<h2 id="extension">Browser extension</h2>');
    expect(PRIVACY).toMatch(/only web addresses/i);
    expect(PRIVACY).toContain("Safe for 6 hours, Caution for 1 hour, Avoid for 24 hours");
    expect(PRIVACY).toMatch(/Page text, mail content, form entries and cookies from other sites are never sent/);
  });
});
