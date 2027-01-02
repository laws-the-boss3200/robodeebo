import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { recordSecurityEvent } from "@/lib/security/events";
import { checkWebsite, SiteCheckError } from "@/lib/security/site-check";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const schema = z.object({ domain: z.string().trim().min(1, "Enter a domain like example.com.").max(253, "That domain name is too long.") });

// Website checks are expensive (DNS, TLS, RDAP, Safe Browsing): 10 a minute per account.
const SITE_LIMIT = { capacity: 10, refillPerSec: 10 / 60 };

/** Check one public domain: HTTPS/TLS, security headers, RDAP domain age and Safe Browsing. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to run a website security check." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/website-check", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Enter a domain like example.com." }, 400);

  const decision = limit(`site-check:${session.account.id}`, SITE_LIMIT);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  const key = (process.env.GOOGLE_SAFE_BROWSING_API_KEY ?? "").trim();
  try {
    const report = await checkWebsite(input.data.domain, { safeBrowsingKey: key });
    const store = getStore();
    const userId = session.account.id;
    const flagged = report.safeBrowsing.status === "flagged";
    await recordSecurityEvent(store, {
      userId,
      at: report.checkedAt,
      kind: "website.check",
      severity: flagged ? "danger" : "info",
      title: flagged ? `Website check: ${report.domain} is listed as dangerous` : `Website check: ${report.domain}`,
      detail: `${report.https.usesHttps ? "HTTPS" : "No HTTPS"} · header grade ${report.headers.grade} · ${report.fixes.length} fix(es) suggested`,
    });
    return json({ ok: true, report, configured: { safeBrowsing: Boolean(key) } });
  } catch (e) {
    if (e instanceof SiteCheckError) {
      const status = e.code === "invalid_domain" || e.code === "blocked_host" || e.code === "redirect_blocked" ? 400 : 502;
      return json({ ok: false, code: e.code, error: e.message }, status);
    }
    return json({ ok: false, error: "The website check could not run. Try again in a moment." }, 503);
  }
}
