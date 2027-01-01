import type { NextRequest } from "next/server";
import { json, rateLimited } from "@/lib/http";
import { limit } from "@/lib/mesh";
import { isOwnerEmail, OWNER_EMAIL, ownerAlerts, ownerAlertEmail, withRole } from "@/lib/owner";
import { pushConfigured } from "@/lib/security/push";
import { computeSecurityScore, scoreInputFromEvents } from "@/lib/security/score";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore, storeBackend } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

/**
 * Signed-in security home: score from real data, alerts feed and history
 * timeline. Empty data returns score: null ("No data yet"), never a fake score.
 */
export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to see your security overview." }, 401);

  const decision = limit(`overview:${session.account.id}`, RATE_LIMITS.workspace);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  try {
    const store = getStore();
    const userId = session.account.id;
    const [events, monitors] = await Promise.all([
      store.securityEventsForUser(userId, 300),
      store.breachMonitorsForUser(userId),
    ]);
    const verified = monitors.filter((m) => m.verified);
    const input = scoreInputFromEvents(events, verified.map((m) => ({ verified: true, verdict: m.verdict || null })));
    const score = computeSecurityScore(input);
    const alerts = events
      .filter((e) => e.severity === "danger" || e.severity === "warn")
      .slice(0, 25)
      .map((e) => ({ id: e.id ?? `${e.at}-${e.kind}`, at: e.at, kind: e.kind, severity: e.severity, title: e.title, detail: e.detail }));
    const timeline = events.slice(0, 60).map((e) => ({
      id: e.id ?? `${e.at}-${e.kind}`,
      at: e.at,
      kind: e.kind,
      severity: e.severity,
      title: e.title,
      detail: e.detail,
    }));
    // Admin access and owner alerts belong to the owner account only. Other accounts never see them.
    const owner = isOwnerEmail(session.account.email)
      ? { email: OWNER_EMAIL, role: "admin", alertEmail: ownerAlertEmail(process.env), alerts: ownerAlerts(process.env) }
      : null;
    return json({
      ok: true,
      account: withRole({ email: session.account.email }),
      owner,
      backend: storeBackend(),
      generatedAt: Date.now(),
      score: {
        score: score.score,
        grade: score.grade,
        gradeLabel: score.gradeLabel,
        factors: score.factors,
        explanation: score.explanation,
        hasData: score.hasData,
      },
      inputs: input,
      alerts,
      timeline,
      totalEvents: events.length,
      configured: {
        hibp: Boolean((process.env.HIBP_API_KEY ?? "").trim()),
        virustotal: Boolean((process.env.VIRUSTOTAL_API_KEY ?? "").trim()),
        push: pushConfigured(process.env),
      },
    });
  } catch {
    return json({ ok: false, error: "The security overview could not load. Try again in a moment." }, 503);
  }
}
