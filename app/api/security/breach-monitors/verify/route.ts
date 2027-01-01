import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import {
  MAX_CODE_ATTEMPTS,
  codeExpired,
  codeMatches,
  normalizeMonitorEmail,
  publicMonitor,
} from "@/lib/security/breach-monitor";
import { runMonitorCheck } from "@/lib/security/breach-monitor-service";
import { recordSecurityEvent } from "@/lib/security/events";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({
  email: z.string().trim().min(3).max(254),
  code: z.string().trim().regex(/^\d{6}$/, "Enter the 6-digit code from the email."),
});

/** Confirm ownership of a monitored email with the emailed code. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to verify a monitored email." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/breach-monitors/verify", parsed.data, RATE_LIMITS.auth);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: input.error.issues[0]?.message ?? "Enter the 6-digit code." }, 400);
  const email = normalizeMonitorEmail(input.data.email);
  if (!email) return json({ ok: false, error: "Enter a valid email address." }, 400);

  const decision = limit(`breach-verify:${session.account.id}`, RATE_LIMITS.auth);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  try {
    const store = getStore();
    const userId = session.account.id;
    const now = Date.now();
    const monitor = (await store.breachMonitorsForUser(userId)).find((m) => m.email === email);
    if (!monitor) return json({ ok: false, error: "Add that email first, then enter the code." }, 404);
    if (monitor.verified) return json({ ok: true, verified: true, monitor: publicMonitor(monitor) });
    if (monitor.codeAttempts >= MAX_CODE_ATTEMPTS) {
      return json({ ok: false, error: "Too many wrong codes. Add the email again to get a new code." }, 429);
    }
    if (codeExpired(monitor.codeExpiresAt, now)) {
      return json({ ok: false, error: "That code has expired. Add the email again to get a new code." }, 400);
    }
    const ok = await codeMatches(input.data.code, email, monitor.codeHash);
    if (!ok) {
      await store.updateBreachMonitor(userId, monitor.id, { codeAttempts: monitor.codeAttempts + 1 });
      return json({ ok: false, error: "That code is not correct. Check the latest email and try again." }, 400);
    }

    await store.updateBreachMonitor(userId, monitor.id, {
      verified: true,
      method: "email_code",
      verifiedAt: now,
      codeHash: "",
      codeExpiresAt: 0,
      codeAttempts: 0,
    });
    await recordSecurityEvent(store, {
      userId,
      at: now,
      kind: "breach.verified",
      severity: "good",
      title: "Email verified for breach alerts",
      detail: "Ownership confirmed with an emailed code. It will be checked daily.",
    });

    const verified = (await store.breachMonitorsForUser(userId)).find((m) => m.id === monitor.id) ?? { ...monitor, verified: true };
    const apiKey = (process.env.HIBP_API_KEY ?? "").trim();
    if (!apiKey) {
      return json({ ok: true, verified: true, monitor: publicMonitor(verified), report: null, configured: false });
    }
    const check = await runMonitorCheck({ store, userId, monitor: verified, apiKey, now });
    const fresh = (await store.breachMonitorsForUser(userId)).find((m) => m.id === monitor.id) ?? verified;
    return json({ ok: true, verified: true, monitor: publicMonitor(fresh), report: check.report, configured: true });
  } catch {
    return json({ ok: false, error: "Verification could not complete. Try again in a moment." }, 503);
  }
}
