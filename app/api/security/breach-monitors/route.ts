import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, rateLimited, readJson } from "@/lib/http";
import { limit } from "@/lib/mesh";
import {
  CODE_TTL_MS,
  MAX_MONITORS_PER_USER,
  generateVerifyCode,
  hashCode,
  normalizeMonitorEmail,
  publicMonitor,
} from "@/lib/security/breach-monitor";
import { runMonitorCheck } from "@/lib/security/breach-monitor-service";
import { recordSecurityEvent } from "@/lib/security/events";
import { sendBreachVerificationCode } from "@/lib/mail/send";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore, type BreachMonitorRow, type WorkspaceStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({ email: z.string().trim().min(3).max(254) });

function mailConfigured(): boolean {
  return Boolean(process.env.RESEND_API_KEY || process.env.DEVICE_CONFIRM_WEBHOOK_URL);
}

function hibpKey(): string {
  return (process.env.HIBP_API_KEY ?? "").trim();
}

async function findMonitor(store: WorkspaceStore, userId: string, email: string): Promise<BreachMonitorRow | null> {
  return (await store.breachMonitorsForUser(userId)).find((m) => m.email === email) ?? null;
}

/** List the signed-in user's monitored emails and whether HIBP / mail are configured. */
export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to manage breach alerts." }, 401);
  const decision = limit(`breach-monitors:${session.account.id}`, RATE_LIMITS.workspace);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  try {
    const store = getStore();
    const userId = session.account.id;
    const monitors = await store.breachMonitorsForUser(userId);
    const mail = await store.mailAccountForUser(userId);
    return json({
      ok: true,
      configured: Boolean(hibpKey()),
      mailConfigured: mailConfigured(),
      accountEmail: session.account.email,
      gmailEmail: mail?.provider === "gmail" ? mail.email : null,
      monitors: monitors.map(publicMonitor),
    });
  } catch {
    return json({ ok: false, error: "Breach alerts could not load. Try again in a moment." }, 503);
  }
}

/** Add an email for breach monitoring. Ownership is verified by code or by the signed-in Google/account email. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to manage breach alerts." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/breach-monitors", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  const email = input.success ? normalizeMonitorEmail(input.data.email) : null;
  if (!email) return json({ ok: false, error: "Enter a valid email address." }, 400);

  const decision = limit(`breach-monitors:${session.account.id}`, RATE_LIMITS.workspace);
  if (!decision.allowed) return rateLimited(decision.retryAfterMs);

  try {
    const store = getStore();
    const userId = session.account.id;
    const now = Date.now();
    const monitors = await store.breachMonitorsForUser(userId);
    const existing = monitors.find((m) => m.email === email) ?? null;

    if (existing?.verified) {
      return json({ ok: true, verified: true, alreadyVerified: true, monitor: publicMonitor(existing) });
    }
    if (!existing && monitors.length >= MAX_MONITORS_PER_USER) {
      return json({ ok: false, error: `You can monitor up to ${MAX_MONITORS_PER_USER} email addresses.` }, 400);
    }

    const mail = await store.mailAccountForUser(userId);
    const accountEmail = session.account.email.toLowerCase();
    const gmailEmail = mail?.provider === "gmail" ? mail.email.toLowerCase() : null;
    const method = email === accountEmail ? "account" : gmailEmail && email === gmailEmail ? "google" : null;

    // Signed-in account email (or connected Google mailbox): ownership is already proven.
    if (method) {
      if (existing) {
        await store.updateBreachMonitor(userId, existing.id, { verified: true, method, verifiedAt: now, codeHash: "", codeExpiresAt: 0, codeAttempts: 0 });
      } else {
        await store.createBreachMonitor({
          userId,
          email,
          verified: true,
          method,
          codeHash: "",
          codeExpiresAt: 0,
          codeAttempts: 0,
          createdAt: now,
          verifiedAt: now,
          lastCheckedAt: 0,
          verdict: "",
          breaches: [],
          lastAlertAt: 0,
        });
      }
      await recordSecurityEvent(store, {
        userId,
        at: now,
        kind: "breach.verified",
        severity: "good",
        title: "Email added for breach alerts",
        detail: method === "google" ? "Ownership confirmed with the connected Google account." : "Ownership confirmed with your signed-in account email.",
      });
      const monitor = await findMonitor(store, userId, email);
      let report = null;
      if (monitor && hibpKey()) {
        report = (await runMonitorCheck({ store, userId, monitor, apiKey: hibpKey(), now })).report;
      }
      const fresh = await findMonitor(store, userId, email);
      return json({ ok: true, verified: true, method, monitor: fresh ? publicMonitor(fresh) : null, report, configured: Boolean(hibpKey()) });
    }

    // Any other email: prove ownership with a 6-digit code sent to that address.
    if (!mailConfigured()) {
      return json(
        {
          ok: false,
          code: "mail_not_configured",
          error: "Email verification isn't configured yet. Add the email you signed in with, or ask the owner to set RESEND_API_KEY.",
        },
        503,
      );
    }
    const code = generateVerifyCode();
    const sent = await sendBreachVerificationCode({ to: email, code, minutes: Math.round(CODE_TTL_MS / 60_000) });
    if (!sent.delivered) {
      return json(
        {
          ok: false,
          code: "mail_not_configured",
          error: "The verification email could not be sent, so nothing was added. Try again shortly.",
        },
        503,
      );
    }
    const codeHash = await hashCode(code, email);
    const codeExpiresAt = now + CODE_TTL_MS;
    if (existing) {
      await store.updateBreachMonitor(userId, existing.id, { verified: false, method: "email_code", codeHash, codeExpiresAt, codeAttempts: 0, createdAt: now });
    } else {
      await store.createBreachMonitor({
        userId,
        email,
        verified: false,
        method: "email_code",
        codeHash,
        codeExpiresAt,
        codeAttempts: 0,
        createdAt: now,
        verifiedAt: 0,
        lastCheckedAt: 0,
        verdict: "",
        breaches: [],
        lastAlertAt: 0,
      });
    }
    const monitor = await findMonitor(store, userId, email);
    return json({
      ok: true,
      verified: false,
      verification: "code_sent",
      expiresInMinutes: Math.round(CODE_TTL_MS / 60_000),
      monitor: monitor ? publicMonitor(monitor) : null,
    });
  } catch {
    return json({ ok: false, error: "Breach alerts could not be updated. Try again in a moment." }, 503);
  }
}
