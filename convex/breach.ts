// Daily breach recheck for monitored emails. Runs as a Convex cron: reads every
// verified monitor, asks Have I Been Pwned with HIBP_API_KEY, records new
// breaches as security events, and asks the site to send Web Push alerts.
// Without HIBP_API_KEY the cron does nothing and fakes nothing.

import { v } from "convex/values";
import { internalAction, internalMutation, internalQuery } from "./_generated/server";
import { internal } from "./_generated/api";
import { checkBreaches } from "../lib/security/breach";
import { newBreaches } from "../lib/security/breach-monitor";
import { breachPushPayload } from "../lib/security/push-payload";

export const breachHit = v.object({ name: v.string(), date: v.string(), domain: v.optional(v.string()) });

/** Every verified monitor whose last check is at least 24 hours old (or never ran). */
export const dueMonitors = internalQuery({
  args: { now: v.number() },
  handler: async (ctx, { now }) => {
    const rows = await ctx.db
      .query("breachMonitors")
      .withIndex("by_verified", (q) => q.eq("verified", true))
      .take(200);
    return rows
      .filter((r) => !r.lastCheckedAt || now - r.lastCheckedAt >= 24 * 60 * 60_000)
      .map((r) => ({ id: String(r._id), userId: r.userId, email: r.email, breaches: r.breaches }));
  },
});

/** Store the fresh HIBP answer and alert only when something new appeared. */
export const applyResult = internalMutation({
  args: {
    id: v.string(),
    checkedAt: v.number(),
    verdict: v.string(),
    breaches: v.array(breachHit),
    newBreaches: v.array(breachHit),
  },
  handler: async (ctx, args) => {
    const row = await ctx.db.get(args.id as never);
    const doc = row as { _id: unknown; userId?: string } | null;
    if (!doc || !doc.userId) return { changed: false, userId: "", email: "", newBreaches: [] as typeof args.newBreaches };
    await ctx.db.patch(doc._id as never, {
      lastCheckedAt: args.checkedAt,
      verdict: args.verdict,
      breaches: args.breaches,
      ...(args.newBreaches.length > 0 ? { lastAlertAt: args.checkedAt } : {}),
    });
    if (args.newBreaches.length > 0) {
      const listed = args.newBreaches.slice(0, 3).map((b) => `${b.name} (${b.date})`).join(", ");
      await ctx.db.insert("securityEvents", {
        userId: doc.userId,
        at: args.checkedAt,
        kind: "breach.found",
        severity: "danger",
        title: args.newBreaches.length === 1 ? "New breach found" : `${args.newBreaches.length} new breaches found`,
        detail: `${listed}${args.newBreaches.length > 3 ? " and more" : ""}. Change that password anywhere you reused it.`.slice(0, 300),
      });
    }
    const fresh = await ctx.db.get(doc._id as never);
    const email = (fresh as { email?: string } | null)?.email ?? "";
    return { changed: args.newBreaches.length > 0, userId: doc.userId, email, newBreaches: args.newBreaches };
  },
});

/** Daily cron: recheck every verified email and push alerts on new breaches. */
export const recheckMonitors = internalAction({
  args: {},
  handler: async (ctx) => {
    const apiKey = process.env.HIBP_API_KEY;
    if (!apiKey) return { configured: false, checked: 0, alerted: 0 };
    const now = Date.now();
    const due = (await ctx.runQuery(internal.breach.dueMonitors, { now })) as { id: string; userId: string; email: string; breaches: { name: string; date: string; domain?: string }[] }[];
    let checked = 0;
    let alerted = 0;
    const origin = (process.env.APP_ORIGIN || `https://${process.env.NEXT_PUBLIC_SITE_HOST || "www.robodeebo.online"}`).replace(/\/+$/, "");
    const cronSecret = process.env.CRON_SECRET ?? "";

    for (const monitor of due.slice(0, 100)) {
      const report = await checkBreaches({ email: monitor.email, apiKey, now });
      if (report.verdict === "unchecked") continue;
      const added = newBreaches(monitor.breaches, report.breaches);
      await ctx.runMutation(internal.breach.applyResult, {
        id: monitor.id,
        checkedAt: now,
        verdict: report.verdict,
        breaches: report.breaches,
        newBreaches: added,
      });
      checked++;
      if (added.length > 0) {
        alerted++;
        if (cronSecret) {
          try {
            await fetch(`${origin}/api/push/send`, {
              method: "POST",
              headers: { "content-type": "application/json", authorization: `Bearer ${cronSecret}` },
              body: JSON.stringify({ userId: monitor.userId, payload: breachPushPayload({ breaches: added }) }),
            });
          } catch {
            /* push delivery is best effort; the breach is already recorded */
          }
          try {
            await fetch(`${origin}/api/sms/send`, {
              method: "POST",
              headers: { "content-type": "application/json", authorization: `Bearer ${cronSecret}` },
              body: JSON.stringify({ userId: monitor.userId, kind: "breach", count: added.length }),
            });
          } catch {
            /* text delivery is best effort; the breach is already recorded */
          }
        }
      }
    }
    return { configured: true, checked, alerted };
  },
});
