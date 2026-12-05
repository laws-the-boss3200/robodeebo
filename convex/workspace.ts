// Workspace backend: accounts, sessions, mail metadata, quarantine releases and
// the append-only activity log. Two server-only entry points (`read` / `write`)
// keep the surface small; every write requires the shared mesh secret, because
// only the Next.js server calls these. Users authenticate to the Next.js app
// with a session cookie, never directly to Convex.
import { v } from "convex/values";
import { mutation, query, type MutationCtx, type QueryCtx } from "./_generated/server";
import { assertMeshSecret } from "./lib";

const op = v.string();
const args = v.any();

type Args = Record<string, unknown>;

// Shape of mailMessages.sender in schema.ts; rows arrive as untyped Args.
type SenderDoc = {
  spf: string;
  dkim: string;
  dmarc: string;
  aligned: boolean;
  displayNameSpoof: boolean;
  newDomain: boolean;
  knownSender: boolean;
  reasons: string[];
};

function str(value: unknown, field: string, max = 500): string {
  if (typeof value !== "string" || value.length === 0) throw new Error(`${field} is required`);
  return value.slice(0, max);
}

function num(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) throw new Error(`${field} must be a number`);
  return value;
}

function strArray(value: unknown, max = 40): string[] {
  return Array.isArray(value) ? value.filter((x): x is string => typeof x === "string").slice(0, max) : [];
}

async function readOp(ctx: QueryCtx, name: string, a: Args) {
  switch (name) {
    case "account.byEmail":
      return ctx.db.query("accounts").withIndex("by_email", (q) => q.eq("email", str(a.email, "email", 254))).unique();
    case "account.byId":
      return ctx.db.get(str(a.id, "id") as never);
    case "session.byTokenHash":
      return ctx.db.query("sessions").withIndex("by_tokenHash", (q) => q.eq("tokenHash", str(a.tokenHash, "tokenHash", 128))).unique();
    case "sessions.byUser":
      return ctx.db.query("sessions").withIndex("by_user", (q) => q.eq("userId", str(a.userId, "userId"))).take(50);
    case "devices.byUser":
      return ctx.db.query("devices").withIndex("by_user", (q) => q.eq("userId", str(a.userId, "userId"))).take(50);
    case "signins.byUser":
      return ctx.db
        .query("signIns")
        .withIndex("by_user_at", (q) => q.eq("userId", str(a.userId, "userId")).gte("at", num(a.since, "since")))
        .take(200);
    case "mail.list":
      return ctx.db.query("mailMessages").withIndex("by_user", (q) => q.eq("userId", str(a.userId, "userId"))).take(400);
    case "mailaccount.byUser":
      return ctx.db.query("mailAccounts").withIndex("by_user", (q) => q.eq("userId", str(a.userId, "userId"))).unique();
    case "activity.list":
      return ctx.db
        .query("activity")
        .withIndex("by_user_at", (q) => q.eq("userId", str(a.userId, "userId")))
        .order("desc")
        .take(Math.min(200, num(a.limit ?? 100, "limit")));
    case "sender.history":
      return ctx.db
        .query("senderHistory")
        .withIndex("by_user_domain", (q) => q.eq("userId", str(a.userId, "userId")).eq("domain", str(a.domain, "domain", 254)))
        .unique();
    case "releases.byUser":
      return ctx.db.query("releases").withIndex("by_user", (q) => q.eq("userId", str(a.userId, "userId"))).take(200);
    case "accounts.list": {
      const rows = await ctx.db.query("accounts").take(500);
      return rows.map((r) => ({ id: r._id, email: r.email }));
    }
    case "copilot.get": {
      const row = await ctx.db.query("copilotState").withIndex("by_user", (q) => q.eq("userId", str(a.userId, "userId"))).unique();
      return row ? { doc: row.doc, updatedAt: row.updatedAt } : null;
    }
    case "entitlement.byUser": {
      const rows = await ctx.db
        .query("entitlements")
        .withIndex("by_user", (q) => q.eq("userId", str(a.userId, "userId")))
        .take(50);
      const latest = rows.sort((x, y) => y.periodEnd - x.periodEnd)[0];
      if (!latest) return null;
      return {
        id: String(latest._id),
        userId: latest.userId,
        plan: latest.plan,
        paypalOrderId: latest.paypalOrderId,
        status: latest.status,
        periodStart: latest.periodStart,
        periodEnd: latest.periodEnd,
        createdAt: latest.createdAt,
      };
    }
    default:
      throw new Error(`unknown read op: ${name}`);
  }
}

async function writeOp(ctx: MutationCtx, name: string, a: Args) {
  switch (name) {
    case "account.create": {
      const email = str(a.email, "email", 254).toLowerCase();
      const existing = await ctx.db.query("accounts").withIndex("by_email", (q) => q.eq("email", email)).unique();
      if (existing) throw new Error("email already registered");
      // Return the row id: every session, device and activity row keys off it.
      return String(
        await ctx.db.insert("accounts", {
          email,
          name: str(a.name, "name", 120),
          passwordHash: str(a.passwordHash, "passwordHash", 400),
          createdAt: num(a.createdAt, "createdAt"),
        }),
      );
    }
    case "session.create":
      await ctx.db.insert("sessions", {
        userId: str(a.userId, "userId"),
        tokenHash: str(a.tokenHash, "tokenHash", 128),
        deviceId: str(a.deviceId, "deviceId", 100),
        deviceLabel: str(a.deviceLabel ?? "Browser", "deviceLabel", 100),
        createdAt: num(a.createdAt, "createdAt"),
        lastSeenAt: num(a.lastSeenAt ?? a.createdAt, "lastSeenAt"),
      });
      return true;
    case "session.revoke": {
      const ids = strArray(a.ids, 100);
      let revoked = 0;
      for (const id of ids) {
        const row = await ctx.db.get(id as never);
        if (row) {
          await ctx.db.patch(id as never, { revokedAt: num(a.at, "at") } as never);
          revoked++;
        }
      }
      return revoked;
    }
    case "session.touch": {
      const row = await ctx.db.query("sessions").withIndex("by_tokenHash", (q) => q.eq("tokenHash", str(a.tokenHash, "tokenHash", 128))).unique();
      if (row) await ctx.db.patch(row._id, { lastSeenAt: num(a.at, "at") });
      return true;
    }
    case "device.upsert": {
      const userId = str(a.userId, "userId");
      const deviceId = str(a.deviceId, "deviceId", 100);
      // Callers send the timestamps they already computed (firstSeenAt /
      // lastSeenAt); `at` is accepted as the shorthand. Reading only `at` here
      // made every signup fail with "at must be a number".
      const at = num(a.at ?? a.lastSeenAt ?? a.firstSeenAt, "at");
      const existing = await ctx.db
        .query("devices")
        .withIndex("by_user", (q) => q.eq("userId", userId))
        .filter((q) => q.eq(q.field("deviceId"), deviceId))
        .unique();
      if (existing) await ctx.db.patch(existing._id, { lastSeenAt: at, label: str(a.label ?? "Browser", "label", 100) });
      else
        await ctx.db.insert("devices", {
          userId,
          deviceId,
          label: str(a.label ?? "Browser", "label", 100),
          fingerprint: str(a.fingerprint ?? "", "fingerprint", 64),
          firstSeenAt: num(a.firstSeenAt ?? at, "firstSeenAt"),
          lastSeenAt: at,
        });
      return true;
    }
    case "signin.record":
      await ctx.db.insert("signIns", {
        userId: str(a.userId, "userId"),
        at: num(a.at, "at"),
        ipKey: str(a.ipKey ?? "unknown", "ipKey", 64),
        deviceId: str(a.deviceId ?? "unknown", "deviceId", 100),
        succeeded: Boolean(a.succeeded),
        reason: typeof a.reason === "string" ? a.reason.slice(0, 200) : undefined,
      });
      return true;
    case "mail.save": {
      const userId = str(a.userId, "userId");
      const rows = Array.isArray(a.rows) ? (a.rows as Args[]) : [];
      let saved = 0;
      for (const row of rows.slice(0, 50)) {
        const messageId = str(row.id, "id", 200);
        const existing = await ctx.db
          .query("mailMessages")
          .withIndex("by_user_message", (q) => q.eq("userId", userId).eq("messageId", messageId))
          .unique();
        const doc = {
          userId,
          messageId,
          fromName: String(row.fromName ?? "").slice(0, 120),
          fromAddress: String(row.fromAddress ?? "").slice(0, 254),
          fromDomain: String(row.fromDomain ?? "").slice(0, 254),
          replyTo: typeof row.replyTo === "string" ? row.replyTo.slice(0, 254) : null,
          subject: String(row.subject ?? "").slice(0, 200),
          snippet: String(row.snippet ?? "").slice(0, 280),
          receivedAt: num(row.receivedAt, "receivedAt"),
          linkCount: Number(row.linkCount ?? 0),
          verdict: String(row.verdict ?? "flagged"),
          quarantined: Boolean(row.quarantined),
          tactics: Array.isArray(row.tactics) ? row.tactics.slice(0, 10) : [],
          sender: row.sender as SenderDoc | undefined,
          links: Array.isArray(row.links) ? row.links.slice(0, 10) : [],
          reasons: strArray(row.reasons),
          scannedAt: num(row.scannedAt, "scannedAt"),
        };
        if (existing) await ctx.db.patch(existing._id, doc);
        else await ctx.db.insert("mailMessages", doc as never);
        saved++;
      }
      return saved;
    }
    case "mail.release": {
      const userId = str(a.userId, "userId");
      const messageId = str(a.messageId, "messageId", 200);
      const row = await ctx.db
        .query("mailMessages")
        .withIndex("by_user_message", (q) => q.eq("userId", userId).eq("messageId", messageId))
        .unique();
      if (!row) return false;
      await ctx.db.patch(row._id, { quarantined: false });
      await ctx.db.insert("releases", {
        userId,
        messageId,
        method: str(a.method ?? "terminal", "method", 20),
        phrase: str(a.phrase ?? "", "phrase", 120),
        at: num(a.at, "at"),
      });
      return true;
    }
    case "mail.delete": {
      const userId = str(a.userId, "userId");
      const messages = await ctx.db.query("mailMessages").withIndex("by_user", (q) => q.eq("userId", userId)).take(400);
      for (const row of messages) await ctx.db.delete(row._id);
      const account = await ctx.db.query("mailAccounts").withIndex("by_user", (q) => q.eq("userId", userId)).unique();
      if (account) await ctx.db.delete(account._id);
      return messages.length;
    }
    case "mailaccount.set": {
      const userId = str(a.userId, "userId");
      const existing = await ctx.db.query("mailAccounts").withIndex("by_user", (q) => q.eq("userId", userId)).unique();
      const doc = {
        userId,
        provider: str(a.provider ?? "gmail", "provider", 40),
        email: str(a.email, "email", 254),
        scope: str(a.scope ?? "", "scope", 300),
        connectedAt: num(a.connectedAt, "connectedAt"),
        sealedAccess: str(a.sealedAccess ?? "", "sealedAccess", 2000),
        sealedRefresh: str(a.sealedRefresh ?? "", "sealedRefresh", 2000),
        tokenExpiresAt: num(a.tokenExpiresAt ?? 0, "tokenExpiresAt"),
        lastSyncAt: num(a.lastSyncAt ?? 0, "lastSyncAt"),
      };
      if (existing) await ctx.db.patch(existing._id, doc);
      else await ctx.db.insert("mailAccounts", doc);
      return true;
    }
    case "activity.log":
      await ctx.db.insert("activity", {
        userId: str(a.userId, "userId"),
        at: num(a.at, "at"),
        actor: str(a.actor ?? "system", "actor", 20),
        action: str(a.action, "action", 80),
        detail: String(a.detail ?? "").slice(0, 500),
      });
      return true;
    case "copilot.set": {
      const userId = str(a.userId, "userId");
      const doc = typeof a.doc === "string" ? a.doc.slice(0, 900_000) : "";
      if (!doc) throw new Error("doc is required");
      const at = num(a.at, "at");
      const existing = await ctx.db.query("copilotState").withIndex("by_user", (q) => q.eq("userId", userId)).unique();
      if (existing) await ctx.db.patch(existing._id, { doc, updatedAt: at });
      else await ctx.db.insert("copilotState", { userId, doc, updatedAt: at });
      return true;
    }
    case "entitlement.grant": {
      const paypalOrderId = str(a.paypalOrderId, "paypalOrderId", 100);
      // One entitlement per PayPal order: a page refresh or replayed capture
      // must not extend or duplicate access.
      const existing = await ctx.db
        .query("entitlements")
        .withIndex("by_order", (q) => q.eq("paypalOrderId", paypalOrderId))
        .unique();
      if (existing) {
        return {
          id: String(existing._id),
          userId: existing.userId,
          plan: existing.plan,
          paypalOrderId: existing.paypalOrderId,
          status: existing.status,
          periodStart: existing.periodStart,
          periodEnd: existing.periodEnd,
          createdAt: existing.createdAt,
        };
      }
      const doc = {
        userId: str(a.userId, "userId"),
        plan: str(a.plan ?? "pro", "plan", 20),
        paypalOrderId,
        status: str(a.status ?? "active", "status", 20),
        periodStart: num(a.periodStart, "periodStart"),
        periodEnd: num(a.periodEnd, "periodEnd"),
        createdAt: num(a.createdAt, "createdAt"),
      };
      const id = await ctx.db.insert("entitlements", doc);
      return { id: String(id), ...doc };
    }
    case "sender.record": {
      const userId = str(a.userId, "userId");
      const domain = str(a.domain, "domain", 254);
      const at = num(a.at, "at");
      const existing = await ctx.db
        .query("senderHistory")
        .withIndex("by_user_domain", (q) => q.eq("userId", userId).eq("domain", domain))
        .unique();
      if (existing) await ctx.db.patch(existing._id, { seen: existing.seen + 1, lastSeenAt: at });
      else await ctx.db.insert("senderHistory", { userId, domain, seen: 1, firstSeenAt: at, lastSeenAt: at });
      return true;
    }
    case "account.delete": {
      const userId = str(a.userId, "userId");
      const sessions = await ctx.db.query("sessions").withIndex("by_user", (q) => q.eq("userId", userId)).take(200);
      for (const row of sessions) await ctx.db.delete(row._id);
      const devices = await ctx.db.query("devices").withIndex("by_user", (q) => q.eq("userId", userId)).take(200);
      for (const row of devices) await ctx.db.delete(row._id);
      const signIns = await ctx.db.query("signIns").withIndex("by_user_at", (q) => q.eq("userId", userId)).take(500);
      for (const row of signIns) await ctx.db.delete(row._id);
      const mail = await ctx.db.query("mailMessages").withIndex("by_user", (q) => q.eq("userId", userId)).take(400);
      for (const row of mail) await ctx.db.delete(row._id);
      const mailAccount = await ctx.db.query("mailAccounts").withIndex("by_user", (q) => q.eq("userId", userId)).take(5);
      for (const row of mailAccount) await ctx.db.delete(row._id);
      const activity = await ctx.db.query("activity").withIndex("by_user_at", (q) => q.eq("userId", userId)).take(500);
      for (const row of activity) await ctx.db.delete(row._id);
      const senders = await ctx.db.query("senderHistory").withIndex("by_user_domain", (q) => q.eq("userId", userId)).take(200);
      for (const row of senders) await ctx.db.delete(row._id);
      const copilot = await ctx.db.query("copilotState").withIndex("by_user", (q) => q.eq("userId", userId)).unique();
      if (copilot) await ctx.db.delete(copilot._id);
      const releases = await ctx.db.query("releases").withIndex("by_user", (q) => q.eq("userId", userId)).take(200);
      for (const row of releases) await ctx.db.delete(row._id);
      const entitlements = await ctx.db.query("entitlements").withIndex("by_user", (q) => q.eq("userId", userId)).take(100);
      for (const row of entitlements) await ctx.db.delete(row._id);
      const account = await ctx.db.get(userId as never);
      if (account) await ctx.db.delete(account._id);
      return true;
    }
    default:
      throw new Error(`unknown write op: ${name}`);
  }
}

/** Server-only read. Requires the mesh secret; never exposed to browsers. */
export const read = query({
  args: { secret: v.string(), op, args },
  handler: async (ctx, { secret, op: name, args: a }) => {
    assertMeshSecret(secret);
    return readOp(ctx, name, (a ?? {}) as Args);
  },
});

/** Server-only write. Append-only for the activity log and releases. */
export const write = mutation({
  args: { secret: v.string(), op, args },
  handler: async (ctx, { secret, op: name, args: a }) => {
    assertMeshSecret(secret);
    return writeOp(ctx, name, (a ?? {}) as Args);
  },
});

/** Hourly housekeeping: drop mail metadata past its 30-day window. */
export const pruneMail = mutation({
  args: { secret: v.string(), before: v.number() },
  handler: async (ctx, { secret, before }) => {
    assertMeshSecret(secret);
    const stale = await ctx.db.query("mailMessages").filter((q) => q.lt(q.field("scannedAt"), before)).take(500);
    for (const row of stale) await ctx.db.delete(row._id);
    return stale.length;
  },
});
