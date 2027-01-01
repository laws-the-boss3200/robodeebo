import "server-only";
import { ConvexHttpClient } from "convex/browser";
import { api } from "../../convex/_generated/api";
import { getEnv } from "../env";
import type { StoredMessage } from "../mail/types";

// Persistence for the inbox. Convex when configured, an in-process store
// otherwise, mirroring the existing mesh adapter so previews keep working.

export interface AccountRow {
  id: string;
  email: string;
  name: string;
  passwordHash: string;
  createdAt: number;
}

export interface SessionRow {
  id: string;
  userId: string;
  tokenHash: string;
  deviceId: string;
  deviceLabel: string;
  createdAt: number;
  lastSeenAt: number;
  revokedAt?: number;
}

export interface DeviceRow {
  id: string;
  userId: string;
  deviceId: string;
  label: string;
  fingerprint: string;
  firstSeenAt: number;
  lastSeenAt: number;
}

export interface SignInRow {
  id: string;
  userId: string;
  at: number;
  ipKey: string;
  deviceId: string;
  succeeded: boolean;
  reason?: string;
}

export interface MailAccountRow {
  userId: string;
  provider: string;
  email: string;
  scope: string;
  connectedAt: number;
  sealedAccess: string;
  sealedRefresh: string;
  tokenExpiresAt: number;
  lastSyncAt: number;
}

export interface ActivityRow {
  id: string;
  userId: string;
  at: number;
  actor: "deebo" | "user" | "system";
  action: string;
  detail: string;
}

export interface SenderHistoryRow {
  seen: number;
  firstSeenAt: number | null;
}

export interface EntitlementRow {
  id?: string;
  userId: string;
  plan: string;
  paypalOrderId: string;
  status: string;
  periodStart: number;
  periodEnd: number;
  createdAt: number;
}

export interface SecurityEventRow {
  id?: string;
  userId: string;
  at: number;
  kind: string;
  severity: "info" | "good" | "warn" | "danger";
  title: string;
  detail: string;
}

export interface BreachMonitorRow {
  id: string;
  userId: string;
  email: string;
  verified: boolean;
  method: string;
  codeHash: string;
  codeExpiresAt: number;
  codeAttempts: number;
  createdAt: number;
  verifiedAt: number;
  lastCheckedAt: number;
  verdict: string;
  breaches: { name: string; date: string; domain?: string }[];
  lastAlertAt: number;
}

export interface PushSubscriptionRow {
  id?: string;
  userId: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  createdAt: number;
  userAgent?: string;
}

/** One text-alert row per user: phone, verification, consent, toggles and delivery state. */
export interface SmsSettingsRow {
  userId: string;
  phone: string;
  verified: boolean;
  verifiedAt: number;
  optIn: boolean;
  optInAt: number;
  consentVersion: string;
  alertBreach: boolean;
  alertGmail: boolean;
  alertBlocked: boolean;
  codeHash: string;
  codeExpiresAt: number;
  codeAttempts: number;
  lastSentAt: number;
  lastMessageId: string;
  lastDeliveryStatus: string;
  lastKeyword: string;
  lastKeywordAt: number;
  updatedAt: number;
}

function smsRowFrom(r: Record<string, unknown>, fallbackUserId: string): SmsSettingsRow {
  return {
    userId: String(r.userId ?? fallbackUserId),
    phone: String(r.phone ?? ""),
    verified: Boolean(r.verified),
    verifiedAt: Number(r.verifiedAt ?? 0),
    optIn: Boolean(r.optIn),
    optInAt: Number(r.optInAt ?? 0),
    consentVersion: String(r.consentVersion ?? ""),
    alertBreach: Boolean(r.alertBreach),
    alertGmail: Boolean(r.alertGmail),
    alertBlocked: Boolean(r.alertBlocked),
    codeHash: String(r.codeHash ?? ""),
    codeExpiresAt: Number(r.codeExpiresAt ?? 0),
    codeAttempts: Number(r.codeAttempts ?? 0),
    lastSentAt: Number(r.lastSentAt ?? 0),
    lastMessageId: String(r.lastMessageId ?? ""),
    lastDeliveryStatus: String(r.lastDeliveryStatus ?? ""),
    lastKeyword: String(r.lastKeyword ?? ""),
    lastKeywordAt: Number(r.lastKeywordAt ?? 0),
    updatedAt: Number(r.updatedAt ?? 0),
  };
}

export interface WorkspaceStore {
  /** Returns the stored id, which the backend may assign (Convex does). */
  createAccount(row: AccountRow): Promise<string | void>;
  accountByEmail(email: string): Promise<AccountRow | null>;
  accountById(id: string): Promise<AccountRow | null>;
  createSession(row: SessionRow): Promise<void>;
  sessionByTokenHash(hash: string): Promise<SessionRow | null>;
  sessionsForUser(userId: string): Promise<SessionRow[]>;
  revokeSessions(ids: string[], at: number): Promise<number>;
  touchSession(tokenHash: string, at: number): Promise<void>;
  upsertDevice(row: DeviceRow): Promise<void>;
  devicesForUser(userId: string): Promise<DeviceRow[]>;
  recordSignIn(row: SignInRow): Promise<void>;
  signInsForUser(userId: string, since: number): Promise<SignInRow[]>;
  saveMessages(userId: string, rows: StoredMessage[]): Promise<number>;
  messagesForUser(userId: string): Promise<StoredMessage[]>;
  releaseMessage(userId: string, messageId: string, method: string, phrase: string, at: number): Promise<boolean>;
  deleteMailData(userId: string): Promise<number>;
  setMailAccount(row: MailAccountRow): Promise<void>;
  mailAccountForUser(userId: string): Promise<MailAccountRow | null>;
  logActivity(row: ActivityRow): Promise<void>;
  activityForUser(userId: string, limit?: number): Promise<ActivityRow[]>;
  senderHistory(userId: string, domain: string): Promise<SenderHistoryRow>;
  recordSender(userId: string, domain: string, at: number): Promise<void>;
  getCopilotState(userId: string): Promise<string | null>;
  setCopilotState(userId: string, doc: string, at: number): Promise<void>;
  /** The user's latest paid period, or null when they have never bought one. */
  entitlementForUser(userId: string): Promise<EntitlementRow | null>;
  /** Idempotent on paypalOrderId: replaying the same order returns the first row. */
  grantEntitlement(row: EntitlementRow): Promise<EntitlementRow>;
  /** Removes the account and every row stored for it. */
  deleteAccount(userId: string): Promise<void>;
  /** Used by the scheduled breach rescan; never returns password hashes. */
  listAccounts(): Promise<{ id: string; email: string }[]>;
  /** Append one security event for the dashboard history, alerts and score. */
  logSecurityEvent(row: SecurityEventRow): Promise<void>;
  securityEventsForUser(userId: string, limit?: number): Promise<SecurityEventRow[]>;
  breachMonitorsForUser(userId: string): Promise<BreachMonitorRow[]>;
  createBreachMonitor(row: Omit<BreachMonitorRow, "id">): Promise<string>;
  updateBreachMonitor(userId: string, id: string, fields: Partial<Omit<BreachMonitorRow, "id" | "userId" | "email">>): Promise<boolean>;
  removeBreachMonitor(userId: string, id: string): Promise<boolean>;
  pushSubscriptionsForUser(userId: string): Promise<PushSubscriptionRow[]>;
  savePushSubscription(row: PushSubscriptionRow): Promise<void>;
  removePushSubscription(userId: string, endpoint: string): Promise<boolean>;
  smsSettingsForUser(userId: string): Promise<SmsSettingsRow | null>;
  saveSmsSettings(row: SmsSettingsRow): Promise<void>;
  smsSettingsByPhone(phone: string): Promise<SmsSettingsRow[]>;
}

// ---------- Convex ----------

export interface StoreFailure {
  at: number;
  kind: "read" | "write";
  op: string;
  detail: string;
}

let lastFailure: StoreFailure | null = null;

/** The most recent failed Convex call. Holds no secrets: see safeStoreDetail. */
export function lastStoreFailure(): StoreFailure | null {
  return lastFailure;
}

/** A store error with URLs, addresses, tokens and long ids removed. */
export function safeStoreDetail(e: unknown): string {
  const raw = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
  return raw
    .replace(/https?:\/\/\S+/g, "<url>")
    .replace(/[\w.+-]+@[\w-]+\.[\w.]+/g, "<email>")
    .replace(/\b[A-Za-z0-9_-]{32,}\b/g, "<redacted>")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 300);
}

class ConvexStore implements WorkspaceStore {
  private client: ConvexHttpClient;
  constructor(private secret: string, url: string) {
    this.client = new ConvexHttpClient(url);
  }
  private async track<T>(kind: "read" | "write", op: string, call: () => Promise<T>): Promise<T> {
    try {
      return await call();
    } catch (e) {
      lastFailure = { at: Date.now(), kind, op, detail: safeStoreDetail(e) };
      throw e;
    }
  }
  private read<T>(op: string, args: Record<string, unknown>): Promise<T> {
    return this.track("read", op, () => this.client.query(api.workspace.read, { secret: this.secret, op, args }) as Promise<T>);
  }
  private write<T>(op: string, args: Record<string, unknown>): Promise<T> {
    return this.track("write", op, () => this.client.mutation(api.workspace.write, { secret: this.secret, op, args }) as Promise<T>);
  }

  async createAccount(row: AccountRow) {
    return this.write<string>("account.create", row as unknown as Record<string, unknown>);
  }
  async accountByEmail(email: string) {
    const row = await this.read<Record<string, unknown> | null>("account.byEmail", { email });
    return row ? ({ ...row, id: String(row._id) } as unknown as AccountRow) : null;
  }
  async accountById(id: string) {
    const row = await this.read<Record<string, unknown> | null>("account.byId", { id });
    return row ? ({ ...row, id: String(row._id) } as unknown as AccountRow) : null;
  }
  async createSession(row: SessionRow) {
    await this.write("session.create", row as unknown as Record<string, unknown>);
  }
  async sessionByTokenHash(hash: string) {
    const row = await this.read<Record<string, unknown> | null>("session.byTokenHash", { tokenHash: hash });
    return row ? ({ ...row, id: String(row._id) } as unknown as SessionRow) : null;
  }
  async sessionsForUser(userId: string) {
    const rows = await this.read<Record<string, unknown>[]>("sessions.byUser", { userId });
    return (rows ?? []).map((r) => ({ ...r, id: String(r._id) } as unknown as SessionRow));
  }
  revokeSessions(ids: string[], at: number) {
    return this.write<number>("session.revoke", { ids, at });
  }
  async touchSession(tokenHash: string, at: number) {
    await this.write("session.touch", { tokenHash, at });
  }
  async upsertDevice(row: DeviceRow) {
    await this.write("device.upsert", row as unknown as Record<string, unknown>);
  }
  async devicesForUser(userId: string) {
    const rows = await this.read<Record<string, unknown>[]>("devices.byUser", { userId });
    return (rows ?? []).map((r) => ({ ...r, id: String(r.id ?? r._id) } as unknown as DeviceRow));
  }
  async recordSignIn(row: SignInRow) {
    await this.write("signin.record", row as unknown as Record<string, unknown>);
  }
  signInsForUser(userId: string, since: number) {
    return this.read<SignInRow[]>("signins.byUser", { userId, since }).then((r) => r ?? []);
  }
  saveMessages(userId: string, rows: StoredMessage[]) {
    return this.write<number>("mail.save", { userId, rows });
  }
  async messagesForUser(userId: string) {
    const rows = await this.read<Record<string, unknown>[]>("mail.list", { userId });
    return (rows ?? []).map((r) => ({ ...r, id: String(r.messageId ?? r.id) } as unknown as StoredMessage));
  }
  releaseMessage(userId: string, messageId: string, method: string, phrase: string, at: number) {
    return this.write<boolean>("mail.release", { userId, messageId, method, phrase, at });
  }
  deleteMailData(userId: string) {
    return this.write<number>("mail.delete", { userId });
  }
  async setMailAccount(row: MailAccountRow) {
    await this.write("mailaccount.set", row as unknown as Record<string, unknown>);
  }
  async mailAccountForUser(userId: string) {
    return this.read<MailAccountRow | null>("mailaccount.byUser", { userId });
  }
  async logActivity(row: ActivityRow) {
    await this.write("activity.log", row as unknown as Record<string, unknown>);
  }
  async activityForUser(userId: string, limit = 100) {
    const rows = await this.read<Record<string, unknown>[]>("activity.list", { userId, limit });
    return (rows ?? []).map((r) => ({ ...r, id: String(r.id ?? r._id) } as unknown as ActivityRow));
  }
  async senderHistory(userId: string, domain: string) {
    const row = await this.read<{ seen: number; firstSeenAt: number } | null>("sender.history", { userId, domain });
    return row ? { seen: row.seen, firstSeenAt: row.firstSeenAt } : { seen: 0, firstSeenAt: null };
  }
  async recordSender(userId: string, domain: string, at: number) {
    await this.write("sender.record", { userId, domain, at });
  }
  async getCopilotState(userId: string) {
    const row = await this.read<{ doc: string } | null>("copilot.get", { userId });
    return row?.doc ?? null;
  }
  async setCopilotState(userId: string, doc: string, at: number) {
    await this.write("copilot.set", { userId, doc, at });
  }
  entitlementForUser(userId: string) {
    return this.read<EntitlementRow | null>("entitlement.byUser", { userId });
  }
  grantEntitlement(row: EntitlementRow) {
    return this.write<EntitlementRow>("entitlement.grant", row as unknown as Record<string, unknown>);
  }
  async deleteAccount(userId: string) {
    await this.write("account.delete", { userId });
  }
  async listAccounts() {
    const rows = await this.read<{ id: string; email: string }[]>("accounts.list", {});
    return rows ?? [];
  }
  async logSecurityEvent(row: SecurityEventRow) {
    await this.write("security.event.add", row as unknown as Record<string, unknown>);
  }
  async securityEventsForUser(userId: string, limit = 200) {
    const rows = await this.read<Record<string, unknown>[]>("security.events.list", { userId, limit });
    return (rows ?? []).map((r) => ({
      id: String(r.id ?? r._id ?? ""),
      userId: String(r.userId ?? userId),
      at: Number(r.at ?? 0),
      kind: String(r.kind ?? ""),
      severity: (["info", "good", "warn", "danger"].includes(String(r.severity)) ? r.severity : "info") as SecurityEventRow["severity"],
      title: String(r.title ?? ""),
      detail: String(r.detail ?? ""),
    }));
  }
  async breachMonitorsForUser(userId: string) {
    const rows = await this.read<Record<string, unknown>[]>("breachMonitors.byUser", { userId });
    return (rows ?? []).map((r) => ({
      id: String(r.id ?? r._id ?? ""),
      userId: String(r.userId ?? userId),
      email: String(r.email ?? ""),
      verified: Boolean(r.verified),
      method: String(r.method ?? "email_code"),
      codeHash: String(r.codeHash ?? ""),
      codeExpiresAt: Number(r.codeExpiresAt ?? 0),
      codeAttempts: Number(r.codeAttempts ?? 0),
      createdAt: Number(r.createdAt ?? 0),
      verifiedAt: Number(r.verifiedAt ?? 0),
      lastCheckedAt: Number(r.lastCheckedAt ?? 0),
      verdict: String(r.verdict ?? ""),
      breaches: Array.isArray(r.breaches) ? (r.breaches as BreachMonitorRow["breaches"]) : [],
      lastAlertAt: Number(r.lastAlertAt ?? 0),
    }));
  }
  createBreachMonitor(row: Omit<BreachMonitorRow, "id">) {
    return this.write<string>("breachMonitor.create", row as unknown as Record<string, unknown>);
  }
  updateBreachMonitor(userId: string, id: string, fields: Partial<Omit<BreachMonitorRow, "id" | "userId" | "email">>) {
    return this.write<boolean>("breachMonitor.update", { userId, id, ...fields });
  }
  removeBreachMonitor(userId: string, id: string) {
    return this.write<boolean>("breachMonitor.remove", { userId, id });
  }
  async pushSubscriptionsForUser(userId: string) {
    const rows = await this.read<Record<string, unknown>[]>("push.byUser", { userId });
    return (rows ?? []).map((r) => ({
      id: String(r.id ?? r._id ?? ""),
      userId: String(r.userId ?? userId),
      endpoint: String(r.endpoint ?? ""),
      p256dh: String(r.p256dh ?? ""),
      auth: String(r.auth ?? ""),
      createdAt: Number(r.createdAt ?? 0),
      userAgent: typeof r.userAgent === "string" ? r.userAgent : undefined,
    }));
  }
  async savePushSubscription(row: PushSubscriptionRow) {
    await this.write("push.subscribe", row as unknown as Record<string, unknown>);
  }
  removePushSubscription(userId: string, endpoint: string) {
    return this.write<boolean>("push.unsubscribe", { userId, endpoint });
  }
  async smsSettingsForUser(userId: string) {
    const row = await this.read<Record<string, unknown> | null>("sms.byUser", { userId });
    return row ? smsRowFrom(row, userId) : null;
  }
  async saveSmsSettings(row: SmsSettingsRow) {
    await this.write("sms.save", row as unknown as Record<string, unknown>);
  }
  async smsSettingsByPhone(phone: string) {
    const rows = await this.read<Record<string, unknown>[]>("sms.byPhone", { phone });
    return (rows ?? []).map((r) => smsRowFrom(r, String(r.userId ?? "")));
  }
}

// ---------- memory ----------

export function createMemoryStore(): WorkspaceStore {
  const accounts = new Map<string, AccountRow>(); // by email
  const accountsById = new Map<string, AccountRow>();
  const sessions = new Map<string, SessionRow>(); // by id
  const devices = new Map<string, DeviceRow>(); // by userId:deviceId
  const signIns: SignInRow[] = [];
  const messages = new Map<string, StoredMessage[]>(); // by userId
  const mailAccounts = new Map<string, MailAccountRow>();
  const activity = new Map<string, ActivityRow[]>();
  const senders = new Map<string, { seen: number; firstSeenAt: number }>();
  const copilot = new Map<string, string>();
  const entitlements = new Map<string, EntitlementRow>(); // by paypalOrderId
  const securityEvents: SecurityEventRow[] = [];
  const breachMonitors = new Map<string, BreachMonitorRow>(); // by id
  const pushSubs = new Map<string, PushSubscriptionRow>(); // by endpoint
  const smsSettings = new Map<string, SmsSettingsRow>(); // by userId
  const time = () => Date.now();
  let monitorSeq = 0;

  return {
    async createAccount(row) {
      if (accounts.has(row.email)) throw new Error("email already registered");
      accounts.set(row.email, row);
      accountsById.set(row.id, row);
      return row.id;
    },
    async accountByEmail(email) {
      return accounts.get(email.toLowerCase()) ?? null;
    },
    async accountById(id) {
      return accountsById.get(id) ?? null;
    },
    async createSession(row) {
      sessions.set(row.id, row);
    },
    async sessionByTokenHash(hash) {
      for (const s of sessions.values()) if (s.tokenHash === hash) return s;
      return null;
    },
    async sessionsForUser(userId) {
      return [...sessions.values()].filter((s) => s.userId === userId);
    },
    async revokeSessions(ids, at) {
      let n = 0;
      for (const id of ids) {
        const row = sessions.get(id);
        if (row && !row.revokedAt) {
          row.revokedAt = at;
          n++;
        }
      }
      return n;
    },
    async touchSession(hash, at) {
      for (const s of sessions.values()) if (s.tokenHash === hash) s.lastSeenAt = at;
    },
    async upsertDevice(row) {
      const key = `${row.userId}:${row.deviceId}`;
      const existing = devices.get(key);
      devices.set(key, existing ? { ...existing, lastSeenAt: row.lastSeenAt, label: row.label } : { ...row, firstSeenAt: row.lastSeenAt });
    },
    async devicesForUser(userId) {
      return [...devices.values()].filter((d) => d.userId === userId);
    },
    async recordSignIn(row) {
      signIns.push(row);
    },
    async signInsForUser(userId, since) {
      return signIns.filter((r) => r.userId === userId && r.at >= since);
    },
    async saveMessages(userId, rows) {
      const existing = messages.get(userId) ?? [];
      const byId = new Map(existing.map((m) => [m.id, m]));
      for (const row of rows) byId.set(row.id, row);
      messages.set(userId, [...byId.values()]);
      return rows.length;
    },
    async messagesForUser(userId) {
      return messages.get(userId) ?? [];
    },
    async releaseMessage(userId, messageId) {
      const rows = messages.get(userId) ?? [];
      const row = rows.find((m) => m.id === messageId);
      if (!row) return false;
      row.quarantined = false;
      return true;
    },
    async deleteMailData(userId) {
      const n = (messages.get(userId) ?? []).length;
      messages.delete(userId);
      mailAccounts.delete(userId);
      return n;
    },
    async setMailAccount(row) {
      mailAccounts.set(row.userId, row);
    },
    async mailAccountForUser(userId) {
      return mailAccounts.get(userId) ?? null;
    },
    async logActivity(row) {
      const rows = activity.get(row.userId) ?? [];
      activity.set(row.userId, [{ ...row, at: row.at || time() }, ...rows].slice(0, 500));
    },
    async activityForUser(userId, limit = 100) {
      return (activity.get(userId) ?? []).slice(0, limit);
    },
    async senderHistory(userId, domain) {
      const row = senders.get(`${userId}:${domain}`);
      return row ? { seen: row.seen, firstSeenAt: row.firstSeenAt } : { seen: 0, firstSeenAt: null };
    },
    async recordSender(userId, domain, at) {
      const key = `${userId}:${domain}`;
      const row = senders.get(key);
      senders.set(key, row ? { seen: row.seen + 1, firstSeenAt: row.firstSeenAt } : { seen: 1, firstSeenAt: at });
    },
    async getCopilotState(userId) {
      return copilot.get(userId) ?? null;
    },
    async setCopilotState(userId, doc) {
      copilot.set(userId, doc);
    },
    async entitlementForUser(userId) {
      const rows = [...entitlements.values()].filter((r) => r.userId === userId);
      return rows.sort((a, b) => b.periodEnd - a.periodEnd)[0] ?? null;
    },
    async grantEntitlement(row) {
      const existing = entitlements.get(row.paypalOrderId);
      if (existing) return existing;
      const stored: EntitlementRow = { ...row, id: row.id ?? crypto.randomUUID() };
      entitlements.set(stored.paypalOrderId, stored);
      return stored;
    },
    async deleteAccount(userId) {
      const account = accountsById.get(userId);
      if (account) {
        accounts.delete(account.email);
        accountsById.delete(userId);
      }
      for (const [id, row] of sessions) if (row.userId === userId) sessions.delete(id);
      for (const [key, row] of devices) if (row.userId === userId) devices.delete(key);
      for (let i = signIns.length - 1; i >= 0; i--) if (signIns[i]!.userId === userId) signIns.splice(i, 1);
      messages.delete(userId);
      mailAccounts.delete(userId);
      activity.delete(userId);
      copilot.delete(userId);
      for (const [key, row] of entitlements) if (row.userId === userId) entitlements.delete(key);
      for (const key of [...senders.keys()]) if (key.startsWith(`${userId}:`)) senders.delete(key);
      for (let i = securityEvents.length - 1; i >= 0; i--) if (securityEvents[i]!.userId === userId) securityEvents.splice(i, 1);
      for (const [id, row] of breachMonitors) if (row.userId === userId) breachMonitors.delete(id);
      for (const [key, row] of pushSubs) if (row.userId === userId) pushSubs.delete(key);
      smsSettings.delete(userId);
    },
    async listAccounts() {
      return [...accountsById.values()].map((a) => ({ id: a.id, email: a.email }));
    },
    async logSecurityEvent(row) {
      securityEvents.push({ ...row, at: row.at || time() });
      // Bound memory: keep the newest 2000 events.
      if (securityEvents.length > 2000) securityEvents.splice(0, securityEvents.length - 2000);
    },
    async securityEventsForUser(userId, limit = 200) {
      return securityEvents
        .filter((e) => e.userId === userId)
        .sort((a, b) => b.at - a.at)
        .slice(0, limit)
        .map((e) => ({ ...e }));
    },
    async breachMonitorsForUser(userId) {
      return [...breachMonitors.values()].filter((m) => m.userId === userId).map((m) => ({ ...m, breaches: [...m.breaches] }));
    },
    async createBreachMonitor(row) {
      const id = `bm_${++monitorSeq}_${crypto.randomUUID().slice(0, 8)}`;
      breachMonitors.set(id, { ...row, id, breaches: [...row.breaches] });
      return id;
    },
    async updateBreachMonitor(userId, id, fields) {
      const row = breachMonitors.get(id);
      if (!row || row.userId !== userId) return false;
      breachMonitors.set(id, { ...row, ...fields, breaches: fields.breaches ? [...fields.breaches] : row.breaches });
      return true;
    },
    async removeBreachMonitor(userId, id) {
      const row = breachMonitors.get(id);
      if (!row || row.userId !== userId) return false;
      return breachMonitors.delete(id);
    },
    async pushSubscriptionsForUser(userId) {
      return [...pushSubs.values()].filter((s) => s.userId === userId);
    },
    async savePushSubscription(row) {
      pushSubs.set(row.endpoint, { ...row });
    },
    async removePushSubscription(userId, endpoint) {
      const row = pushSubs.get(endpoint);
      if (!row || row.userId !== userId) return false;
      return pushSubs.delete(endpoint);
    },
    async smsSettingsForUser(userId) {
      const row = smsSettings.get(userId);
      return row ? { ...row } : null;
    },
    async saveSmsSettings(row) {
      smsSettings.set(row.userId, { ...row });
    },
    async smsSettingsByPhone(phone) {
      return [...smsSettings.values()].filter((s) => s.phone === phone).map((s) => ({ ...s }));
    },
  };
}

let memory: WorkspaceStore | null = null;

/** Convex when configured, otherwise a stable in-process store for this runtime. */
export function getStore(): WorkspaceStore {
  const env = getEnv();
  if (env.NEXT_PUBLIC_CONVEX_URL && env.MESH_SHARED_SECRET) {
    return new ConvexStore(env.MESH_SHARED_SECRET, env.NEXT_PUBLIC_CONVEX_URL);
  }
  memory ??= createMemoryStore();
  return memory;
}

export function storeBackend(): "convex" | "memory" {
  const env = getEnv();
  return env.NEXT_PUBLIC_CONVEX_URL && env.MESH_SHARED_SECRET ? "convex" : "memory";
}
