import "server-only";
import { getEnv } from "../env";
import { fetchMessage, gmailConfig, listMessageIds, refreshAccessToken, revokeToken, type GmailConfig } from "../mail/gmail";
import { scanMessage } from "../mail/scan";
import { minimizeMessage } from "../mail/retention";
import { domainFromAddress } from "../mail/sender";
import { openToken, sealToken } from "../mail/tokens";
import type { StoredMessage } from "../mail/types";
import type { WorkspaceStore } from "./store";
import { recordSecurityEvent } from "../security/events";
import { sendPushToUser } from "../security/push";
import { gmailPushPayload } from "../security/push-payload";
import { sendSmsAlertToUser } from "../security/sms-send";

// Connects the inbox to the scanner: pull new mail, verify it, store metadata
// only, and keep the activity log honest about what happened.

export const MESSAGES_PER_SYNC = 5;

export function gmailConfiguration(): GmailConfig | null {
  return gmailConfig();
}

export function reputationKey(): string | undefined {
  return getEnv().GOOGLE_SAFE_BROWSING_API_KEY;
}

function headFetcher(fetchImpl: typeof fetch, ms = 4000) {
  return async (url: string) => {
    const res = await fetchImpl(url, { method: "HEAD", redirect: "manual", signal: AbortSignal.timeout(ms) });
    return { status: res.status, location: res.headers.get("location") };
  };
}

export interface SyncResult {
  scanned: number;
  quarantined: number;
  skipped: number;
  errors: string[];
}

/**
 * Scan new mail. Runs on connect, on dashboard load (throttled by the caller)
 * and whenever the copilot is told to scan.
 */
export async function syncMailbox(input: {
  store: WorkspaceStore;
  userId: string;
  now?: number;
  fetchImpl?: typeof fetch;
}): Promise<SyncResult> {
  const { store, userId } = input;
  const now = input.now ?? Date.now();
  const fetchImpl = input.fetchImpl ?? fetch;
  const result: SyncResult = { scanned: 0, quarantined: 0, skipped: 0, errors: [] };

  const config = gmailConfig();
  if (!config) {
    result.errors.push("Gmail is not configured on this deployment");
    return result;
  }

  const mail = await store.mailAccountForUser(userId);
  if (!mail) {
    result.errors.push("No mailbox connected");
    return result;
  }

  let accessToken = await openToken(mail.sealedAccess);
  let sealedAccess = mail.sealedAccess;
  if (!accessToken || mail.tokenExpiresAt - now < 120_000) {
    const refresh = await openToken(mail.sealedRefresh);
    if (!refresh) {
      result.errors.push("Mailbox authorisation expired; reconnect Gmail");
      return result;
    }
    const refreshed = await refreshAccessToken(config, refresh, fetchImpl);
    accessToken = refreshed.accessToken;
    sealedAccess = await sealToken(accessToken);
    await store.setMailAccount({ ...mail, sealedAccess, tokenExpiresAt: refreshed.expiresAt, lastSyncAt: now });
  }

  let ids: string[] = [];
  try {
    ids = await listMessageIds(accessToken, { maxResults: MESSAGES_PER_SYNC * 2, fetchImpl });
  } catch (e) {
    result.errors.push(e instanceof Error ? e.message : String(e));
    return result;
  }

  const existing = new Set((await store.messagesForUser(userId)).map((m) => m.id));
  const fresh: StoredMessage[] = [];

  for (const id of ids) {
    if (fresh.length >= MESSAGES_PER_SYNC) break;
    if (existing.has(id)) {
      result.skipped++;
      continue;
    }
    try {
      const message = await fetchMessage(accessToken, id, fetchImpl);
      const domain = domainFromAddress(message.from.address);
      const history = await store.senderHistory(userId, domain);
      const scan = await scanMessage(message, {
        now,
        reputation: { safeBrowsingKey: reputationKey(), urlhausAuthKey: getEnv().URLHAUS_AUTH_KEY, fetchImpl },
        sender: { historyFor: () => history },
        head: headFetcher(fetchImpl),
      });
      const stored = minimizeMessage(message, scan, now);
      fresh.push(stored);
      await store.recordSender(userId, domain, now);
      if (stored.quarantined) result.quarantined++;
    } catch (e) {
      result.errors.push(`${id}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  if (fresh.length > 0) await store.saveMessages(userId, fresh);
  result.scanned = fresh.length;

  // Security dashboard history, alerts and phone push for Gmail guard findings.
  for (const stored of fresh) {
    if (stored.quarantined) {
      await recordSecurityEvent(store, {
        userId,
        at: now,
        kind: "gmail.flagged",
        severity: "danger",
        title: "Dangerous email held",
        detail: `A message from ${stored.fromDomain || "an unknown sender"} was held at the door.`,
      });
    } else {
      await recordSecurityEvent(store, {
        userId,
        at: now,
        kind: "gmail.cleared",
        severity: "good",
        title: "Email cleared at the door",
        detail: "A message passed the sender and link checks.",
      });
    }
  }
  if (result.quarantined > 0) {
    const domain = fresh.find((m) => m.quarantined)?.fromDomain;
    await sendPushToUser({ store, userId, payload: gmailPushPayload({ count: result.quarantined, senderDomain: domain }) });
    await sendSmsAlertToUser({ store, userId, kind: "gmail", count: result.quarantined, now });
  }
  await store.setMailAccount({ ...mail, sealedAccess, lastSyncAt: now });
  await store.logActivity({
    id: crypto.randomUUID(),
    userId,
    at: now,
    actor: "deebo",
    action: "mail.scanned",
    detail: `${result.scanned} message(s) scanned · ${result.quarantined} quarantined${result.errors.length ? ` · ${result.errors.length} error(s)` : ""}`,
  });
  return result;
}

/** Disconnect: revoke the grant, then delete every stored message for the account. */
export async function disconnectMailbox(input: { store: WorkspaceStore; userId: string; now?: number; fetchImpl?: typeof fetch }): Promise<{ revoked: boolean; deleted: number }> {
  const now = input.now ?? Date.now();
  const fetchImpl = input.fetchImpl ?? fetch;
  const mail = await input.store.mailAccountForUser(input.userId);
  let revoked = false;
  if (mail) {
    const token = (await openToken(mail.sealedRefresh)) || (await openToken(mail.sealedAccess));
    if (token) revoked = await revokeToken(token, fetchImpl);
  }
  const deleted = await input.store.deleteMailData(input.userId);
  await input.store.logActivity({
    id: crypto.randomUUID(),
    userId: input.userId,
    at: now,
    actor: "user",
    action: "mail.disconnected",
    detail: `Gmail disconnected · ${deleted} stored message(s) deleted${revoked ? " · Google grant revoked" : ""}`,
  });
  return { revoked, deleted };
}
