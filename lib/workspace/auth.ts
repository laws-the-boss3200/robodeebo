// Account and session logic. Depends only on the WorkspaceStore interface, so
// the same flows run against Convex in production and memory in tests.

import { hashPassword, verifyAgainstDummy, verifyPassword } from "../auth/password";
import { createToken, deviceFingerprint, hashToken, SESSION_COOKIE, SESSION_TTL_MS } from "../auth/sessions";
import { evaluateSignIn, verifySession, type SignInAttempt } from "../auth/signin";
import type { ActivityRow, WorkspaceStore } from "./store";

export interface AuthDeps {
  store: WorkspaceStore;
  now?: number;
}

export interface SignInInput {
  email: string;
  password: string;
  deviceId: string;
  deviceLabel: string;
  ipKey: string;
}

export interface AuthSuccess {
  ok: true;
  token: string;
  deviceId: string;
  account: { id: string; email: string; name: string };
}
export interface AuthFailure {
  ok: false;
  error: string;
  status: number;
  revoked?: number;
  requiresDeviceApproval?: boolean;
  /** Present when the device is merely unconfirmed, so the caller can email a link. */
  accountId?: string;
}
export type AuthResult = AuthSuccess | AuthFailure;

export interface SessionContext {
  account: { id: string; email: string; name: string };
  session: { id: string; userId: string; deviceId: string; createdAt: number; lastSeenAt: number };
}

const EMAIL = /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i;
const newId = () => crypto.randomUUID();

function activity(userId: string, actor: ActivityRow["actor"], action: string, detail: string, at: number): ActivityRow {
  return { id: newId(), userId, at, actor, action, detail };
}

export function validateCredentials(email: string, password: string, name?: string): string | null {
  if (!EMAIL.test(email)) return "Enter a valid email address.";
  if (password.length < 10) return "Use at least 10 characters for your password.";
  if (password.length > 200) return "That password is too long.";
  if (name !== undefined && name.trim().length < 1) return "Tell us what to call you.";
  return null;
}

/** Create an account, register this device, and open the first session. */
export async function signUp(deps: AuthDeps, input: SignInInput & { name: string }): Promise<AuthResult> {
  const now = deps.now ?? Date.now();
  const email = input.email.trim().toLowerCase();
  const name = input.name.trim().slice(0, 120);
  const problem = validateCredentials(email, input.password, name);
  if (problem) return { ok: false, error: problem, status: 400 };

  if (await deps.store.accountByEmail(email)) {
    return { ok: false, error: "An account with that email already exists. Sign in instead.", status: 409 };
  }

  const account = { id: newId(), email, name, passwordHash: await hashPassword(input.password), createdAt: now };
  try {
    // Convex assigns its own row id; sessions must point at that row, not at the
    // id generated here, or no session can ever resolve back to the account.
    account.id = (await deps.store.createAccount(account)) ?? account.id;
  } catch (e) {
    // Only a real duplicate is a 409. Any other store failure must surface as a
    // failure, or a broken backend looks like "that email is taken".
    const raced = await deps.store.accountByEmail(email).catch(() => null);
    if (raced) return { ok: false, error: "An account with that email already exists. Sign in instead.", status: 409 };
    throw e;
  }

  await deps.store.upsertDevice({
    id: newId(),
    userId: account.id,
    deviceId: input.deviceId,
    label: input.deviceLabel,
    fingerprint: deviceFingerprint(input.deviceLabel, null),
    firstSeenAt: now,
    lastSeenAt: now,
  });

  const token = createToken();
  await deps.store.createSession({
    id: newId(),
    userId: account.id,
    tokenHash: await hashToken(token),
    deviceId: input.deviceId,
    deviceLabel: input.deviceLabel,
    createdAt: now,
    lastSeenAt: now,
  });
  await deps.store.logActivity(activity(account.id, "system", "account.created", `Account created from ${input.deviceLabel}`, now));

  return { ok: true, token, deviceId: input.deviceId, account: { id: account.id, email, name } };
}

/**
 * Sign in: password first, then velocity and known-device checks. A failed
 * check revokes every live session for the account before it returns.
 */
export async function signIn(deps: AuthDeps, input: SignInInput): Promise<AuthResult> {
  const now = deps.now ?? Date.now();
  const account = await deps.store.accountByEmail(input.email.trim().toLowerCase());
  if (!account) {
    await verifyAgainstDummy(input.password);
    return { ok: false, error: "Email or password is incorrect.", status: 401 };
  }

  const passwordOk = await verifyPassword(input.password, account.passwordHash);
  const since = now - 60 * 60_000;
  const stored = await deps.store.signInsForUser(account.id, since);
  const attempts: SignInAttempt[] = stored.map((s) => ({ at: s.at, ipKey: s.ipKey, deviceId: s.deviceId, succeeded: s.succeeded }));
  const live = (await deps.store.sessionsForUser(account.id)).filter((s) => !s.revokedAt);
  // The velocity check works in device-token terms, not database row ids.
  const devices = (await deps.store.devicesForUser(account.id)).map((d) => ({ id: d.deviceId, label: d.label, lastSeenAt: d.lastSeenAt }));

  if (!passwordOk) {
    await deps.store.recordSignIn({ id: newId(), userId: account.id, at: now, ipKey: input.ipKey, deviceId: input.deviceId, succeeded: false, reason: "bad password" });
    const decision = evaluateSignIn({
      attempts: [...attempts, { at: now, ipKey: input.ipKey, deviceId: input.deviceId, succeeded: false }],
      devices,
      sessions: live,
      deviceId: input.deviceId,
      ipKey: input.ipKey,
      now,
    });
    // A single wrong password revokes nothing: only a failing velocity check does.
    const throttled = decision.reasons.some((r) => /failed attempts|sign-in attempts|different networks/.test(r));
    if (throttled) {
      const revoked = decision.revokeSessionIds.length ? await deps.store.revokeSessions(decision.revokeSessionIds, now) : 0;
      await deps.store.logActivity(activity(account.id, "deebo", "sessions.revoked", `${revoked} session(s) revoked after repeated failed sign-ins`, now));
      return { ok: false, error: "Too many failed attempts. Every session on this account was revoked. Try again in 15 minutes.", status: 429, revoked };
    }
    return { ok: false, error: "Email or password is incorrect.", status: 401 };
  }

  const decision = evaluateSignIn({ attempts, devices, sessions: live, deviceId: input.deviceId, ipKey: input.ipKey, now });
  if (!decision.allowed) {
    const revoked = decision.revokeSessionIds.length ? await deps.store.revokeSessions(decision.revokeSessionIds, now) : 0;
    await deps.store.recordSignIn({ id: newId(), userId: account.id, at: now, ipKey: input.ipKey, deviceId: input.deviceId, succeeded: false, reason: decision.reasons.join("; ") });
    await deps.store.logActivity(activity(account.id, "deebo", "signin.blocked", `${decision.reasons.join("; ")}${revoked ? ` · ${revoked} session(s) revoked` : ""}`, now));
    return {
      ok: false,
      error: decision.requiresDeviceApproval
        ? "This device has not signed in before. Confirm it by email to continue."
        : `Sign-in blocked: ${decision.reasons[0]}`,
      status: 403,
      revoked,
      requiresDeviceApproval: decision.requiresDeviceApproval,
      accountId: decision.requiresDeviceApproval ? account.id : undefined,
    };
  }

  const token = createToken();
  await deps.store.createSession({
    id: newId(),
    userId: account.id,
    tokenHash: await hashToken(token),
    deviceId: input.deviceId,
    deviceLabel: input.deviceLabel,
    createdAt: now,
    lastSeenAt: now,
  });
  await deps.store.upsertDevice({ id: newId(), userId: account.id, deviceId: input.deviceId, label: input.deviceLabel, fingerprint: deviceFingerprint(input.deviceLabel, null), firstSeenAt: now, lastSeenAt: now });
  await deps.store.recordSignIn({ id: newId(), userId: account.id, at: now, ipKey: input.ipKey, deviceId: input.deviceId, succeeded: true });
  await deps.store.logActivity(activity(account.id, "system", "signin.allowed", `Signed in from ${input.deviceLabel}`, now));

  return { ok: true, token, deviceId: input.deviceId, account: { id: account.id, email: account.email, name: account.name } };
}

/** Resolve a session cookie + device cookie to an account, or null. */
export async function authenticate(deps: AuthDeps, token: string | undefined, deviceId: string | undefined): Promise<SessionContext | null> {
  if (!token || !deviceId) return null;
  const now = deps.now ?? Date.now();
  const hash = await hashToken(token);
  const session = await deps.store.sessionByTokenHash(hash);
  if (!session || session.revokedAt) return null;

  const verdict = verifySession(session, deviceId, now, SESSION_TTL_MS);
  if (!verdict.valid) {
    // A session that fails verification is revoked, not merely ignored.
    await deps.store.revokeSessions([session.id], now);
    await deps.store.logActivity(activity(session.userId, "deebo", "session.revoked", verdict.reason ?? "session failed verification", now));
    return null;
  }

  const account = await deps.store.accountById(session.userId);
  if (!account) return null;
  await deps.store.touchSession(hash, now);
  return {
    account: { id: account.id, email: account.email, name: account.name },
    session: { id: session.id, userId: session.userId, deviceId: session.deviceId, createdAt: session.createdAt, lastSeenAt: now },
  };
}

export async function signOut(deps: AuthDeps, token: string | undefined): Promise<void> {
  if (!token) return;
  const hash = await hashToken(token);
  const session = await deps.store.sessionByTokenHash(hash);
  if (!session) return;
  const now = deps.now ?? Date.now();
  await deps.store.revokeSessions([session.id], now);
  await deps.store.logActivity(activity(session.userId, "user", "signout", "Signed out", now));
}

export interface GoogleSignInInput {
  email: string;
  name?: string;
  deviceId: string;
  deviceLabel: string;
  ipKey: string;
}

/**
 * Sign in with a Google identity. The first sign-in creates the account; later
 * ones reuse it. The stored password is a random hash nobody knows, so password
 * sign-in for a Google-only account always fails closed.
 */
export async function signInWithGoogle(
  deps: AuthDeps,
  input: GoogleSignInInput,
): Promise<AuthSuccess & { created: boolean } | AuthFailure> {
  const now = deps.now ?? Date.now();
  const email = input.email.trim().toLowerCase();
  if (!EMAIL.test(email)) return { ok: false, error: "Google did not return a usable email address.", status: 400 };

  let account = await deps.store.accountByEmail(email);
  let created = false;
  if (!account) {
    account = {
      id: newId(),
      email,
      name: (input.name?.trim() || email.split("@")[0] || "Deebo user").slice(0, 120),
      passwordHash: await hashPassword(`google:${crypto.randomUUID()}${crypto.randomUUID()}`),
      createdAt: now,
    };
    try {
      account.id = (await deps.store.createAccount(account)) ?? account.id;
      created = true;
    } catch {
      const raced = await deps.store.accountByEmail(email);
      if (!raced) return { ok: false, error: "Could not create that account. Try again.", status: 500 };
      account = raced;
    }
  }

  await deps.store.upsertDevice({
    id: newId(),
    userId: account.id,
    deviceId: input.deviceId,
    label: input.deviceLabel,
    fingerprint: deviceFingerprint(input.deviceLabel, null),
    firstSeenAt: now,
    lastSeenAt: now,
  });

  const token = createToken();
  await deps.store.createSession({
    id: newId(),
    userId: account.id,
    tokenHash: await hashToken(token),
    deviceId: input.deviceId,
    deviceLabel: input.deviceLabel,
    createdAt: now,
    lastSeenAt: now,
  });
  await deps.store.recordSignIn({ id: newId(), userId: account.id, at: now, ipKey: input.ipKey, deviceId: input.deviceId, succeeded: true, reason: "google" });
  await deps.store.logActivity(activity(account.id, "system", "signin.google", `Signed in with Google from ${input.deviceLabel}`, now));
  if (created) await deps.store.logActivity(activity(account.id, "system", "account.created", `Account created with Google from ${input.deviceLabel}`, now));

  return { ok: true, token, deviceId: input.deviceId, account: { id: account.id, email: account.email, name: account.name }, created };
}

export const AUTH_COOKIES = { session: SESSION_COOKIE, device: "deebo_device" } as const;
