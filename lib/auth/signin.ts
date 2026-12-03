// Sign-in protection. Every attempt runs through a velocity check and a known
// device check before a session is issued; a session that fails is revoked.

export interface SignInAttempt {
  at: number;
  ipKey: string;
  deviceId: string;
  succeeded: boolean;
}

export interface DeviceRecord {
  id: string;
  label: string;
  lastSeenAt: number;
}

export interface SessionRecord {
  id: string;
  deviceId: string;
  createdAt: number;
  lastSeenAt: number;
}

export interface SignInDecision {
  allowed: boolean;
  reasons: string[];
  /** Sessions to revoke, by id. Failures revoke everything for the account. */
  revokeSessionIds: string[];
  requiresDeviceApproval: boolean;
}

export const SIGNIN_LIMITS = {
  windowMs: 15 * 60_000,
  maxFailuresPerWindow: 5,
  maxAttemptsPerWindow: 12,
  maxDistinctIpsPerWindow: 3,
};

export interface SignInContext {
  attempts: SignInAttempt[];
  devices: DeviceRecord[];
  sessions: SessionRecord[];
  deviceId: string;
  ipKey: string;
  now: number;
}

/**
 * Decide whether an attempt may proceed. Credentials are checked separately;
 * this runs after they pass, and the caller revokes `revokeSessionIds` when it
 * denies.
 */
export function evaluateSignIn(ctx: SignInContext, limits = SIGNIN_LIMITS): SignInDecision {
  const reasons: string[] = [];
  const recent = ctx.attempts.filter((a) => ctx.now - a.at <= limits.windowMs && a.at <= ctx.now);
  const failures = recent.filter((a) => !a.succeeded).length;
  const distinctIps = new Set(recent.map((a) => a.ipKey)).size;
  const knownDevice = ctx.devices.some((d) => d.id === ctx.deviceId);

  let deny = false;
  if (failures >= limits.maxFailuresPerWindow) {
    deny = true;
    reasons.push(`${failures} failed attempts in the last 15 minutes`);
  }
  if (recent.length >= limits.maxAttemptsPerWindow) {
    deny = true;
    reasons.push(`${recent.length} sign-in attempts in the last 15 minutes`);
  }
  if (distinctIps > limits.maxDistinctIpsPerWindow) {
    deny = true;
    reasons.push(`${distinctIps} different networks tried to sign in`);
  }
  if (!knownDevice) {
    deny = true;
    reasons.push("unrecognised device");
  }

  if (deny) {
    // An unrecognised device is not an attack: it is an unconfirmed device. It is
    // sent to email confirmation instead, and the sessions the account already
    // has are left alone, because the password was correct.
    const deviceOnly = !knownDevice && failures < limits.maxFailuresPerWindow && recent.length < limits.maxAttemptsPerWindow && distinctIps <= limits.maxDistinctIpsPerWindow;
    return {
      allowed: false,
      reasons,
      // A velocity denial fails the attempt, so nothing it may have opened survives.
      revokeSessionIds: deviceOnly ? [] : ctx.sessions.map((s) => s.id),
      requiresDeviceApproval: !knownDevice,
    };
  }

  return { allowed: true, reasons: [], revokeSessionIds: [], requiresDeviceApproval: false };
}

/**
 * Re-verify an existing session on each request: the token must still be live
 * and the device must still be the one that created it.
 */
export function verifySession(session: SessionRecord, deviceId: string, now: number, ttlMs: number): { valid: boolean; reason: string | null } {
  if (now - session.createdAt > ttlMs) return { valid: false, reason: "session expired" };
  if (session.deviceId !== deviceId) return { valid: false, reason: "session used from an unexpected device" };
  return { valid: true, reason: null };
}

/** Cheap anomaly signal for the dashboard: one device signing in from many networks. */
export function velocitySummary(attempts: SignInAttempt[], now: number, windowMs = SIGNIN_LIMITS.windowMs) {
  const recent = attempts.filter((a) => now - a.at <= windowMs && a.at <= now);
  return {
    attempts: recent.length,
    failures: recent.filter((a) => !a.succeeded).length,
    networks: new Set(recent.map((a) => a.ipKey)).size,
    devices: new Set(recent.map((a) => a.deviceId)).size,
  };
}
