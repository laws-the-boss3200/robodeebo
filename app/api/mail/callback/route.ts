import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { requestOrigin } from "@/lib/site";
import { deviceLabel } from "@/lib/auth/sessions";
import { GMAIL_READONLY, exchangeCode } from "@/lib/mail/gmail";
import { openToken, sealToken } from "@/lib/mail/tokens";
import { verifyState, verifyStateFull } from "@/lib/workspace/oauthstate";
import { gmailConfiguration, syncMailbox } from "@/lib/workspace/mail";
import { signInWithGoogle } from "@/lib/workspace/auth";
import { getStore } from "@/lib/workspace/store";
import { attachSession, cookieValue, deviceIdFrom, ipKeyOf, sessionFrom } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

function clearOauth(res: NextResponse): NextResponse {
  res.headers.append("set-cookie", "deebo_oauth=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
  return res;
}

interface Exchange {
  verifier?: string;
  state?: string;
}

/**
 * Google sign-in: the identity comes from the ID token Google returned to our
 * token endpoint. The account is created on first sign-in and the session cookie
 * is opened. A sign-in consent carries no Gmail scope, so no mailbox is attached
 * here; the mailbox is attached later, only when the returned scope actually
 * includes gmail.readonly.
 */
async function completeLogin(req: NextRequest, origin: string, input: { state?: string; code: string | null; error: string | null; exchange: Exchange }) {
  const back = (query: string) => NextResponse.redirect(`${origin}/login?${query}`, 303);
  if (input.error) return back(`google_error=${encodeURIComponent(input.error.slice(0, 60))}`);
  if (!input.code) return back("google_error=missing_code");
  if (!input.exchange.verifier || input.exchange.state !== input.state) return back("google_error=state");

  const config = gmailConfiguration();
  if (!config) return back("google_error=config");

  let tokens;
  try {
    tokens = await exchangeCode(config, input.code, input.exchange.verifier);
  } catch (e) {
    const reason = e instanceof Error ? e.message : String(e);
    console.warn("google login: token exchange failed:", reason);
    if (/redirect_uri_mismatch|invalid_client/.test(reason)) {
      console.warn("google login: check GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET and that GOOGLE_REDIRECT_URI is registered byte-for-byte on the OAuth client");
    }
    return back("google_error=exchange");
  }
  if (!tokens.email) return back("google_error=no_email");

  const device = deviceIdFrom(req);
  const store = getStore();
  const result = await signInWithGoogle(
    { store },
    {
      email: tokens.email,
      deviceId: device.id,
      deviceLabel: deviceLabel(req.headers.get("user-agent")),
      ipKey: await ipKeyOf(req),
    },
  );
  if (!result.ok) return back(`google_error=${result.status === 429 ? "rate" : "failed"}`);

  const now = Date.now();
  const hasMailScope = tokens.scope.split(/\s+/).includes(GMAIL_READONLY);
  if (hasMailScope) try {
    await store.setMailAccount({
      userId: result.account.id,
      provider: "gmail",
      email: tokens.email,
      scope: tokens.scope,
      connectedAt: now,
      sealedAccess: await sealToken(tokens.accessToken),
      sealedRefresh: await sealToken(tokens.refreshToken ?? ""),
      tokenExpiresAt: tokens.expiresAt,
      lastSyncAt: 0,
    });
    await store.logActivity({
      id: crypto.randomUUID(),
      userId: result.account.id,
      at: now,
      actor: "user",
      action: "mail.connected",
      detail: `Gmail connected read-only (${tokens.email}) with Google sign-in`,
    });
  } catch (e) {
    // The session is already valid: never fail the sign-in over the mailbox.
    console.warn("google login: mailbox attach failed:", e instanceof Error ? e.message : e);
  }

  if (hasMailScope) try {
    await syncMailbox({ store, userId: result.account.id });
  } catch (e) {
    console.warn("google login: initial sync failed:", e instanceof Error ? e.message : e);
  }

  const res = NextResponse.redirect(`${origin}/dashboard?google=connected${hasMailScope ? "&mail=connected" : ""}`, 303);
  attachSession(res, result.token, result.deviceId);
  return clearOauth(res);
}

/** Google redirect target: verify state, exchange the code, seal tokens, scan. */
export async function GET(req: NextRequest) {
  const { searchParams } = req.nextUrl;
  const state = searchParams.get("state") ?? undefined;
  const code = searchParams.get("code");
  const googleError = searchParams.get("error");

  const sealed = cookieValue(req, "deebo_oauth");
  let exchange: Exchange = {};
  if (sealed) {
    try {
      exchange = JSON.parse((await openToken(sealed)) || "{}") as Exchange;
    } catch {
      exchange = {};
    }
  }

  const origin = requestOrigin(req.headers);
  const verified = await verifyStateFull(state);
  if (verified?.intent === "login") return completeLogin(req, origin, { state, code, error: googleError, exchange });

  const back = (query: string) => NextResponse.redirect(`${origin}/dashboard?${query}`, 303);

  const session = await sessionFrom(req);
  if (!session) {
    // A signed-in session that expired mid-connect belongs on the dashboard; anything
    // else is a broken sign-in and belongs back on the login page with a reason.
    if (verified?.intent === "mail") return back("mail_error=session");
    return NextResponse.redirect(`${origin}/login?google_error=state`, 303);
  }

  const config = gmailConfiguration();
  if (!config) return back("mail_error=config");

  if (googleError) return back(`mail_error=${encodeURIComponent(googleError)}`);
  if (!code) return back("mail_error=missing_code");

  if (!exchange.verifier || exchange.state !== state) return back("mail_error=state");

  const stateUser = await verifyState(state);
  if (!stateUser || stateUser !== session.account.id) return back("mail_error=state");

  let tokens;
  try {
    tokens = await exchangeCode(config, code, exchange.verifier);
  } catch (e) {
    console.warn("mail connect: token exchange failed:", e instanceof Error ? e.message : String(e));
    return back("mail_error=exchange");
  }

  const store = getStore();
  const now = Date.now();
  await store.setMailAccount({
    userId: session.account.id,
    provider: "gmail",
    email: tokens.email || session.account.email,
    scope: tokens.scope,
    connectedAt: now,
    sealedAccess: await sealToken(tokens.accessToken),
    sealedRefresh: await sealToken(tokens.refreshToken ?? ""),
    tokenExpiresAt: tokens.expiresAt,
    lastSyncAt: 0,
  });
  await store.logActivity({
    id: crypto.randomUUID(),
    userId: session.account.id,
    at: now,
    actor: "user",
    action: "mail.connected",
    detail: `Gmail connected read-only (${tokens.email || "account"})`,
  });

  try {
    await syncMailbox({ store, userId: session.account.id });
  } catch (e) {
    console.warn("initial sync failed:", e instanceof Error ? e.message : e);
  }

  const res = back("mail=connected");
  return clearOauth(res);
}
