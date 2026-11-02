import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { SITE_URL } from "@/lib/site";
import { exchangeCode } from "@/lib/mail/gmail";
import { openToken, sealToken } from "@/lib/mail/tokens";
import { verifyState } from "@/lib/workspace/oauthstate";
import { gmailConfiguration, syncMailbox } from "@/lib/workspace/mail";
import { getStore } from "@/lib/workspace/store";
import { cookieValue, sessionFrom } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

/** Google redirect target: verify state, exchange the code, seal tokens, scan. */
export async function GET(req: NextRequest) {
  const back = (query: string) => NextResponse.redirect(`${SITE_URL}/dashboard?${query}`, 303);

  const session = await sessionFrom(req);
  if (!session) return back("mail_error=session");

  const config = gmailConfiguration();
  if (!config) return back("mail_error=config");

  const { searchParams } = req.nextUrl;
  if (searchParams.get("error")) return back(`mail_error=${encodeURIComponent(searchParams.get("error")!)}`);
  const code = searchParams.get("code");
  const state = searchParams.get("state") ?? undefined;
  if (!code) return back("mail_error=missing_code");

  const sealed = cookieValue(req, "deebo_oauth");
  const exchange = sealed ? (JSON.parse((await openToken(sealed)) || "{}") as { verifier?: string; state?: string }) : {};
  if (!exchange.verifier || exchange.state !== state) return back("mail_error=state");

  const stateUser = await verifyState(state);
  if (!stateUser || stateUser !== session.account.id) return back("mail_error=state");

  let tokens;
  try {
    tokens = await exchangeCode(config, code, exchange.verifier);
  } catch {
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
  res.headers.append("set-cookie", "deebo_oauth=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
  return res;
}
