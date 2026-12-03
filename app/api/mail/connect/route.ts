import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { limit } from "@/lib/mesh";
import { GMAIL_SCOPES, buildAuthUrl, createPkce } from "@/lib/mail/gmail";
import { sealToken } from "@/lib/mail/tokens";
import { signState } from "@/lib/workspace/oauthstate";
import { gmailConfiguration } from "@/lib/workspace/mail";
import { cookieValue, oauthCookie, sessionFrom } from "@/lib/workspace/http";
import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

/** Start the Gmail read-only connection. Fails closed when Google is unconfigured. */
export async function GET(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in first." }, 401);

  const decision = limit(`mail-connect:${session.account.id}`, RATE_LIMITS.auth);
  if (!decision.allowed) return json({ ok: false, error: "Too many attempts. Try again shortly." }, 429);

  const config = gmailConfiguration();
  if (!config) {
    return json(
      {
        ok: false,
        code: "gmail_not_configured",
        error: "Gmail is not configured on this deployment. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI, then try again.",
      },
      503,
    );
  }

  const state = await signState(session.account.id);
  const pkce = await createPkce();
  const sealedExchange = await sealToken(JSON.stringify({ verifier: pkce.verifier, state }));
  const url = buildAuthUrl(config, {
    state,
    codeChallenge: pkce.challenge,
    loginHint: cookieValue(req, "deebo_hint"),
    scopes: GMAIL_SCOPES,
    accessType: "offline",
    prompt: "consent",
    includeGrantedScopes: true,
  });

  return oauthCookie(NextResponse.redirect(url, 303), sealedExchange);
}
