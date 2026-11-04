import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { json } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { limit } from "@/lib/mesh";
import { buildAuthUrl, createPkce } from "@/lib/mail/gmail";
import { sealToken } from "@/lib/mail/tokens";
import { signLoginState } from "@/lib/workspace/oauthstate";
import { gmailConfiguration } from "@/lib/workspace/mail";
import { ipKeyOf, oauthCookie } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

/**
 * Start "Sign in with Google". Uses the same OAuth client, scopes and redirect
 * URI as the Gmail connection, so one consent both opens the session and
 * attaches the read-only mailbox. Fails closed when Google is unconfigured.
 */
export async function GET(req: NextRequest) {
  const config = gmailConfiguration();
  if (!config) {
    return json(
      {
        ok: false,
        code: "google_not_configured",
        error: "Google sign-in is not configured on this deployment. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI, then try again.",
      },
      503,
    );
  }

  const decision = limit(`google-login:${await ipKeyOf(req)}`, RATE_LIMITS.auth);
  if (!decision.allowed) return json({ ok: false, error: "Too many attempts. Try again shortly." }, 429);

  const state = await signLoginState();
  const pkce = await createPkce();
  const sealed = await sealToken(JSON.stringify({ verifier: pkce.verifier, state }));
  const url = buildAuthUrl(config, { state, codeChallenge: pkce.challenge });

  return oauthCookie(NextResponse.redirect(url, 303), sealed);
}
