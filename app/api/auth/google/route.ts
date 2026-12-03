import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { json } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { limit } from "@/lib/mesh";
import { LOGIN_SCOPES, buildAuthUrl, createPkce, gmailConfigStatus } from "@/lib/mail/gmail";
import { sealToken } from "@/lib/mail/tokens";
import { signLoginState } from "@/lib/workspace/oauthstate";
import { ipKeyOf, oauthCookie } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

/**
 * Start "Sign in with Google". Requests identity only (openid, email) on the
 * shared OAuth client: no Gmail access, no forced consent screen. Reading mail is
 * a separate step the signed-in account takes from the dashboard. Fails closed
 * when Google is unconfigured.
 */
export async function GET(req: NextRequest) {
  const { config, missing } = gmailConfigStatus();
  if (!config) {
    return json(
      {
        ok: false,
        code: "google_not_configured",
        missing,
        error: `Google sign-in is not configured on this deployment. Missing in Vercel: ${missing.join(", ")}. Set ${missing.length === 1 ? "it" : "them"}, redeploy, then try again.`,
      },
      503,
    );
  }

  const decision = limit(`google-login:${await ipKeyOf(req)}`, RATE_LIMITS.auth);
  if (!decision.allowed) return json({ ok: false, error: "Too many attempts. Try again shortly." }, 429);

  const state = await signLoginState();
  const pkce = await createPkce();
  const sealed = await sealToken(JSON.stringify({ verifier: pkce.verifier, state }));
  const url = buildAuthUrl(config, {
    state,
    codeChallenge: pkce.challenge,
    scopes: LOGIN_SCOPES,
    accessType: "online",
    prompt: false,
    includeGrantedScopes: false,
  });

  return oauthCookie(NextResponse.redirect(url, 303), sealed);
}
