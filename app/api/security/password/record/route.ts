import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { recordSecurityEvent } from "@/lib/security/events";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { sessionFrom } from "@/lib/workspace/http";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

// Only the outcome summary is accepted. There is no password field on purpose.
const schema = z.object({
  strength: z.number().int().min(0).max(4),
  pwned: z.boolean(),
  breachedCount: z.number().int().min(0).max(1_000_000_000),
});

/** Record a password check outcome (strength + breached yes/no) for the dashboard. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to save password check results." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/security/password/record", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "Invalid password check result." }, 400);

  const { strength, pwned, breachedCount } = input.data;
  const now = Date.now();
  const store = getStore();
  const userId = session.account.id;
  if (pwned) {
    await recordSecurityEvent(store, {
      userId,
      at: now,
      kind: "password.compromised",
      severity: "danger",
      title: "Password found in a breach",
      detail: `A checked password appeared ${breachedCount.toLocaleString("en-US")} time(s) in known breaches. Change it anywhere you used it.`,
    });
  } else if (strength < 3) {
    await recordSecurityEvent(store, {
      userId,
      at: now,
      kind: "password.weak",
      severity: "warn",
      title: "Weak password checked",
      detail: "A checked password was weak. Use a longer one with a mix of letters, numbers and symbols.",
    });
  } else {
    await recordSecurityEvent(store, {
      userId,
      at: now,
      kind: "password.strong",
      severity: "good",
      title: "Strong password checked",
      detail: "A checked password was strong and did not appear in known breaches.",
    });
  }
  return json({ ok: true, recorded: pwned ? "compromised" : strength < 3 ? "weak" : "strong" });
}

