import type { NextRequest } from "next/server";
import { guardBody, json, readJson } from "@/lib/http";
import { AUTH_COOKIES, signOut } from "@/lib/workspace/auth";
import { getStore } from "@/lib/workspace/store";
import { cookieValue, detachSession } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/auth/logout", parsed.data);
  if (blocked) return blocked;

  await signOut({ store: getStore() }, cookieValue(req, AUTH_COOKIES.session));
  return detachSession(json({ ok: true }));
}
