import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { SITES } from "@/lib/sites";
import { sessionFrom } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const session = await sessionFrom(req).catch(() => null);
  if (!session) return json({ ok: false, error: "unauthorized" }, 401);
  return json({ sites: SITES });
}
