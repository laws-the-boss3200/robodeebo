import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { getStatus, operatorStatusView, publicStatusView } from "@/lib/sites";
import { sessionFrom } from "@/lib/workspace/http";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const refresh = new URL(req.url).searchParams.get("refresh") === "1";
  const status = await getStatus({ refresh });

  let signedIn = false;
  try {
    signedIn = Boolean(await sessionFrom(req));
  } catch {
    signedIn = false;
  }

  // Anonymous callers get the three service words and nothing else: no surface
  // names, hostnames, health URLs, latency or backend detail.
  return json(signedIn ? operatorStatusView(status) : publicStatusView(status.sites));
}
