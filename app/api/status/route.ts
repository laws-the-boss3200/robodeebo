import type { NextRequest } from "next/server";
import { json } from "@/lib/http";
import { getStatus } from "@/lib/sites";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const refresh = new URL(req.url).searchParams.get("refresh") === "1";
  return json(await getStatus({ refresh }));
}
