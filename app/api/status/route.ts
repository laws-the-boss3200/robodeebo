import { json } from "@/lib/http";
import { getStatus } from "@/lib/sites";

export const dynamic = "force-dynamic";

export async function GET() {
  return json(await getStatus());
}
