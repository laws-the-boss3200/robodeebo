import { json } from "@/lib/http";
import { SITES } from "@/lib/sites";

export function GET() {
  return json({ sites: SITES });
}
