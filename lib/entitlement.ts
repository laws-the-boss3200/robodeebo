import type { EntitlementRow } from "@/lib/workspace/store";

/**
 * Whether an entitlement row is a Pro pass that is active right now. Same rule
 * the pricing page uses: status "active" and the paid period has not ended.
 */
export function isProActive(row: EntitlementRow | null | undefined, now = Date.now()): boolean {
  return Boolean(row && row.status === "active" && row.periodEnd > now);
}
