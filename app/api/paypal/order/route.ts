import type { NextRequest } from "next/server";
import { guardBody, json, readJson } from "@/lib/http";
import { requestOrigin } from "@/lib/site";
import { sessionFrom } from "@/lib/workspace/http";
import { createProOrder, paypalConfigured, PRO_DAYS, PRO_PRICE_USD } from "@/lib/paypal";

export const dynamic = "force-dynamic";

/** Start a one-time Pro checkout for the signed-in account. */
export async function POST(req: NextRequest) {
  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/paypal/order", parsed.data);
  if (blocked) return blocked;

  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in before starting checkout." }, 401);
  if (!paypalConfigured()) return json({ ok: false, error: "PayPal is not configured on this deployment yet." }, 503);

  try {
    const order = await createProOrder({ accountId: session.account.id, origin: requestOrigin(req.headers) });
    return json({ ok: true, id: order.id, approveUrl: order.approveUrl, priceUsd: PRO_PRICE_USD, days: PRO_DAYS });
  } catch (e) {
    console.error("paypal order:", e instanceof Error ? e.message : e);
    return json({ ok: false, error: "PayPal could not start the checkout. Try again in a moment." }, 502);
  }
}
