import "server-only";
import { getEnv } from "./env";
import { fetchWithTimeout } from "./http";
import { getStore } from "./workspace/store";

// One-time Pro checkout: a captured PayPal order buys 30 days of Pro.
// Server-only. The client id and secret never leave this module.

export const PRO_PLAN = "pro";
export const PRO_PRICE_USD = 79;
export const PRO_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

export interface PaypalOrderRef {
  id: string;
  approveUrl: string;
}

export interface PurchaseResult {
  ok: boolean;
  periodEnd?: number;
  reason?: string;
}

interface PaypalLink {
  rel?: string;
  href?: string;
}
interface PaypalAmount {
  currency_code?: string;
  value?: string;
}
interface PaypalCapture {
  amount?: PaypalAmount;
  create_time?: string;
}
interface PaypalUnit {
  custom_id?: string;
  amount?: PaypalAmount;
  payments?: { captures?: PaypalCapture[] };
}
interface PaypalOrderBody {
  id?: string;
  status?: string;
  links?: PaypalLink[];
  purchase_units?: PaypalUnit[];
}

export function paypalConfigured(): boolean {
  const env = getEnv();
  return Boolean(env.PAYPAL_CLIENT_ID && env.PAYPAL_CLIENT_SECRET);
}

function apiBase(): string {
  return getEnv().PAYPAL_ENV === "live" ? "https://api-m.paypal.com" : "https://api-m.sandbox.paypal.com";
}

let cachedToken: { value: string; expiresAt: number } | null = null;

/** Tests only: forget the cached OAuth token. */
export function __resetPaypalForTests(): void {
  cachedToken = null;
}

async function accessToken(): Promise<string> {
  if (cachedToken && cachedToken.expiresAt > Date.now() + 60_000) return cachedToken.value;
  const env = getEnv();
  if (!env.PAYPAL_CLIENT_ID || !env.PAYPAL_CLIENT_SECRET) throw new Error("PayPal is not configured");
  const basic = Buffer.from(`${env.PAYPAL_CLIENT_ID}:${env.PAYPAL_CLIENT_SECRET}`).toString("base64");
  const res = await fetchWithTimeout(`${apiBase()}/v1/oauth2/token`, {
    method: "POST",
    headers: { authorization: `Basic ${basic}`, "content-type": "application/x-www-form-urlencoded" },
    body: "grant_type=client_credentials",
  });
  if (!res.ok) throw new Error(`paypal token ${res.status}`);
  const data = (await res.json()) as { access_token?: string; expires_in?: number };
  if (!data.access_token) throw new Error("paypal token missing");
  cachedToken = { value: data.access_token, expiresAt: Date.now() + (data.expires_in ?? 300) * 1000 };
  return cachedToken.value;
}

async function getOrder(orderId: string, headers: Record<string, string>): Promise<PaypalOrderBody> {
  const res = await fetchWithTimeout(`${apiBase()}/v2/checkout/orders/${encodeURIComponent(orderId)}`, { headers });
  if (!res.ok) throw new Error(`paypal order read ${res.status}`);
  return (await res.json()) as PaypalOrderBody;
}

/** Create a capture-intent order and return PayPal's approval link. */
export async function createProOrder(input: { accountId: string; origin: string }): Promise<PaypalOrderRef> {
  const token = await accessToken();
  const res = await fetchWithTimeout(`${apiBase()}/v2/checkout/orders`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({
      intent: "CAPTURE",
      purchase_units: [
        {
          custom_id: input.accountId,
          description: `Robo Deebo Pro — ${PRO_DAYS} days`,
          amount: { currency_code: "USD", value: PRO_PRICE_USD.toFixed(2) },
        },
      ],
      application_context: {
        brand_name: "Robo Deebo",
        user_action: "PAY_NOW",
        shipping_preference: "NO_SHIPPING",
        return_url: `${input.origin}/checkout/return`,
        cancel_url: `${input.origin}/pricing?canceled=1`,
      },
    }),
  });
  if (!res.ok) throw new Error(`paypal order ${res.status}`);
  const data = (await res.json()) as PaypalOrderBody;
  const approve = (data.links ?? []).find((l) => l.rel === "payer-action" || l.rel === "approve");
  if (!data.id || !approve?.href) throw new Error("paypal order missing approval link");
  return { id: data.id, approveUrl: approve.href };
}

function completedOrder(
  order: PaypalOrderBody,
  accountId: string,
): { ok: true; capturedAt: number } | { ok: false; reason: string } {
  if (order.status !== "COMPLETED") return { ok: false, reason: "not-completed" };
  const unit = order.purchase_units?.[0];
  // The order must belong to the account finishing checkout: a replayed order id
  // from someone else's payment can never grant this account access.
  if (!unit || unit.custom_id !== accountId) return { ok: false, reason: "wrong-account" };
  const capture = unit.payments?.captures?.[0];
  const amount = capture?.amount ?? unit.amount;
  if (!amount || amount.currency_code !== "USD" || amount.value !== PRO_PRICE_USD.toFixed(2)) {
    return { ok: false, reason: "wrong-amount" };
  }
  const at = capture?.create_time ? Date.parse(capture.create_time) : NaN;
  return { ok: true, capturedAt: Number.isFinite(at) ? at : Date.now() };
}

/**
 * Capture an approved order. Reading an already-captured order first keeps a
 * refresh of the return page from failing after the money moved.
 */
export async function captureProOrder(
  orderId: string,
  accountId: string,
): Promise<{ ok: true; capturedAt: number } | { ok: false; reason: string }> {
  const token = await accessToken();
  const auth = { authorization: `Bearer ${token}` };
  let order = await getOrder(orderId, auth);
  if (order.status === "COMPLETED") return completedOrder(order, accountId);
  if (order.status !== "APPROVED") return { ok: false, reason: "not-approved" };

  const res = await fetchWithTimeout(`${apiBase()}/v2/checkout/orders/${encodeURIComponent(orderId)}/capture`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: "{}",
  });
  if (res.status === 422) {
    // ORDER_ALREADY_CAPTURED: re-read and verify what actually happened.
    order = await getOrder(orderId, auth);
  } else if (!res.ok) {
    return { ok: false, reason: `capture-${res.status}` };
  } else {
    order = (await res.json()) as PaypalOrderBody;
  }
  return completedOrder(order, accountId);
}

/** Capture the order and record 30 days of Pro for the account. */
export async function completeProPurchase(input: { accountId: string; orderId: string }): Promise<PurchaseResult> {
  const captured = await captureProOrder(input.orderId, input.accountId);
  if (!captured.ok) return { ok: false, reason: captured.reason };

  const store = getStore();
  const latest = await store.entitlementForUser(input.accountId);
  if (latest?.paypalOrderId === input.orderId) return { ok: true, periodEnd: latest.periodEnd };

  // Buying again while Pro is active extends it instead of resetting the clock.
  const periodStart = Math.max(captured.capturedAt, latest?.periodEnd ?? 0);
  const row = await store.grantEntitlement({
    userId: input.accountId,
    plan: PRO_PLAN,
    paypalOrderId: input.orderId,
    status: "active",
    periodStart,
    periodEnd: periodStart + PRO_DAYS * DAY_MS,
    createdAt: Date.now(),
  });
  return { ok: true, periodEnd: row.periodEnd };
}
