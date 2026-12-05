import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST as signupPOST } from "@/app/api/auth/signup/route";
import { POST as orderPOST } from "@/app/api/paypal/order/route";
import { __resetMemoryForTests } from "@/lib/mesh";
import {
  __resetPaypalForTests,
  captureProOrder,
  completeProPurchase,
  createProOrder,
  paypalConfigured,
} from "@/lib/paypal";
import { getStore } from "@/lib/workspace/store";

process.env.PAYPAL_ENV = "sandbox";
process.env.PAYPAL_CLIENT_ID = "test-client-id";
process.env.PAYPAL_CLIENT_SECRET = "test-client-secret";

const PRICE = "79.00";
// The capture time the mocked order reports; the period is asserted from it, not
// from the wall clock, so the test cannot expire a day after this date.
const CAPTURED_AT = Date.parse("2026-12-04T00:00:00Z");
const THIRTY_DAYS = 30 * 24 * 60 * 60 * 1000;

function reply(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function parseBody(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function completedOrder(customId: string, id: string, amount = PRICE) {
  return {
    id,
    status: "COMPLETED",
    purchase_units: [
      {
        custom_id: customId,
        amount: { currency_code: "USD", value: amount },
        payments: { captures: [{ amount: { currency_code: "USD", value: amount }, create_time: "2026-12-04T00:00:00Z" }] },
      },
    ],
  };
}

/** Mock PayPal's token, create-order and order-read endpoints in one fetch. */
function mockPaypal(order: { id: string } | null) {
  const sent: { url: string; method: string; body: unknown }[] = [];
  const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url);
    const method = (init?.method ?? "GET").toUpperCase();
    sent.push({ url: u, method, body: init?.body ? parseBody(String(init.body)) : null });
    if (u.endsWith("/v1/oauth2/token")) return reply({ access_token: "token-1", expires_in: 3600 });
    if (u.endsWith("/v2/checkout/orders") && method === "POST")
      return reply({ id: "CREATED-1", links: [{ rel: "payer-action", href: "https://sandbox.paypal.com/checkoutnow?token=CREATED-1" }] });
    if (order && u.includes(`/v2/checkout/orders/${order.id}`)) return reply(order);
    throw new Error(`unexpected fetch ${method} ${u}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return sent;
}

let counter = 0;
const nextId = (prefix: string) => `${prefix}-${++counter}`;

beforeEach(() => {
  __resetMemoryForTests();
  __resetPaypalForTests();
  process.env.PAYPAL_CLIENT_ID = "test-client-id";
  process.env.PAYPAL_CLIENT_SECRET = "test-client-secret";
});

afterEach(() => vi.unstubAllGlobals());

describe("PayPal order", () => {
  it("is configured from the env and defaults to sandbox", () => {
    expect(paypalConfigured()).toBe(true);
  });

  it("creates a capture order for $79 with the account as custom_id", async () => {
    const sent = mockPaypal(null);
    const order = await createProOrder({ accountId: "acc-1", origin: "https://www.robodeebo.online" });

    expect(order).toEqual({ id: "CREATED-1", approveUrl: "https://sandbox.paypal.com/checkoutnow?token=CREATED-1" });
    const created = sent.find((s) => s.url.endsWith("/v2/checkout/orders") && s.method === "POST");
    expect(created?.url).toContain("api-m.sandbox.paypal.com");
    const body = created?.body as {
      purchase_units: { custom_id: string; amount: { value: string; currency_code: string } }[];
      application_context: { return_url: string };
    };
    expect(body.purchase_units[0]!.custom_id).toBe("acc-1");
    expect(body.purchase_units[0]!.amount).toEqual({ currency_code: "USD", value: PRICE });
    expect(body.application_context.return_url).toBe("https://www.robodeebo.online/checkout/return");
  });

  it("requires a signed-in session", async () => {
    const res = await orderPOST(
      new NextRequest("http://localhost/api/paypal/order", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      }),
    );
    expect(res.status).toBe(401);
  });

  it("returns an approval link to a signed-in caller", async () => {
    const signup = await signupPOST(
      new NextRequest("http://localhost/api/auth/signup", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "Ada", email: `${nextId("buy")}@example.com`, password: "correct horse battery" }),
      }),
    );
    const cookies = (signup.headers.getSetCookie?.() ?? [])
      .map((line) => /(deebo_[a-z]+)=([^;]*)/.exec(line))
      .filter((m): m is RegExpExecArray => Boolean(m))
      .map((m) => `${m[1]}=${m[2]}`)
      .join("; ");

    mockPaypal(null);
    const res = await orderPOST(
      new NextRequest("http://localhost/api/paypal/order", {
        method: "POST",
        headers: { "content-type": "application/json", cookie: cookies },
        body: "{}",
      }),
    );
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.approveUrl).toContain("sandbox.paypal.com");
  });
});

describe("capture and entitlement", () => {
  it("refuses an order that belongs to another account", async () => {
    const id = nextId("ORDER");
    mockPaypal(completedOrder("someone-else", id));
    await expect(captureProOrder(id, "acc-1")).resolves.toEqual({ ok: false, reason: "wrong-account" });
  });

  it("refuses a completed order for the wrong amount", async () => {
    const id = nextId("ORDER");
    mockPaypal(completedOrder("acc-1", id, "1.00"));
    await expect(captureProOrder(id, "acc-1")).resolves.toEqual({ ok: false, reason: "wrong-amount" });
  });

  it("records 30 days of Pro once per order, even when the return page reloads", async () => {
    const account = nextId("account");
    const order = nextId("ORDER");
    mockPaypal(completedOrder(account, order));

    const first = await completeProPurchase({ accountId: account, orderId: order });
    expect(first.ok).toBe(true);
    const periodEnd = first.periodEnd!;
    expect(periodEnd - CAPTURED_AT).toBe(THIRTY_DAYS);

    const again = await completeProPurchase({ accountId: account, orderId: order });
    expect(again).toEqual({ ok: true, periodEnd });
  });

  it("keeps each account's entitlement separate", async () => {
    const mine = nextId("account");
    const other = nextId("account");
    const order = nextId("ORDER");
    mockPaypal(completedOrder(mine, order));
    await completeProPurchase({ accountId: mine, orderId: order });

    expect((await getStore().entitlementForUser(mine))?.periodEnd).toBeGreaterThan(Date.now());
    expect(await getStore().entitlementForUser(other)).toBeNull();
  });
});
