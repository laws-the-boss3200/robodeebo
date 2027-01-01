// Official Sent.dm client wrapper. Server-only: the API key never reaches the
// browser and is read from SENT_DM_API_KEY at call time (never cached), so
// tests can stub env and a missing key simply means "not configured".

import "server-only";
import Sent from "@sentdm/sentdm";

type SentInstance = InstanceType<typeof Sent>;
export type SentSendParams = Parameters<SentInstance["messages"]["send"]>[0];
export type SentSendResponse = Awaited<ReturnType<SentInstance["messages"]["send"]>>;

export interface SentClientLike {
  messages: {
    send(params: SentSendParams, options?: { maxRetries?: number }): Promise<SentSendResponse>;
  };
}

/** Create the Sent.dm client with retries off: each billable send is attempted once. */
export function createSentClient(apiKey: string): SentClientLike {
  return new Sent({ apiKey, maxRetries: 0, timeout: 10_000 }) as unknown as SentClientLike;
}

/** First message id in a send response, or "" when the response has none. */
export function firstMessageId(res: SentSendResponse | null | undefined): string {
  const recipients = res?.data?.recipients;
  if (!Array.isArray(recipients)) return "";
  for (const recipient of recipients) {
    if (recipient && typeof recipient.message_id === "string" && recipient.message_id) return recipient.message_id;
  }
  return "";
}
