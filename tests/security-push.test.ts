import { describe, expect, it, vi } from "vitest";
import type webpush from "web-push";
import {
  blockedPushPayload,
  breachPushPayload,
  buildPushPayload,
  gmailPushPayload,
  notificationOptions,
  readPushPayload,
  testPushPayload,
} from "@/lib/security/push-payload";
import { pushConfigFromEnv, pushConfigured, sendPushToUser } from "@/lib/security/push";
import { createMemoryStore } from "@/lib/workspace/store";

describe("push payloads", () => {
  it("builds a new-breach alert without any email address", () => {
    const payload = breachPushPayload({ breaches: [{ name: "Adobe", date: "2013-10-04" }, { name: "Dropbox", date: "2012-07-01" }] });
    expect(payload.kind).toBe("breach");
    expect(payload.title).toBe("2 new breaches found");
    expect(payload.body).toContain("Adobe");
    expect(payload.body).toContain("Dropbox");
    expect(payload.body).toMatch(/Change that password/);
    expect(payload.url).toBe("/security/breach");
    expect(JSON.stringify(payload)).not.toContain("@");
  });

  it("builds Gmail, blocked-site and test alerts", () => {
    const mail = gmailPushPayload({ count: 2, senderDomain: "paypa1-secure.example" });
    expect(mail.kind).toBe("gmail");
    expect(mail.title).toBe("2 dangerous emails held");
    expect(mail.body).toContain("paypa1-secure.example");
    expect(mail.url).toBe("/dashboard");

    const mailOne = gmailPushPayload({ count: 1 });
    expect(mailOne.title).toBe("Dangerous email held");
    expect(mailOne.body).toMatch(/held/);

    const blocked = blockedPushPayload({ hosts: ["evil.example", "bad host!", "phish.example"] });
    expect(blocked.kind).toBe("blocked");
    expect(blocked.title).toBe("2 dangerous sites blocked");
    expect(blocked.body).toContain("evil.example");
    expect(blocked.url).toBe("/security");

    const test = testPushPayload();
    expect(test.kind).toBe("test");
    expect(test.url).toBe("/security/install");
  });

  it("clips long text and keeps only safe in-app links", () => {
    const payload = buildPushPayload({
      title: "T".repeat(200),
      body: "B".repeat(500),
      url: "https://evil.example/phish",
      tag: "x".repeat(100),
      kind: "breach",
    });
    expect(payload.title).toHaveLength(80);
    expect(payload.body).toHaveLength(200);
    expect(payload.tag).toHaveLength(64);
    expect(payload.url).toBe("/security");
    expect(buildPushPayload({ title: "Hi", body: "There", url: "//evil.example", kind: "test" }).url).toBe("/security");
    expect(buildPushPayload({ title: "", body: "", kind: "weird" as never }).kind).toBe("test");
  });

  it("normalizes a notification body from the push service", () => {
    const parsed = readPushPayload(JSON.stringify({ title: "New breach found", body: "Adobe", url: "/security/breach", tag: "breach", kind: "breach" }));
    expect(parsed).toMatchObject({ title: "New breach found", body: "Adobe", url: "/security/breach", kind: "breach" });
    expect(readPushPayload("plain string").title).toBe("Robo Deebo");
    expect(readPushPayload(null).kind).toBe("test");
    const options = notificationOptions(parsed);
    expect(options.data.url).toBe("/security/breach");
    expect(options.icon).toBe("/icons/icon-192.png");
    expect(options.tag).toBe("breach");
  });
});

describe("VAPID configuration and sending", () => {
  it("reads keys only from env and reports not configured without them", () => {
    expect(pushConfigured({})).toBe(false);
    expect(pushConfigured({ VAPID_PUBLIC_KEY: "pub" })).toBe(false);
    expect(pushConfigFromEnv({ VAPID_PUBLIC_KEY: "pub", VAPID_PRIVATE_KEY: "priv" })).toEqual({
      publicKey: "pub",
      privateKey: "priv",
      subject: "mailto:hello@robodeebo.online",
    });
    expect(pushConfigFromEnv({ VAPID_PUBLIC_KEY: "pub", VAPID_PRIVATE_KEY: "priv", VAPID_SUBJECT: "mailto:me@example.com" })?.subject).toBe("mailto:me@example.com");
  });

  it("sends to stored subscriptions, removes gone ones and reports counts", async () => {
    const store = createMemoryStore();
    await store.savePushSubscription({ endpoint: "https://push.example/one", p256dh: "k".repeat(40), auth: "a".repeat(20), userId: "u1", createdAt: 1 });
    await store.savePushSubscription({ endpoint: "https://push.example/two", p256dh: "k".repeat(40), auth: "a".repeat(20), userId: "u1", createdAt: 2 });

    const calls: { endpoint: string; body: string }[] = [];
    const fakeWebpush = {
      setVapidDetails: vi.fn(),
      sendNotification: vi.fn(async (subscription: { endpoint: string }, body: string) => {
        calls.push({ endpoint: subscription.endpoint, body });
        if (subscription.endpoint.endsWith("/two")) {
          const err = new Error("gone") as Error & { statusCode: number };
          err.statusCode = 410;
          throw err;
        }
      }),
    };
    const config = { publicKey: "pub", privateKey: "priv", subject: "mailto:hello@robodeebo.online" };
    const result = await sendPushToUser({
      store,
      userId: "u1",
      payload: blockedPushPayload({ hosts: ["evil.example"] }),
      config,
      webpushImpl: fakeWebpush as unknown as typeof webpush,
    });
    expect(result).toEqual({ configured: true, sent: 1, removed: 1, failed: 0 });
    expect(fakeWebpush.setVapidDetails).toHaveBeenCalledWith("mailto:hello@robodeebo.online", "pub", "priv");
    expect(JSON.parse(calls[0]!.body)).toMatchObject({ title: "Dangerous site blocked", body: "evil.example was blocked by Robo Deebo. You did not open it.", url: "/security" });
    expect(await store.pushSubscriptionsForUser("u1")).toHaveLength(1);
    expect((await store.pushSubscriptionsForUser("u1"))[0]!.endpoint).toBe("https://push.example/one");
  });

  it("does nothing when push is not configured", async () => {
    const store = createMemoryStore();
    const fakeWebpush = { setVapidDetails: vi.fn(), sendNotification: vi.fn() };
    const result = await sendPushToUser({
      store,
      userId: "u1",
      payload: testPushPayload(),
      config: null,
      webpushImpl: fakeWebpush as unknown as typeof webpush,
    });
    expect(result).toEqual({ configured: false, sent: 0, removed: 0, failed: 0 });
    expect(fakeWebpush.sendNotification).not.toHaveBeenCalled();
  });
});
