import "server-only";

/**
 * One transactional message: the new-device confirmation link.
 *
 * Transport is configuration, not code: Resend when RESEND_API_KEY is set, or a
 * generic JSON webhook when DEVICE_CONFIRM_WEBHOOK_URL is set. When neither is
 * configured the caller is told plainly (transport "none") rather than being
 * handed a silent success — the sign-in route then shows the link itself so a
 * first-time device is never locked out while mail is unconfigured.
 */

export interface SendResult {
  delivered: boolean;
  transport: "resend" | "webhook" | "none";
  error?: string;
}

const TIMEOUT_MS = 10_000;

function fromAddress(): string {
  return process.env.DEVICE_CONFIRM_FROM || "Robo Deebo <onboarding@resend.dev>";
}

function text(url: string, label: string): string {
  return [
    "Someone tried to sign in to Robo Deebo from a device this account has not used before.",
    "",
    `Device: ${label}`,
    "",
    "If that was you, confirm the device (the link works once and expires in 30 minutes):",
    url,
    "",
    "If it was not you, ignore this email and change your password. Nothing was opened on the new device.",
  ].join("\n");
}

function html(url: string, label: string): string {
  const safeUrl = url.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
  const safeLabel = label.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  return `<div style="font-family:Inter Tight,Arial,sans-serif;background:#0A0A0B;color:#EDE8E0;padding:32px;border-radius:10px">
  <p style="letter-spacing:.14em;font-size:12px;color:#C9A24B;margin:0 0 16px">ROBO DEEBO</p>
  <h1 style="font-size:20px;margin:0 0 12px">Confirm this device</h1>
  <p style="color:#A59F96;line-height:1.6;margin:0 0 8px">A sign-in was attempted from a device this account has not used before.</p>
  <p style="color:#A59F96;line-height:1.6;margin:0 0 20px">Device: ${safeLabel}</p>
  <p style="margin:0 0 20px"><a href="${safeUrl}" style="display:inline-block;background:#4A0E1C;color:#EDE8E0;text-decoration:none;padding:12px 20px;border-radius:8px;border:1px solid rgba(176,141,60,.45)">Confirm device</a></p>
  <p style="color:#A59F96;font-size:13px;line-height:1.6;margin:0">The link expires in 30 minutes. If this was not you, ignore this email and change your password.</p>
</div>`;
}

function verificationText(code: string, minutes: number): string {
  return [
    `Your Robo Deebo breach monitoring verification code is ${code}.`,
    "",
    `Enter it in the app within ${minutes} minutes to confirm you own this email address.`,
    "",
    "If you did not ask for this, ignore this email. Nothing was added.",
  ].join("\n");
}

function verificationHtml(code: string, minutes: number): string {
  const safe = code.replace(/[^0-9]/g, "");
  return `<div style="font-family:Inter Tight,Arial,sans-serif;background:#0A0A0B;color:#EDE8E0;padding:32px;border-radius:10px">
  <p style="letter-spacing:.14em;font-size:12px;color:#C9A24B;margin:0 0 16px">ROBO DEEBO</p>
  <h1 style="font-size:20px;margin:0 0 12px">Confirm this email for breach alerts</h1>
  <p style="font-size:32px;letter-spacing:.2em;margin:0 0 16px"><strong>${safe}</strong></p>
  <p style="color:#A59F96;line-height:1.6;margin:0">Enter this code in the app within ${minutes} minutes. If you did not ask for this, ignore this email.</p>
</div>`;
}

/** Send a 6-digit breach monitoring verification code. Same transport as device confirmation. */
export async function sendBreachVerificationCode(input: { to: string; code: string; minutes: number }): Promise<SendResult> {
  const key = process.env.RESEND_API_KEY;
  const webhook = process.env.DEVICE_CONFIRM_WEBHOOK_URL;
  const post = async (url: string, init: RequestInit): Promise<Response> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      return await fetch(url, { ...init, signal: controller.signal, cache: "no-store" });
    } finally {
      clearTimeout(timer);
    }
  };

  if (key) {
    try {
      const res = await post("https://api.resend.com/emails", {
        method: "POST",
        headers: { authorization: `Bearer ${key}`, "content-type": "application/json" },
        body: JSON.stringify({
          from: fromAddress(),
          to: [input.to],
          subject: "Your Robo Deebo verification code",
          text: verificationText(input.code, input.minutes),
          html: verificationHtml(input.code, input.minutes),
        }),
      });
      if (!res.ok) return { delivered: false, transport: "resend", error: `HTTP ${res.status}` };
      return { delivered: true, transport: "resend" };
    } catch (e) {
      return { delivered: false, transport: "resend", error: e instanceof Error ? e.message : String(e) };
    }
  }

  if (webhook) {
    try {
      const res = await post(webhook, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: "breach.verify", to: input.to, code: input.code, minutes: input.minutes, subject: "Your Robo Deebo verification code" }),
      });
      if (!res.ok) return { delivered: false, transport: "webhook", error: `HTTP ${res.status}` };
      return { delivered: true, transport: "webhook" };
    } catch (e) {
      return { delivered: false, transport: "webhook", error: e instanceof Error ? e.message : String(e) };
    }
  }

  console.warn("breach verification: no mail transport configured (RESEND_API_KEY or DEVICE_CONFIRM_WEBHOOK_URL)");
  return { delivered: false, transport: "none" };
}

export async function sendDeviceConfirmation(input: { to: string; url: string; label: string }): Promise<SendResult> {
  const key = process.env.RESEND_API_KEY;
  const webhook = process.env.DEVICE_CONFIRM_WEBHOOK_URL;

  const post = async (url: string, init: RequestInit): Promise<Response> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      return await fetch(url, { ...init, signal: controller.signal, cache: "no-store" });
    } finally {
      clearTimeout(timer);
    }
  };

  if (key) {
    try {
      const res = await post("https://api.resend.com/emails", {
        method: "POST",
        headers: { authorization: `Bearer ${key}`, "content-type": "application/json" },
        body: JSON.stringify({
          from: fromAddress(),
          to: [input.to],
          subject: "Confirm this device · Robo Deebo",
          text: text(input.url, input.label),
          html: html(input.url, input.label),
        }),
      });
      if (!res.ok) return { delivered: false, transport: "resend", error: `HTTP ${res.status}` };
      return { delivered: true, transport: "resend" };
    } catch (e) {
      return { delivered: false, transport: "resend", error: e instanceof Error ? e.message : String(e) };
    }
  }

  if (webhook) {
    try {
      const res = await post(webhook, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: "device.confirm", to: input.to, label: input.label, url: input.url, subject: "Confirm this device · Robo Deebo" }),
      });
      if (!res.ok) return { delivered: false, transport: "webhook", error: `HTTP ${res.status}` };
      return { delivered: true, transport: "webhook" };
    } catch (e) {
      return { delivered: false, transport: "webhook", error: e instanceof Error ? e.message : String(e) };
    }
  }

  console.warn("device confirmation: no mail transport configured (RESEND_API_KEY or DEVICE_CONFIRM_WEBHOOK_URL)");
  return { delivered: false, transport: "none" };
}
