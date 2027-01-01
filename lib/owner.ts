// Owner / admin identity for Robo Deebo.
//
// One account is the app owner and the only admin: 3twobuilder@gmail.com.
// The role is derived from the account email on the server (never stored in
// or accepted from a request body), and email comparison ignores case and
// surrounding spaces only. Owner alerts go to the owner address unless
// AGI_ALERT_EMAIL names another valid address.

export const OWNER_EMAIL = "3twobuilder@gmail.com";
export const ADMIN_ROLE = "admin" as const;

export type AccountRole = "admin" | "user";

const EMAIL = /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i;

/** Trim and lowercase an email address. Non-strings become an empty string. */
export function normalizeEmail(value: unknown): string {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

/** True only for the owner address. Lookalikes and plus-addresses are not the owner. */
export function isOwnerEmail(value: unknown): boolean {
  return normalizeEmail(value) === OWNER_EMAIL;
}

/** "admin" for the owner address, "user" for every other account. */
export function roleForEmail(value: unknown): AccountRole {
  return isOwnerEmail(value) ? ADMIN_ROLE : "user";
}

/** Add the server-derived role to an account object for API responses. */
export function withRole<T extends { email: string }>(account: T): T & { role: AccountRole; admin: boolean } {
  const role = roleForEmail(account.email);
  return { ...account, role, admin: role === ADMIN_ROLE };
}

export interface OwnerEnv {
  AGI_ALERT_EMAIL?: string;
  HIBP_API_KEY?: string;
  VIRUSTOTAL_API_KEY?: string;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  CRON_SECRET?: string;
  RESEND_API_KEY?: string;
  DEVICE_CONFIRM_WEBHOOK_URL?: string;
  [key: string]: string | undefined;
}

/** Address that receives owner alerts: the owner email, or a valid AGI_ALERT_EMAIL override. */
export function ownerAlertEmail(env: OwnerEnv = process.env): string {
  const override = normalizeEmail(env.AGI_ALERT_EMAIL);
  return EMAIL.test(override) ? override : OWNER_EMAIL;
}

export interface OwnerAlert {
  id: string;
  severity: "warn" | "danger";
  message: string;
}

/** Real configuration gaps that need the owner to add a key or setting. Empty when all are set. */
export function ownerAlerts(env: OwnerEnv = process.env): OwnerAlert[] {
  const has = (key: string) => Boolean((env[key] ?? "").trim());
  const alerts: OwnerAlert[] = [];
  if (!has("HIBP_API_KEY")) {
    alerts.push({ id: "hibp", severity: "warn", message: "Breach monitoring needs HIBP_API_KEY. Breach checks show as not configured until then." });
  }
  if (!has("VIRUSTOTAL_API_KEY")) {
    alerts.push({ id: "virustotal", severity: "warn", message: "File hash scanning needs VIRUSTOTAL_API_KEY. File checks show as not configured until then." });
  }
  if (!has("VAPID_PUBLIC_KEY") || !has("VAPID_PRIVATE_KEY")) {
    alerts.push({ id: "push", severity: "warn", message: "Phone push alerts need VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY." });
  }
  if (!has("CRON_SECRET")) {
    alerts.push({ id: "cron", severity: "danger", message: "The daily breach cron cannot send push alerts until CRON_SECRET is set on Vercel and Convex." });
  }
  if (!has("RESEND_API_KEY") && !has("DEVICE_CONFIRM_WEBHOOK_URL")) {
    alerts.push({ id: "mail", severity: "warn", message: "Email verification codes need RESEND_API_KEY or DEVICE_CONFIRM_WEBHOOK_URL." });
  }
  if (!has("SENT_DM_API_KEY") || !has("SENT_DM_TEMPLATE_BREACH") || !has("SENT_DM_TEMPLATE_THREAT") || !has("SENT_DM_TEMPLATE_VERIFY") || !has("SENT_DM_WEBHOOK_SECRET")) {
    alerts.push({ id: "sms", severity: "warn", message: "Text alerts coming soon: add SENT_DM_API_KEY, SENT_DM_TEMPLATE_BREACH, SENT_DM_TEMPLATE_THREAT, SENT_DM_TEMPLATE_VERIFY and SENT_DM_WEBHOOK_SECRET." });
  }
  return alerts;
}
