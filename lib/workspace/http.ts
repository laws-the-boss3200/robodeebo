import "server-only";
import type { NextRequest, NextResponse } from "next/server";
import { parseCookies } from "../auth/sessions";
import { ipOf } from "../http";
import { clientKey, resolveClientSalt } from "../security/traffic";
import { getEnv } from "../env";
import { authenticate, AUTH_COOKIES, type SessionContext } from "./auth";
import { getStore } from "./store";

const SESSION_MAX_AGE = 7 * 24 * 60 * 60;
const DEVICE_MAX_AGE = 400 * 24 * 60 * 60;

function secure(): boolean {
  return process.env.NODE_ENV === "production";
}

export function cookieValue(req: NextRequest, name: string): string | undefined {
  return parseCookies(req.headers.get("cookie"))[name];
}

/** Device id from the device cookie, or a fresh one for a new browser. */
export function deviceIdFrom(req: NextRequest): { id: string; isNew: boolean } {
  const existing = cookieValue(req, AUTH_COOKIES.device);
  if (existing && existing.length >= 8) return { id: existing.slice(0, 100), isNew: false };
  return { id: crypto.randomUUID(), isNew: true };
}

export async function ipKeyOf(req: NextRequest): Promise<string> {
  return clientKey(ipOf(req), await resolveClientSalt(getEnv().CLIENT_KEY_SALT));
}

export async function sessionFrom(req: NextRequest): Promise<SessionContext | null> {
  const token = cookieValue(req, AUTH_COOKIES.session);
  const device = cookieValue(req, AUTH_COOKIES.device);
  return authenticate({ store: getStore() }, token, device);
}

function cookie(name: string, value: string, maxAge: number): string {
  const attrs = [`${name}=${encodeURIComponent(value)}`, "Path=/", "HttpOnly", "SameSite=Lax", `Max-Age=${maxAge}`];
  if (secure()) attrs.push("Secure");
  return attrs.join("; ");
}

export function attachSession(res: NextResponse, token: string, deviceId: string): NextResponse {
  res.headers.append("set-cookie", cookie(AUTH_COOKIES.session, token, SESSION_MAX_AGE));
  res.headers.append("set-cookie", cookie(AUTH_COOKIES.device, deviceId, DEVICE_MAX_AGE));
  return res;
}

export function attachDevice(res: NextResponse, deviceId: string): NextResponse {
  res.headers.append("set-cookie", cookie(AUTH_COOKIES.device, deviceId, DEVICE_MAX_AGE));
  return res;
}

export function detachSession(res: NextResponse): NextResponse {
  // Only the session ends. The device cookie is the browser's identity for the
  // known-device check, so clearing it here would lock this browser out of its own
  // account: the next sign-in would look like an unrecognised device and be refused.
  res.headers.append("set-cookie", cookie(AUTH_COOKIES.session, "", 0));
  return res;
}

export function oauthCookie(res: NextResponse, value: string): NextResponse {
  res.headers.append("set-cookie", cookie("deebo_oauth", value, 600));
  return res;
}
