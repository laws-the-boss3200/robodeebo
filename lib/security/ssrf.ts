// SSRF guard for the website security check. Public hostnames only: private,
// loopback, link-local, carrier-grade NAT and cloud metadata addresses are
// blocked before any request, again after every DNS resolution and on every
// redirect. Pure checks are exported so they can be unit-tested exhaustively.

import { promises as dns } from "node:dns";

const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa", ".localdomain", ".lan", ".corp", ".home", ".invalid", ".intranet"];

export function normalizeHost(raw: string): string {
  return String(raw ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

function parseIpv4(host: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts;
}

function isBlockedIpv4(parts: number[]): boolean {
  const [a, b, c] = parts as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8 "this network"
  if (a === 10) return true; // private
  if (a === 100 && b >= 64 && b <= 127) return true; // carrier-grade NAT (includes 100.100.100.200 metadata)
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local + cloud metadata 169.254.169.254
  if (a === 172 && b >= 16 && b <= 31) return true; // private
  if (a === 192 && b === 0 && c === 0) return true; // IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 192 && b === 168) return true; // private
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

function ipv4FromNumber(value: number): number[] {
  return [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255];
}

function parseIpv6Groups(host: string): number[] | null {
  if (!host.includes(":")) return null;
  if (host.includes("%")) return null; // zone ids only apply to link-local addresses
  let input = host;
  // Embedded dotted IPv4 tail (e.g. ::ffff:127.0.0.1)
  const v4Tail = /^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(input);
  if (v4Tail) {
    const v4 = parseIpv4(v4Tail[2]!);
    if (!v4) return null;
    const hi = ((v4[0]! << 8) | v4[1]!) >>> 0;
    const lo = ((v4[2]! << 8) | v4[3]!) >>> 0;
    input = `${v4Tail[1]}${hi.toString(16)}:${lo.toString(16)}`;
  }
  const halves = input.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string): number[] | null => {
    if (!part) return [];
    const pieces = part.split(":");
    const out: number[] = [];
    for (const piece of pieces) {
      if (!/^[0-9a-f]{1,4}$/i.test(piece)) return null;
      out.push(parseInt(piece, 16));
    }
    return out;
  };
  const head = parse(halves[0] ?? "");
  const tail = halves.length === 2 ? parse(halves[1] ?? "") : [];
  if (!head || !tail) return null;
  if (halves.length === 1) {
    if (head.length !== 8) return null;
    return head;
  }
  const missing = 8 - head.length - tail.length;
  if (missing < 1) return null;
  return [...head, ...Array.from({ length: missing }, () => 0), ...tail];
}

function isBlockedIpv6(host: string): boolean {
  const groups = parseIpv6Groups(host);
  if (!groups || groups.length !== 8) return true; // unparseable IPv6: refuse
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [number, number, number, number, number, number, number, number];
  const allZeroBeforeTail = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;
  // :: and ::1 (unspecified / loopback)
  if (allZeroBeforeTail && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) return true;
  // IPv4-mapped ::ffff:a.b.c.d and IPv4-compatible ::a.b.c.d
  if (allZeroBeforeTail && g5 === 0xffff) {
    const v4 = ipv4FromNumber(((g6 << 16) | g7) >>> 0);
    return isBlockedIpv4(v4);
  }
  if (allZeroBeforeTail && g5 === 0 && (g6 !== 0 || g7 > 1)) {
    const v4 = ipv4FromNumber(((g6 << 16) | g7) >>> 0);
    return isBlockedIpv4(v4);
  }
  // NAT64 64:ff9b::/96 can embed an IPv4 address: refuse the whole prefix.
  if (g0 === 0x64 && g1 === 0xff9b) return true;
  // Unique local fc00::/7
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10 and deprecated site-local fec0::/10
  if ((g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0) return true;
  // Multicast ff00::/8
  if ((g0 & 0xff00) === 0xff00) return true;
  // Documentation 2001:db8::/32, 6to4 2002::/16, Teredo 2001::/32
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  if (g0 === 0x2002) return true;
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  return false;
}

/** True for any IP literal that must never be fetched. Unparseable IPv6 is blocked. */
export function isBlockedIp(raw: string): boolean {
  const host = normalizeHost(raw);
  if (!host) return true;
  const v4 = parseIpv4(host);
  if (v4) return isBlockedIpv4(v4);
  if (host.includes(":")) return isBlockedIpv6(host);
  return true;
}

/**
 * Hostname check before DNS: syntax, blocked names and IP literals. A public
 * domain that resolves to a private address is caught later by resolvePublicHost.
 */
export function isPublicHostname(raw: string): boolean {
  const host = normalizeHost(raw);
  if (!host || host.length > 253) return false;
  if (host === "localhost" || host.endsWith(".localhost")) return false;
  if (BLOCKED_SUFFIXES.some((suffix) => host.endsWith(suffix))) return false;
  if (host.includes("@") || /[\s/\\?#]/.test(host)) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
    const v4 = parseIpv4(host);
    if (v4) return !isBlockedIpv4(v4);
    const groups = parseIpv6Groups(host);
    if (!groups) return false;
    return !isBlockedIpv6(host);
  }
  if (!host.includes(".")) return false;
  const labels = host.split(".");
  if (labels.some((label) => !label || label.length > 63 || !/^[a-z0-9-]+$/i.test(label) || label.startsWith("-") || label.endsWith("-"))) return false;
  const tld = labels[labels.length - 1]!;
  if (!/^[a-z]{2,}$/i.test(tld) && !/^xn--[a-z0-9-]{2,}$/i.test(tld)) return false;
  return true;
}

export type DnsLookup = (host: string) => Promise<{ address: string; family?: number }[]>;

async function defaultLookup(host: string): Promise<{ address: string; family?: number }[]> {
  return dns.lookup(host, { all: true, verbatim: true });
}

export type PublicResolution = { ok: true; host: string; addresses: string[] } | { ok: false; error: string };

/**
 * Resolve a hostname and require every returned address to be public. Any
 * private answer (including a mixed answer) refuses the whole host.
 */
export async function resolvePublicHost(rawHost: string, lookup: DnsLookup = defaultLookup): Promise<PublicResolution> {
  const host = normalizeHost(rawHost);
  if (!isPublicHostname(host)) return { ok: false, error: "Only public hostnames can be checked. Private, local and metadata addresses are blocked." };

  const literalV4 = parseIpv4(host);
  if (literalV4) {
    if (isBlockedIpv4(literalV4)) return { ok: false, error: "Only public hostnames can be checked. Private, local and metadata addresses are blocked." };
    return { ok: true, host, addresses: [host] };
  }
  if (host.includes(":")) {
    if (isBlockedIpv6(host)) return { ok: false, error: "Only public hostnames can be checked. Private, local and metadata addresses are blocked." };
    return { ok: true, host, addresses: [`[${host}]`] };
  }

  let yielded: { address: string; family?: number }[];
  try {
    yielded = await lookup(host);
  } catch {
    return { ok: false, error: "That domain name did not resolve to any address." };
  }
  const addresses = (yielded ?? []).map((r) => normalizeHost(r.address)).filter(Boolean);
  if (addresses.length === 0) return { ok: false, error: "That domain name did not resolve to any address." };
  if (addresses.some((address) => isBlockedIp(address))) {
    return { ok: false, error: "That domain resolves to a private, local or metadata address, so it cannot be checked." };
  }
  return { ok: true, host, addresses };
}
