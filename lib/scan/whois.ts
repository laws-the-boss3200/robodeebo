// WHOIS signals for the public link scanner. Uses RDAP over HTTPS (keyless):
// port 43 WHOIS is not reachable from a serverless function. The registry
// endpoint comes from the official IANA RDAP bootstrap. When RDAP cannot
// answer, the result is "unknown" and the scanner never treats it as clean.

export interface WhoisInfo {
  domain: string;
  /** Source that answered. "none" means no registration data was available. */
  source: "rdap" | "none";
  createdAt: string | null;
  ageDays: number | null;
  registrar: string | null;
  registrantRedacted: boolean | null;
  registrarCountry: string | null;
  transferAt: string | null;
  transferDaysAgo: number | null;
  detail: string;
}

export interface WhoisDeps {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  now?: number;
}

const BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
const BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;

interface BootstrapResponse {
  services?: string[][][];
}

let bootstrapCache: { at: number; services: string[][][] } | null = null;

export function __resetRdapBootstrapForTests(): void {
  bootstrapCache = null;
}

/** Pick the HTTPS RDAP base URL for a TLD from the IANA bootstrap file. */
export function rdapBaseFrom(bootstrap: BootstrapResponse, tld: string): string | null {
  const want = tld.toLowerCase();
  for (const service of bootstrap.services ?? []) {
    const [tlds, urls] = service;
    if (!Array.isArray(tlds) || !Array.isArray(urls)) continue;
    if (!tlds.some((t) => String(t).toLowerCase() === want)) continue;
    const chosen = urls.find((u) => /^https:\/\//i.test(u)) ?? urls[0];
    return chosen ? chosen.replace(/\/+$/, "") : null;
  }
  return null;
}

interface VcardEntry {
  0?: string;
  1?: unknown;
  2?: string;
  3?: unknown;
}

interface RdapEntity {
  roles?: string[];
  vcardArray?: [string, VcardEntry[]];
  entities?: RdapEntity[];
}

interface RdapResponse {
  events?: { eventAction?: string; eventDate?: string }[];
  entities?: RdapEntity[];
  status?: string[];
}

function fnOf(entity: RdapEntity): string | null {
  const vcard = entity.vcardArray?.[1];
  if (!Array.isArray(vcard)) return null;
  for (const entry of vcard) {
    if (entry[0] === "fn" && typeof entry[3] === "string") return entry[3];
  }
  return null;
}

/** Country code from a vCard "adr" entry (the 7th component is the country). */
function countryOf(entity: RdapEntity): string | null {
  const vcard = entity.vcardArray?.[1];
  if (!Array.isArray(vcard)) return null;
  for (const entry of vcard) {
    if (entry[0] === "adr" && Array.isArray(entry[3])) {
      const parts = entry[3] as unknown[];
      const country = parts[6];
      if (typeof country === "string" && country.trim()) return country.trim().toUpperCase();
    }
  }
  return null;
}

function allEntities(entities: RdapEntity[] | undefined): RdapEntity[] {
  const out: RdapEntity[] = [];
  const visit = (list: RdapEntity[] | undefined) => {
    for (const e of list ?? []) {
      out.push(e);
      visit(e.entities);
    }
  };
  visit(entities);
  return out;
}

function daysBetween(iso: string, now: number): number | null {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return null;
  return Math.max(0, Math.floor((now - t) / 86_400_000));
}

function unknown(domain: string, detail: string): WhoisInfo {
  return {
    domain,
    source: "none",
    createdAt: null,
    ageDays: null,
    registrar: null,
    registrantRedacted: null,
    registrarCountry: null,
    transferAt: null,
    transferDaysAgo: null,
    detail,
  };
}

async function bootstrapBase(fetchImpl: typeof fetch, tld: string, signal: AbortSignal, now: number): Promise<{ base: string | null; error: string | null }> {
  if (!bootstrapCache || now - bootstrapCache.at >= BOOTSTRAP_TTL_MS) {
    const res = await fetchImpl(BOOTSTRAP_URL, { headers: { accept: "application/json" }, signal });
    if (!res.ok) return { base: null, error: `RDAP bootstrap answered HTTP ${res.status}` };
    const body = (await res.json()) as BootstrapResponse;
    bootstrapCache = { at: now, services: Array.isArray(body.services) ? body.services : [] };
  }
  const base = rdapBaseFrom({ services: bootstrapCache.services }, tld);
  return { base, error: base ? null : `No RDAP service is listed for .${tld}` };
}

/** Look up one registrable domain through RDAP. Never throws. */
export async function lookupWhois(domain: string, deps: WhoisDeps = {}): Promise<WhoisInfo> {
  const clean = domain.trim().toLowerCase().replace(/\.$/, "");
  if (!clean || !/^[a-z0-9.-]+$/.test(clean)) return unknown(clean, "invalid domain");
  const fetchImpl = deps.fetchImpl ?? fetch;
  const timeoutMs = deps.timeoutMs ?? 2500;
  const now = deps.now ?? Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const tld = clean.split(".").pop() ?? "";
    const boot = await bootstrapBase(fetchImpl, tld, controller.signal, now);
    if (!boot.base) return unknown(clean, boot.error ?? "RDAP bootstrap unavailable");

    const res = await fetchImpl(`${boot.base}/domain/${encodeURIComponent(clean)}`, {
      headers: { accept: "application/rdap+json, application/json" },
      redirect: "follow",
      signal: controller.signal,
    });
    if (!res.ok) return unknown(clean, `RDAP answered HTTP ${res.status}`);
    const body = (await res.json()) as RdapResponse;
    const events = body.events ?? [];
    const reg = events.find((e) => /^registration$/i.test(e.eventAction ?? ""))?.eventDate ?? null;
    const transfer = events.find((e) => /^transfer$/i.test(e.eventAction ?? ""))?.eventDate ?? null;
    const entities = allEntities(body.entities);
    const registrarEntity = entities.find((e) => (e.roles ?? []).some((r) => /registrar/i.test(r)));
    const registrantEntity = entities.find((e) => (e.roles ?? []).some((r) => /registrant/i.test(r)));
    const registrar = registrarEntity ? fnOf(registrarEntity) : null;
    const country = registrantEntity ? countryOf(registrantEntity) : null;

    let redacted: boolean | null = null;
    if (!registrantEntity) redacted = true;
    else {
      const name = fnOf(registrantEntity) ?? "";
      redacted = /redacted|privacy|proxy|not disclosed|data protected|gdpr/i.test(name) || !name;
    }

    const ageDays = reg ? daysBetween(reg, now) : null;
    const transferDaysAgo = transfer ? daysBetween(transfer, now) : null;
    const detailParts: string[] = [];
    if (ageDays !== null) detailParts.push(`registered ${ageDays} day${ageDays === 1 ? "" : "s"} ago`);
    if (registrar) detailParts.push(`registrar ${registrar}`);
    if (country) detailParts.push(`registrant country ${country}`);
    if (redacted) detailParts.push("registrant details hidden");
    return {
      domain: clean,
      source: "rdap",
      createdAt: reg,
      ageDays,
      registrar,
      registrantRedacted: redacted,
      registrarCountry: country,
      transferAt: transfer,
      transferDaysAgo,
      detail: detailParts.join(", ") || "RDAP answered without registration details",
    };
  } catch (e) {
    return unknown(clean, `RDAP lookup failed: ${e instanceof Error ? e.message : String(e)}`);
  } finally {
    clearTimeout(timer);
  }
}
