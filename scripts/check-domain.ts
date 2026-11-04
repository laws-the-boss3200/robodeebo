// Checks that www.robodeebo.online is registered and pointed at Vercel.
//   npm run check:domain            (exit 0 = ready to set CANONICAL_REDIRECT=on)
import { APEX_HOST, CANONICAL_HOST } from "../lib/site";

const VERCEL_A = ["216.198.79.1", "64.29.17.1", "76.76.21.21"];
const isVercelCname = (v: string) => /vercel-dns(-\d+)?\.com\.?$/.test(v);

const RESOLVERS = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"];

async function doh(name: string, type: string): Promise<{ status: number; answers: string[] }> {
  for (const base of RESOLVERS) {
    try {
      const r = await fetch(`${base}?name=${name}&type=${type}`, { headers: { accept: "application/dns-json" } });
      const d = (await r.json()) as { Status: number; Answer?: { data: string; type: number }[] };
      return { status: d.Status, answers: (d.Answer ?? []).map((a) => a.data) };
    } catch { /* try next resolver */ }
  }
  return { status: -1, answers: [] };
}

(async () => {
  // The canonical site lives on www; the apex is registered and redirected to it.
  const host = CANONICAL_HOST;
  const apex = APEX_HOST;
  const tld = apex.split(".").pop();
  let ok = true;
  let registered = true;

  if (tld === "space") {
    const r = await fetch(`https://rdap.radix.host/rdap/domain/${apex}`);
    if (r.status === 404) { console.log(`FAIL  registry: ${apex} is NOT registered (registry says available)`); ok = false; registered = false; }
    else {
      const d = (await r.json()) as { status?: string[]; nameservers?: { ldhName: string }[]; events?: { eventAction: string; eventDate: string }[] };
      const hold = (d.status ?? []).filter((s) => /hold/i.test(s));
      console.log(`${hold.length ? "FAIL" : "PASS"}  registry: registered ${d.events?.find((e) => e.eventAction === "registration")?.eventDate?.slice(0, 10) ?? ""} status=[${(d.status ?? []).join(", ")}] ns=[${(d.nameservers ?? []).map((n) => n.ldhName).join(", ")}]`);
      if (hold.length) { console.log("      Domain is on hold - usually the registrant email verification is still pending."); ok = false; }
    }
  }

  for (const name of [host, apex]) {
    const a = await doh(name, "A");
    const c = await doh(name, "CNAME");
    const pointed = a.answers.some((x) => VERCEL_A.includes(x)) || c.answers.some(isVercelCname);
    if (name === host && !pointed) ok = false;
    console.log(`${pointed ? "PASS" : name === host ? "FAIL" : "WARN"}  dns ${name}: A=[${a.answers.join(", ")}] CNAME=[${c.answers.join(", ")}]${a.status === 3 ? " (NXDOMAIN)" : ""}`);
  }

  if (ok) {
    const r = await fetch(`https://${host}/api/health`).catch(() => null);
    const live = r?.ok && (r.headers.get("content-type") ?? "").includes("json");
    console.log(`${live ? "PASS" : "FAIL"}  https://${host}/api/health ${r ? r.status : "unreachable"}`);
    ok = !!live;
  }

  console.log(ok
    ? `\n${host} is live on Vercel. Set CANONICAL_REDIRECT=on in Vercel (Production) to send robodeebo.vercel.app traffic to it.`
    : !registered
    ? `\nNot ready. The registry has no record of ${apex}. Finish the purchase (check the registrar order and verify the registrant email), then re-run this check.`
    : `\nNot ready. Point ${host} at Vercel: A @ -> 216.198.79.1 and CNAME www -> 727f19c5c6421d49.vercel-dns-017.com (or use Vercel nameservers), and add both domains in Vercel -> Project -> Settings -> Domains.`);
  process.exit(ok ? 0 : 1);
})();
