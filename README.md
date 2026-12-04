# Robo Deebo

Robo Deebo's unified mesh in one repository. It includes the front door, a live security dashboard, a threat detection pipeline and the orchestrator API, all running on Next.js, Tailwind and Convex and deployed on Vercel.

- Front door: https://www.robodeebo.online
- Security dashboard: https://www.robodeebo.online/dashboard
- Ecosystem status: https://www.robodeebo.online/ecosystem
- API health: https://www.robodeebo.online/api/health
- Vercel origin (fallback): https://robodeebo.vercel.app

## Domain: www.robodeebo.online

`www.robodeebo.online` is the canonical domain. Canonical/OG tags, Next.js `metadataBase`, the monitored front door on `/api/status`, invite records and smoke-test defaults all use it (`lib/site.ts`).

- The apex `robodeebo.online` 308-redirects to `www`; `www` itself is never redirected, so the app cannot bounce requests back and forth with Vercel's own apex -> www domain redirect.
- Vercel -> Project -> Settings -> Domains must have `robodeebo.online` set to redirect to `www.robodeebo.online` (or neither host redirecting, in which case the app sends the apex to www).
- `robodeebo.vercel.app` redirects to `www.robodeebo.online` only when `CANONICAL_REDIRECT=on` in Vercel Production. That keeps the site reachable until the domain resolves. Previews are never redirected.
- The Google OAuth redirect URI is `https://www.robodeebo.online/api/mail/callback` and must be registered byte-for-byte on the OAuth client.
- `npm run check:domain` checks the registry, DNS and HTTPS, and tells you when it's safe to set `CANONICAL_REDIRECT=on`.

Go-live steps:
1. Make sure the registration completed. The registry must list the domain, and new registrations are often on hold until the registrant email is verified.
2. Vercel → Project `robodeebo` → Settings → Domains: add `robodeebo.online` (primary) and `www.robodeebo.online`.
3. At GoDaddy (the registrar), either use Vercel's nameservers or remove the Wix records and set `A @ 216.198.79.1` and `CNAME www 727f19c5c6421d49.vercel-dns-017.com` (values from Vercel → Domains).
4. Run `npm run check:domain`. When it passes, set `CANONICAL_REDIRECT=on` and redeploy.

## Architecture

```text
               ┌──────────────────────── Vercel ────────────────────────┐
request ──────▶│ middleware.ts (edge)                                   │
               │  • token-bucket rate limit (120 burst, 2/s per IP)     │
               │  • inspect path + query + headers  ──block──▶ 403      │
               │  • CSP / HSTS / XFO / nosniff on every response        │
               │            │ flagged/blocked events (waitUntil)        │
               │            ▼                                           │
               │ app/api/*  route handlers                              │
               │  • 64 KB body cap, zod validation                      │
               │  • guardBody(): inspect body via mesh  ──block──▶ 403  │
               │ app/dashboard  React + Tailwind (live via Convex ws)   │
               └────────────┬───────────────────────────────────────────┘
                            │ ConvexHttpClient (MESH_SHARED_SECRET)
               ┌────────────▼──────────── Convex ───────────────────────┐
               │ inspections.ingest   rate limit → engine → traffic     │
               │                      anomaly → persist                 │
               │ http.ts POST /inspect  (other mesh sites, edge events) │
               │ inspections.securityState  reactive posture query      │
               │ audits.record          CI/build benchmark results      │
               │ crons: hourly prune (7-day retention)                  │
               └────────────────────────────────────────────────────────┘
```

`lib/security/` is shared by the Next.js edge runtime, the Node route handlers, Convex functions and the tests. It is pure TypeScript with no platform APIs.

| Module | Purpose |
| --- | --- |
| `rules.ts` | 28 signatures: SQLi, XSS, path traversal, command injection, SSRF, prototype pollution, SSTI, NoSQL, LDAP, XXE, Log4Shell |
| `engine.ts` | Multi-layer decoding (URL, HTML entities, unicode escapes, SQL comment splitting), JSON flattening including keys, structural limits, entropy and null-byte checks, scanner user-agent detection, scoring that weighs repeated hits less, and an allow/flag/block verdict |
| `traffic.ts` | Token-bucket rate limiter plus per-client anomaly detection (bursts, path enumeration, hostile-payload ratio, error ratio). Client IPs are stored only as salted SHA-256 hashes |
| `state.ts` | Rolls inspections up into the dashboard posture: `secure`, `elevated`, `under_attack` or `unverified` |
| `headers.ts` | Security response headers |

The verdict rules: any critical finding blocks, a score of 70 or more blocks, and a score of 25 or more flags. In `SECURITY_MODE=enforce` (the default), blocked requests get a 403. Hostile traffic signals escalate a flagged request to a block.

## Security verification gates

Every gate runs in GitHub Actions on each push and PR, and again inside every Vercel build (`scripts/vercel-build.ts`). A failing gate fails the build, so Vercel never promotes it.

1. `npm run typecheck`
2. `npm test` runs 127 Vitest tests: the engine corpus, calibration, rate limiter, traffic anomalies, API routes, middleware and env validation
3. `npm run bench:security` runs the release benchmark. It writes `reports/security-benchmark.json` and records the result on the dashboard:
   - detection rate of at least 95% on the 48-sample attack corpus
   - false-positive rate of at most 2% on the 41-sample benign corpus
   - inspection p95 latency of at most 2 ms
   - the rate limiter enforces its burst cap
   - code-audit rubric (`scripts/code-audit.ts`): no hardcoded secrets; no `eval`, `new Function` or `dangerouslySetInnerHTML`; every mutating route has a body cap; every body-reading route inspects its payload; middleware applies the limiter and headers; every public Convex mutation requires the mesh secret; env files are git-ignored
4. `npm audit --omit=dev --audit-level=high` (CI)
5. A production env gate: production builds fail unless `SECURITY_MODE=enforce`. `CLIENT_KEY_SALT` is optional: when it is unset the runtime derives a deployment-unique salt from `MESH_SHARED_SECRET`, and the build prints a warning instead of failing
6. A post-deploy live smoke test (`.github/workflows/post-deploy.yml`). On every successful Vercel deployment it attacks the live URL and checks headers, edge blocking, body inspection, benign pass-through and the state feed

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health`, `/api/health` | Liveness, engine version, active backend |
| POST | `/api/inspect` | Inspect a payload `{ method, path, query, headers, body }` and get back the verdict and findings |
| GET | `/api/security/state` | Current security posture (the same data the dashboard shows) |
| GET | `/api/sites`, `/api/status` | Mesh surfaces and their health (retries plus a circuit breaker) |
| POST | `/api/invite` | Private-beta invite `{ name, email }`, strict inspection, 5 per hour per client |
| POST | `/api/creao/run` | CREAO run proxy (forwards body and auth, inspects the body first) |
| GET | `/api/opencode/health` | OpenCode health proxy |
| `*` | `/api/alphasignal/*` | AlphaSignal proxy (path segments validated) |
| POST | `<convex-site>/inspect` | Convex HTTP action other mesh sites can call, using `Authorization: Bearer $MESH_SHARED_SECRET` |

## Unified environment

`lib/env.ts` is the single zod schema for both Vercel and Convex, and `.env.example` documents every variable.

PayPal credentials are set as Vercel environment variables (`PAYPAL_ENV=live`, `PAYPAL_CLIENT_ID`, `PAYPAL_CLIENT_SECRET`), never committed. Add them in Vercel -> Project -> Settings -> Environment Variables, or fill a local `.env.production` and run the sync command below.

| Variable | Where | Notes |
| --- | --- | --- |
| `CONVEX_DEPLOY_KEY` | Vercel (build) | Production deploy key. When set, each Vercel build runs `convex deploy` and injects `NEXT_PUBLIC_CONVEX_URL` |
| `MESH_SHARED_SECRET` | Vercel + Convex | 32+ characters; authenticates Next.js and mesh sites to Convex |
| `CLIENT_KEY_SALT` | Vercel + Convex | Salt for hashing client IPs. Optional: unset means one is derived from `MESH_SHARED_SECRET` |
| `SECURITY_MODE` | Vercel | `enforce` (default) or `monitor` |
| `NEXT_PUBLIC_SITE_HOST` | Vercel | Canonical host, default `www.robodeebo.online` (a bare host gains the `www.` prefix) |
| `CANONICAL_REDIRECT` | Vercel (Production) | `on` redirects `robodeebo.vercel.app` to the canonical host (default `off`) |
| `GOOGLE_REDIRECT_URI` | Vercel | Must be exactly `https://www.robodeebo.online/api/mail/callback` |
| `PAYPAL_ENV`, `PAYPAL_CLIENT_ID`, `PAYPAL_CLIENT_SECRET` | Vercel | Live PayPal app credentials from developer.paypal.com. Server-only; leave unset until a checkout uses them |
| `INVITE_WEBHOOK_URL`, `CREAO_*`, `OPENCODE_URL`, `ALPHASIGNAL_*`, `REQUEST_TIMEOUT_MS` | Vercel | Optional integrations |

```bash
npm run check:env                                            # validate .env.local
npx tsx scripts/sync-env.ts --file .env.production           # dry run
VERCEL_TOKEN=… CONVEX_DEPLOY_KEY=… npx tsx scripts/sync-env.ts --file .env.production --apply
```

If Convex isn't configured, the app falls back to an in-process backend, so local dev and previews still work. The dashboard shows `backend: memory` in that case.

## Local development

You need Node 22 (the Convex CLI requires it).

```bash
npm install
npx convex dev            # terminal 1: creates/links a deployment, writes .env.local
npx convex env set MESH_SHARED_SECRET "$(openssl rand -hex 32)"   # also add the same value to .env.local
npx convex env set CLIENT_KEY_SALT "$(openssl rand -hex 16)"      # also add to .env.local
npm run dev               # terminal 2: http://127.0.0.1:4097/dashboard
npm run verify            # typecheck + tests + benchmark
npx tsx scripts/smoke.ts http://127.0.0.1:4097
```

## Mesh sources

- The CTO copilot is part of this app (`/api/copilot`, `components/CopilotPanel`) and is monitored on its permanent health route `/api/copilot/health` via `/api/status`. No external preview host is in the mesh config.
- CREAO is reached through `/api/creao/run`. To bring CREAO-generated UI modules into this repo, export them as React/TSX into `components/creao/` and import them from an `app/` route. Tailwind already scans `components/**`.
- `public/` holds the original static front door, ecosystem and privacy pages, served at `/`, `/ecosystem` and `/privacy`.
