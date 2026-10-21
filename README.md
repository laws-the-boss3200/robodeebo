# Robo Deebo

Robo Deebo front door, ecosystem status page, and orchestrator API.

- Front door: https://robodeebo.vercel.app
- Marketing host: https://robodeebo.relumesite.ai
- Ecosystem status: https://robodeebo.vercel.app/ecosystem.html
- API health: https://robodeebo.vercel.app/api/health
- Vercel project: `robodeebo` (pushes to `main` auto-deploy)

> `robodeebo.space` is configured in Vercel but does not currently resolve in
> public DNS. Use the `vercel.app` URL until the domain is registered and its
> DNS records point at Vercel.

## Layout

```text
index.html        Marketing site + private-beta invite form
ecosystem.html    Live status of every Robo Deebo surface
privacy.html      Privacy policy for invite data
script.js         Nav highlighting + invite form submission
styles.css        Site styles
backend/server.js Express orchestrator (also deployed as a Vercel function)
vercel.json       Static files + /api/* -> backend/server.js
```

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health`, `/api/health` | Liveness probe |
| GET | `/api/sites` | Registered surfaces |
| GET | `/api/status` | Aggregated health with retries + circuit breaker |
| POST | `/api/invite` | Private-beta invite capture (`{ name, email }`) |
| POST | `/api/creao/run` | Optional CREAO proxy |
| GET | `/api/opencode/health` | Optional OpenCode health proxy |
| `*` | `/api/alphasignal/*` | Optional AlphaSignal proxy |

`POST /api/invite` validates name/email, de-duplicates within the running
instance, appends to `INVITE_STORE_PATH`, and forwards to `INVITE_WEBHOOK_URL`
when configured. Both are optional.

## Environment

| Variable | Default | Notes |
| --- | --- | --- |
| `PORT` | `4097` | Local server port |
| `INVITE_STORE_PATH` | `<tmp>/robodeebo-invites.jsonl` | Set to a persistent path on a long-lived host |
| `INVITE_WEBHOOK_URL` | unset | Recommended in production (Zapier/Make/Slack/Formspree); Vercel's filesystem is ephemeral |
| `OPENCODE_URL` | `http://127.0.0.1:4096` | OpenCode health proxy target |
| `CREAO_RUN_URL` / `CREAO_API_KEY` | unset | CREAO proxy |
| `ALPHASIGNAL_BASE_URL` / `ALPHASIGNAL_API_KEY` | unset | AlphaSignal proxy |
| `CHECK_INTERVAL_MS` | `60000` | Background status refresh |
| `REQUEST_TIMEOUT_MS` | `8000` | Upstream timeout |

## Local development

```bash
cd backend
npm install
cp .env.example .env
npm start
```

Then open http://127.0.0.1:4097 (the API also serves the static site). The
Vercel deployment serves the static files from the CDN and routes `/api/*` to
the same Express app.

## Verification

```bash
curl -s https://robodeebo.vercel.app/api/health
curl -s https://robodeebo.vercel.app/api/status
curl -s -X POST https://robodeebo.vercel.app/api/invite \
  -H "Content-Type: application/json" \
  -d '{"name":"Test","email":"test@example.com"}'
```
