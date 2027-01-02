# Robo Deebo Link Guard (Chrome / Edge extension)

Manifest V3 extension that protects people without pasting links:

1. **Link badges.** Every visible link on a page (Gmail included) gets a green **Safe**, yellow **Caution** or red **Avoid** badge from the live scanner (`POST /api/scan` on www.robodeebo.online). Hover a badge for the reasons.
2. **Warning page.** Opening a URL rated Avoid replaces it with a full-page Robo Deebo warning: the reasons, **Go back**, and **Proceed anyway**.
3. **Popup.** **Scan this page** checks the current page and every link on it. **Auto-block Avoid sites** (Pro) removes the Proceed option.
4. **Dashboard history (signed in).** Fresh Avoid/Caution/Safe scan verdicts, blocked sites and warning-page hits are reported to `POST /api/extension/events` on www.robodeebo.online with `credentials: "include"`. Only the hostname and the verdict are sent — never a path, query string, page text or form data. Signed out, the endpoint answers 401 and the extension ignores it. These events feed the security score, alerts feed and history timeline at `/security`.

Only URLs leave the browser for scanning (`POST /api/scan`, body `{ url }`), and only hostnames plus verdicts for dashboard history (`POST /api/extension/events`). Page text, mail content and form data are never sent.

## Files

| File | Role |
| --- | --- |
| `manifest.json` | MV3 manifest. Icons are added by the pack script. |
| `config.js` | API base (`https://www.robodeebo.online`). Only test builds rewrite it. |
| `lib/core.js` | Pure logic shared everywhere and unit-tested: URL normalization, link filtering, verdict mapping, badge text, cache, rate limiter, Pro parsing. |
| `background.js` | Service worker: verdict cache, rate-limited scan queue, navigation check, `isPro()`, messages. |
| `content.js` | Finds links, draws badges (in shadow DOM so pages can't restyle them), watches for new links. |
| `popup.*` | Toolbar popup. |
| `warning.*` | The page shown instead of an Avoid site. |

## Build and install

```bash
npm run pack:extension   # -> .extension-build/ (load this) and public/downloads/robodeebo-extension.zip
```

`npm run build` runs the same pack step first (`prebuild`), so every deploy serves a zip built from this folder at `/downloads/robodeebo-extension.zip`, linked from `/extension`.

Manual install: unzip, open `chrome://extensions` (or `edge://extensions`), turn on Developer mode, **Load unpacked**, pick the folder.

## Permissions and why each is needed

| Permission | Why |
| --- | --- |
| `storage` | Keeps the verdict cache and the auto-block setting in `chrome.storage.local`, and the session-only "Proceed anyway" list and Pro answer in `chrome.storage.session`. |
| `webNavigation` | Sees a tab's top-level URL as it starts to load (`onBeforeNavigate`) so an Avoid site can be replaced with the warning page, and remembers the last page (`onCommitted`) for **Go back**. Sub-frames are ignored. |
| `https://www.robodeebo.online/*` (host permission) | Sends URLs to `/api/scan`, reports hostname + verdict events to `/api/extension/events`, and reads `/api/auth/session` for the Pro check, without needing CORS changes on the site. |
| Content script on `http://*/*` and `https://*/*` | Needed to read link addresses on pages the user visits (including mail.google.com) and draw badges next to them. It reads `href` values only. |

Not requested: `tabs` (the popup asks the content script for the page URL instead), `activeTab`, `scripting`, `cookies`, `declarativeNetRequest`, `<all_urls>` host access for the service worker.

## Limits and rate limiting

- The public scanner allows 20 scans a minute per IP. The extension's token bucket allows a burst of 15 and 15 a minute, leaving room for the website. On a 429 it pauses for `retryAfterMs` and retries a job up to twice.
- Priority: page navigation > Scan this page > link badges. At most 4 requests in flight; the queue is capped at 300 URLs.
- Only links that scroll into view (plus 200px) are checked; **Scan this page** checks all of them. DOM changes are debounced (500 ms) and link batches are flushed every 400 ms.
- Skipped: links to the same site, to robodeebo.online, Gmail's own account pages, private/local hosts, non-http(s) links, URLs over 2048 characters. `#fragments` and `user:pass@` are stripped before sending. Google's `/url?q=` wrapper is unwrapped.
- A navigation waits at most 10 seconds for a verdict. If the scanner is slow or down, the page is not blocked (a failed check is never called Safe on a badge; it shows grey **Not checked**).

## Cache

Verdicts live in `chrome.storage.local`, keyed by normalized URL: Safe 6 h, Caution 1 h, Avoid 24 h, failures 2 min, at most 2,000 entries (oldest evicted).

## Pro / auto-block

`isPro()` in `background.js` is the only place Pro is decided. It calls `GET /api/auth/session` with the user's robodeebo.online cookie; the route now returns `pro: true` when the account's latest entitlement (the existing PayPal Pro pass records) is active and unexpired (`lib/entitlement.ts`, same rule as the pricing page). Signed out, expired, or unreachable = not Pro. The answer is cached for 10 minutes in session storage and re-checked whenever the toggle is turned on. Pricing and PayPal code are unchanged.

## Tests

- `tests/extension-core.test.ts`, `tests/extension-pack.test.ts`, `tests/session-pro.test.ts` run with `npm test`.
- `npm run test:extension` (Playwright) loads the unpacked extension in Chromium and checks badges, the warning page, the popup and the auto-block toggle. It talks to the live scanner, so it is not part of CI. First run: `npx playwright install chromium`. On a server without a display run it under `xvfb-run`.
