# Strategy configuration

`agi.strategy.json` is the single file that controls what Robo Deebo watches, when it alerts, where alerts go, and what each tier costs. Changing this file changes behaviour; no source edit is needed.

Set `AGI_STRATEGY_PATH` to load a different file (useful for a per-customer copy).

## Sections

| Section | Controls |
| --- | --- |
| `directives` | The judgement rules in plain English. Read by operators and agents; no code parses them. |
| `monitoring.readings` | The metric names rules may reference. `source` is `internal` (our own counters) or `carbonarc`. |
| `monitoring.watchlist` | Which brands/entities to track. `representation` follows Carbon Arc (`company`, `product`, `ticker`, `app`). Leave `insightIds` empty until you have IDs, then fill them from `/v2/ontology/all-insights`; `insightSearch` is the fallback discovery term. |
| `monitoring.cadenceMinutes` / `timezone` / `quietHours` | How often evaluation runs and when non-critical alerts are held. |
| `alerting.rules` | `metric` must exist in `readings`; `route` must exist in `routing.channels`. `comparator` is one of `gt gte lt lte eq neq`. A rule with no current reading is skipped, never treated as zero. |
| `alerting.maxAlertsPerHour` | Hard ceiling per run. Overflow is reported as suppressed, not dropped silently. |
| `routing.channels` | `targetEnv` is the *name* of an environment variable, never the value. `email`, `webhook` or `digest`. |
| `carbonArc` | Host, timeout, cache TTL and the env var that holds the token. |
| `monetization.tiers` | Price, cadence, limit and deliverables per tier. |

## Environment variables

| Name | Purpose |
| --- | --- |
| `CARBON_ARC_TOKEN` | Carbon Arc API token (`Authorization: Bearer …`). Absent means the ontology calls report `not_configured` instead of failing. |
| `CARBON_ARC_HOST` | Overrides the Carbon Arc host (default `https://api.carbonarc.co`). |
| `CARBON_ARC_TIMEOUT_MS` | Overrides the request timeout. |
| `AGI_ALERT_EMAIL`, `AGI_ALERT_WEBHOOK_URL`, `AGI_DIGEST_EMAIL` | Destinations referenced by `routing.channels`. When `AGI_ALERT_EMAIL` is unset, owner alerts go to the owner address `3twobuilder@gmail.com` (the channel's `defaultTo`). |
| `AGI_STRATEGY_PATH` | Loads a different strategy file. |

## Validation

`lib/agi/config.ts` validates the file with zod and `lintStrategy()` cross-checks that every rule points at a real reading and a real channel. `GET /api/agi/watch` returns those issues, so a bad edit shows up as a JSON problem list rather than a wrong alert.

Run `npx vitest run tests/agi-strategy.test.ts` after editing to check the file and the evaluator together.
