# Running costs

Prices and limits were looked up on 24 Nov 2026. Hosting plans change often; items marked **verify** came from third-party pages or from an announcement that has since been revised.

## Summary

| Item | Pilot | When it stops being free |
|---|---|---|
| Supabase | About $10/month: Micro compute in an existing Pro organisation, since 2026-12-16 (D-44) | Disk growth past the included 8 GB is billed per GB-hour |
| Netlify | $0 on Free | More than 300 credits a month; Personal is $9/month for 1,000 credits |
| Model usage | Under $1/month | It will not, at this design |
| Domain | About $12/year (estimate) | n/a |
| GitHub | $0 | n/a |

A realistic pilot budget is $0 to $10 a month. The cost that grows with success is feed polling, not ingestion or model usage.

## Supabase

The project ran on Free until 2026-12-16 and is now on Pro (D-44); this table is kept for reference.

| Limit on Free | Value | Source |
|---|---|---|
| Database size | 500 MB per project | supabase.com pricing page |
| Edge Function invocations | 500,000 per month | Supabase billing docs |
| Pausing | Pauses after too little database activity over 7 days. A paused project can be restored for up to a year. Whether pg_cron activity alone counts is not documented: **verify** by test | supabase.com/docs/guides/platform/free-project-pausing |
| Backups | None. Pro: daily backups, kept 7 days; they leave out Storage objects. Point-in-time recovery is a paid add-on (about $100 a month for 7 days) | supabase.com/pricing and supabase.com/docs/guides/platform/backups, checked 21 Dec 2026 |
| Edge Function limits | Free: 150 s wall clock, 2 s CPU time per request, 256 MB memory. Pro: 400 s wall clock, same CPU and memory. Batches are sized by CPU, not wall clock | supabase.com/docs/guides/functions/limits, checked 24 Nov 2026 |

How the design fits:

- **Storage.** Seven pilot vendors produced 330 CVE records in eight weeks, roughly 2,100 a year. At an estimated 15 KB per stored record that is about 30 MB a year. Thirty vendors at the rate measured for the wider appliance set (1,206 records in eight weeks) would be roughly 120 MB a year. Storing every CVE (about 30,000 in eight weeks) would not fit, which is why D-13 keeps catalog vendors only.
- **Invocations.** Ingestion and the worker use about 50,000 a month (one worker run a minute, three ingest functions). Feeds are served by Netlify, not Supabase, so polling does not count here.
- **Pausing and backups** were the expected reasons to move to Pro (Q-03). In the event, disk size forced the move: on 2026-12-16 the project moved to Pro on Micro compute after its disk filled with WAL (D-44). Pro does not pause, includes an 8 GB disk that grows by itself at 90% use, and is billed for growth beyond that.

## Netlify

Netlify moved to credit-based plans in September 2025 and revised the rates in April 2026. The Free plan has 300 credits a month. Current rates: 10 credits per GB-hour of function compute, 2 credits per 10,000 web requests, 20 credits per GB of bandwidth and 15 credits per production deploy (source: docs.netlify.com credit-based pricing page). Free has no overage: when credits run out, the feeds stop. Accounts created before 4 September 2025 may be on a legacy plan with different limits.

What this means:

- **Deploys.** At 15 credits each, 20 production deploys would use the whole Free allowance. Develop against deploy previews and batch production deploys.
- **Feed polling.** Each feed fetch is a function call and some bandwidth. 100 watchlists polled hourly is about 72,000 requests a month; 1,000 is about 720,000, which is about 144 credits before compute. Conditional requests (`ETag`, `304`) keep the bandwidth small, but measure the credit cost in Phase 7 before promoting the service.
- **If polling outgrows Netlify**, feeds can move to a Supabase Edge Function behind the same URL scheme without changing the contract.

## Model usage

No model is in the verdict path. The only planned use is suggesting product aliases for a person to approve (Phase 2): a few hundred short prompts in total, then a handful a week.

| Model | Input | Output | Batch discount |
|---|---|---|---|
| Claude Haiku 5.5 | $0.10 per million tokens | $0.50 per million tokens | 50% |
| Claude Sonnet 5.5 | $2 per million tokens | $10 per million tokens | 50% |

Prices from platform.claude.com on 24 Nov 2026. Even 1,000 alias suggestions at 2,000 tokens each on Haiku is about $0.20.

The earlier estimate of $2 to $45 a month assumed per-CVE enrichment with a model. The research showed that is unnecessary: the CVE records already carry product and version data.

## What would change the picture

- Sending email or webhooks (needs a mail provider and sign-in).
- Storing all CVEs instead of catalog vendors.
- Very frequent polling by many clients.
- Adding the package lane, which multiplies watch items per list.
