# Phase 0 verification results (U0.11)

Read on 2026-11-25. Each result has its source. Nothing here was run against the hosted Supabase project or GitHub settings.

## 1. KEV update cadence

Date read: 2026-11-25.
Sources: CISA KEV JSON feed `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (catalog version 2026.11.25, released 2026-11-25T14:22Z, 1796 entries); public mirror `https://github.com/cisagov/kev-data` (exists, public, not archived, last push 2026-11-24T19:58Z, bot commits titled "Add Updated KEV Files for 2026-11-24").

Method: counted distinct `dateAdded` values in the feed for 2025-11-26 to 2026-11-25. This is history, not live polling.

- Days with additions: 154 in 12 months (about 13 a month; range 9 to 16 per month).
- Entries added: 333 in the window; median 2 per addition day, max 8.
- Weekday (Sun to Sat): 2, 27, 34, 32, 27, 32, 0. Almost all additions are Monday to Friday. Saturday had none.
- Gap between addition days: median 2 days, 90th percentile 5 days, max 9 days.
- Mirror: it has frequent bot commits (more than 300 commits since 2025-11-25 on the API's first three pages), so commit count is not the same as additions. Use the feed's `dateAdded`, not mirror commits, to measure additions. The mirror is useful as a fallback source and for history.

Recommended Phase 1 `ingest-kev` schedule: run once a day, every day, in the evening UTC (for example 21:00). The 2026-11-25 release was at 14:22Z and the latest mirror commit at 19:58Z, so evening picks up same-day additions. Every day (not only weekdays) costs nothing and covers the rare Sunday addition. Skip work when the feed's `catalogVersion` and `count` are unchanged. Alert if no change is seen for more than 10 days (longest gap was 9).

The pg_cron pausing test is cut (D-44, 2026-11-25); not tested here.

## 2. Supabase Free plan backups and pausing

Date read: 2026-11-25.
Sources: `https://supabase.com/docs/guides/platform/backups` and `https://supabase.com/pricing`.

- Backups docs: "We recommend that free tier plan projects regularly export their data." Daily backups are described for Pro, Team and Enterprise only.
- PITR docs: "Pro, Team and Enterprise Plan projects can enable PITR as an add-on." Not available on Free.
- Pricing page: on Free, automatic backups and point-in-time recovery are "Not included".
- Pausing (pricing page): "Free projects are paused after 1 week of inactivity."

This matches D-44: no backups on Free, recovery is a backfill re-run, and the daily keepalive is the pause mitigation. The dashboard check of the actual project's backup and pause settings is the owner's; I have no hosted access.

## 3. GitHub 60-day rule for scheduled workflows

Date read: 2026-11-25.
Source: `https://docs.github.com/en/actions/using-workflows/events-that-trigger-workflows` (the `schedule` section).

Doc wording: "In a public repository, scheduled workflows are automatically disabled when no repository activity has occurred in 60 days."

The wording names public repositories only. The page does not say the rule applies to private repositories. `Doogit/EdgeWatchlist` is private, so the rule should not apply today.

Mitigation (corrected 2026-12-09; the repository went public 2026-12-07): see D-44's 2026-12-09 line and `docs/reviews/2026-12-09-c29-60-day-panel.md`. The earlier text was wrong in two ways. An automated commit cannot reach `main`: the ruleset needs a pull request and a green "CI OK", and a pull request opened with `GITHUB_TOKEN` gets no CI run. And a disabled schedule does not show up as lag: if `ops-check.yml` is disabled, nothing runs the lag check, no alert fires and the keepalive stops, a silent failure. The chosen mitigation is normal activity plus a day-45 detector that fails its run, a mutual workflow-state check between the two scheduled workflows, and an owner reminder outside GitHub.
