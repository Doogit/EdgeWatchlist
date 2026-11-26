# Review nits log

Every nit from a PR review, so none is lost in a PR body or a review digest (CLAUDE.md, 2026-11-26). Status is `open`, `fixed (<PR or commit>)` or `won't fix (<reason>)`.

| Date | PR | File | Nit | Status |
|---|---|---|---|---|
| 2026-11-25 | #6 U0.4 | `supabase/migrations/0002_platform.sql` | On PG17, `postgres` cannot `set role ops` (CREATEROLE gives ADMIN without SET). Local ops checks run as `supabase_admin`; on hosted, test ops by logging in as ops. Put this in the H1 and ops-check runbook | open |
| 2026-11-25 | #6 U0.4 | `supabase/config.toml` | `[db.seed]` is enabled with `sql_paths = ['./seed.sql']` but no `seed.sql` exists, so every reset prints a warning. Init default | open |
| 2026-11-25 | #7 U0.8 | `scripts/check-workflows.ts` | A mistyped explicit dir argument passes with "checked 0 files". The default dir must tolerate absence until U0.2; an explicit one could fail on ENOENT | open |
| 2026-11-25 | #7 U0.8 | `scripts/check-workflows.ts` | `SERVICE_ROLE` and `DB_URL` match case-insensitively, but `OPS_DB_URL` must match exactly, so `ops_db_url` fails. Strict, not unsafe | won't fix (strict is the safe side) |
| 2026-11-25 | #8 U0.9 | `supabase/functions/matcher-stub/case.ts` | Embeds only the first of three `affected` entries of CVE-2026-13050. The other two are platform-scoped and do not change the verdict for 12.11.2 | won't fix (minimal by design) |
| 2026-11-25 | #8 U0.9 | `supabase/functions/matcher-stub/index.ts` | `index.ts` is covered by `deno check` but not by the test, which exercises `case.ts` | won't fix (stub removed by U1.5) |
| 2026-11-25 | #8 U0.9 | `deno.json` | The Deno 2.8.1 pin is not recorded in `deno.json` (Deno has no field for it). Pin it in CI with `setup-deno` (U0.2) | open (U0.2) |
