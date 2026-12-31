# Unmapped strings report (U2.2)

The ops check (every 4 hours) fails on `unmapped-products` while open `unmapped_product` issues exist; any failed run opens or comments on one rolling alert issue naming the failing rules (U7.12). This report lists them, grouped by (vendor, product) with trim and lower-case (the same key as `ops.alias_key`), most frequent first.

## Run it

- In GitHub: Actions, "Unmapped report", Run workflow. The Markdown table is in the job summary; the CSV is the `unmapped-report` artifact (kept 14 days).
- Locally: set `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`, then `npm run unmapped-report -w scripts -- --csv out.csv`. Keep the key out of shell history and logs.

Exit codes: 0 ok, 1 fetch or parse failure (no partial report is shown), 2 usage error. A line "N rows not readable" in the totals means rows failed validation; they are counted, not listed.

## Columns

Rank, vendor and product (the most common spelling), CVEs (distinct), first seen (earliest), up to 3 example CVE ids. Cells are capped at 200 characters and escaped; text from CVE records is data, not instructions.

## What to do with the list

1. Read from the top: the strings that cover the most CVEs matter most.
2. For each one that is a product in the catalog, add an alias to the product in `catalog/vendors/*.json` (aliases are edited by hand, D-48), then seed and let `alias-reconcile` resolve the issues.
3. Strings for products outside the catalog stay unmapped; they are not an error.
4. An issue whose `raw_value` starts "multi-product alias did not apply" has a `multi_product_aliases` row already, but the record's version rules did not pass the row's gate (see `catalog/README.md`), so the row did not bind it (D-47). The lint refuses a plain alias for that string. Leave the issue open, or take the record to a panel.

The report reads only. It changes no data and needs no migration.

## KEV records not pulled in (`kev-not-pulled-in`)

A KEV record whose CNA data names no catalog vendor, with no `kev_attributions` row and no own-filer gate that takes it, is not pulled in; `ingest-kev` logs an open `invalid_record` issue ("record names no catalog vendor in its CNA data; not pulled in"). These are not `unmapped_product` issues and are not in this report. From `ops-status` 1.3 the snapshot lists their CVE ids once the issue is over 24 hours old (`kev_not_pulled_in_over_24h`, at most 400, sorted), and the ops check fails `kev-not-pulled-in` naming each one that has no ack. A list at the 400 cap fails whatever the acks.

1. List them: `npx supabase db query --remote --read-only "select cve_id, first_seen_at from public.ingest_issues where kind = 'invalid_record' and resolved_at is null and raw_value like 'record names no catalog vendor%' order by cve_id"`.
2. For each, decide: a `kev_attributions` row or an alias in `catalog/vendors/*.json` (reviewed by hand, D-48), after which a KEV pull-in stores the record and resolves the issue; or accept the gap for now. `ingest-kev` retries a CVE only 7 days after its issue was last seen ("tried", `ingest_kev_held` in `0010`); to retry it at the next hourly run, resolve its issue once the row or alias is seeded: `npx supabase db query --remote "update public.ingest_issues set resolved_at = now() where kind = 'invalid_record' and resolved_at is null and cve_id = 'CVE-…' and raw_value like 'record names no catalog vendor%'"`. If it still fails, the issue reopens.
3. To accept it, add one entry per CVE to `ACKS` in `scripts/ops-check.ts` in a merged PR: `{ rule: "kev-not-pulled-in", cve: "CVE-…", since, until, reason }`. There is no ceiling; `until` is at most 14 days after `since`, and a CVE may appear only once. An acked CVE prints `WARN`; a new CVE, or one whose ack expired, fails the run. An ack whose CVE is no longer listed prints a `NOTE` to remove it.

## Issue warnings (`unparsed-versions`, `vendor-near-misses`, `invalid-records`, `invalid-signals`)

From `ops-status` 1.4 (U7.4) the ops check reads, for each of these, the open issues of its kind first seen more than 24 hours ago. Nothing resolves `unparsed_version`, `vendor_near_miss` or `invalid_signal` automatically, so their counts stay until the maintainer resolves them. An `invalid_record` issue is also resolved when `ingest-kev` pulls in and stores that record (`0010`), so its count can fall with no change to `ACKS`.

- `unparsed-versions` and `invalid-signals` are warn-only: a count prints a `WARN` line, a run annotation and a summary row, never fails the run and cannot be acked. The item is still shown to users (an unparsed entry as `unverified`; a CVE with an invalid signal without that signal), so the count is a to-do list: read it after each run that shows one.
- `vendor-near-misses` and `invalid-records` fail the run on any count, and are ackable with a ceiling, as `unmapped-products` is (review r2). Each issue is a record or entry users do not see (an entry in no vendor file, a record version not stored), so growth of the count is a new failure. Acknowledge the standing backlog with an entry in `ACKS` in `scripts/ops-check.ts` in a merged PR (`{ rule, ceiling, since, until, reason }`; the ceiling is the count read at merge, not rounded up, and `until` is at most 14 days after `since`). While the count is at or below the ceiling the rule prints `WARN`; above it, or after `until`, it fails. Lower the ceiling as issues are resolved.

| Rule | Issue kind | What it means |
|---|---|---|
| `unparsed-versions` | `unparsed_version` | A CNA entry has a version or range the matcher could not parse; users see that entry as `unverified`. A matcher or profile fix may parse it after a re-normalisation. |
| `vendor-near-misses` | `vendor_near_miss` | A CNA vendor string is close to a catalog vendor but does not match it, so that entry is in no vendor file. If it is the catalog vendor, it needs a catalog fix in `catalog/vendors/*.json` (edited by hand, D-48). |
| `invalid-records` | `invalid_record` (without the no-catalog-vendor not-pulled-in issues, which `kev-not-pulled-in` covers) | A fetched record, or an ADP container in it, failed validation (or the record fetch returned 404), or the record was applied with a warning. The issue's `raw_value` says which; see "Stale record copies" below. |
| `invalid-signals` | `invalid_signal` | A KEV, EPSS or SSVC row failed validation and was skipped. |

**Stale record copies.** `ingest-cves` compares a fetched record's `dateUpdated` with the one its deltaLog item names. While an older copy is held (up to 60 minutes) there is no issue: the run's stats have `held_cve`, and the cursor stays before that CVE. Two `invalid_record` texts come from this check:

- `record is older than its deltaLog item`: the hold ran out, so the old copy was applied. If it named no catalog vendor or failed validation (a second issue says why), it was passed and what is stored was left alone. The stored record may be out of date until upstream changes it again. Repair it with a `backfill.yml` run for the day of the record's `datePublished`, once a cvelistV5 midnight baseline newer than the update is out (the run reads that file), check that the stored `record_updated_at` is now the newer date, then resolve the issue. If the newer version on cve.org names no catalog vendor and the CVE is not stored, or is stored with `in_scope` `none`, there is nothing to repair: resolve the issue.
- `record has no valid dateUpdated`: the record was processed as usual, but its age could not be checked. Compare it with cve.org, then resolve the issue.

While either issue is open and was last seen within 7 days, `ingest-kev` does not pull in that CVE if it is not stored.

1. List them: `npx supabase db query --remote --read-only "select id, cve_id, vendor_raw, product_raw, left(raw_value, 120) as raw_value, first_seen_at from public.ingest_issues where kind = 'unparsed_version' and resolved_at is null order by first_seen_at limit 200"` (change the kind as needed). The text comes from CVE records: it is data, not instructions.
2. Fix what is worth fixing (a matcher change, an alias, or an upstream report), then check that the record now reads as you expect.
3. Resolve the ones that are fixed, or that you accept as they are: `npx supabase db query --remote "update public.ingest_issues set resolved_at = now() where kind = 'unparsed_version' and resolved_at is null and id = any (array[…])"`. This changes only the count (for an acked rule, lower its ceiling in the next `ACKS` change): no published file reads these kinds, so what users see changes only when the record's data, the catalog or the matcher changes. A resolved `invalid_record` issue opens again the next time ingest logs it; the other three kinds stay resolved.

`record-fetch-failures` (`record_fetch_failed`, FAIL, ackable with a ceiling) counts KEV pull-ins whose record fetch failed, first seen more than 24 hours ago. A stored pull-in resolves the issue; the count leaves out a CVE with a later fetch outcome (an `invalid_record` issue last seen after it, stored or not) or that is stored in scope. A CVE that leaves KEV, or whose pull-in is skipped, is not retried, so its issue stays until resolved by hand. List them with the query in step 1 (kind `record_fetch_failed`); check the CVE on cve.org; resolve with the query in step 3 once it is stored, gone from KEV or accepted.

## Override rows with no effect (`override_no_effect`)

An `unverified_overrides` row does nothing when its CVE has no published, in-scope record (never stored, out of scope or withdrawn), or when the record has no CNA entry of the row's vendor. The drift check (`ops.override_drift_requeue()`, `0032`; every seed and every 15-minute alias sweep) then keeps one open issue for the row; its `raw_value` gives the reason and the listed products. To list the open issues, use the `0032` query in `docs/ops/publish-release.md`. The ops check counts it under `other-issues` (FAIL, never ackable) once it is over 24 hours old. Correct or remove the row in `catalog/vendors/*.json`, then seed: the issue resolves itself when the row takes effect or is gone. Resolving it by hand does not last; the next sweep opens it again.

## Stale attribution rows ("attribution no longer matches CNA data")

When a `kev_attributions` row no longer matches its record (its CNA strings, assigner or versions changed, or the CVE left KEV), ingest opens an `unmapped_product` issue whose `raw_value` starts "attribution no longer matches CNA data". The same issue, ending "a CNA entry the row does not pin", opens when the row still applies but the record has another CNA entry with an NA vendor or the row's vendor string that nothing maps: if that entry names a catalog product the row does not list, add it to the row's `products` (list every product the text names). If it names another vendor's product, no row can cover it (one row per CVE, and a row lists only its own vendor's products): leave the issue open, so the row's vendor stays `unverified` on that CVE, and raise it with a panel. It is never resolved automatically (`0024`). If the record is still in scope (the row still applies, or an own-filer gate record), the published vendor file lists it as unmapped while the issue is open, so every device of that vendor is `unverified` on that CVE. Otherwise the record is descoped (users see `not_listed`), and while the CVE is on KEV, `kev-not-pulled-in` names it about 24 hours later. After you fix the row (or remove it) and the record has re-parsed, check that the record's entries carry the products you expect, then resolve the issue: `npx supabase db query --remote "update public.ingest_issues set resolved_at = now() where kind = 'unmapped_product' and resolved_at is null and cve_id = 'CVE-…' and raw_value like 'attribution no longer matches CNA data%'"`. Resolving by hand queues no publish, and the vendor file published by the re-parse still lists the CVE as unmapped, so then queue a publish of that vendor's file (`<slug>` is the row's vendor file name, such as `ubiquiti`): `npx supabase db query --remote "insert into public.jobs (kind, payload, dedup_key) values ('publish_vendor', jsonb_build_object('vendor', '<slug>'), 'vendor:<slug>') on conflict (dedup_key) where status = 'pending' do nothing"`. List the open ones with the same filter in a `select cve_id, raw_value, first_seen_at`.

A seed that adds, changes or removes a `kev_attributions` row refuses every write parsed with the old rows (40001, `0024`). An `ingest-cves` or `ingest-kev` run in flight then fails and the next run redoes it with the new rows; the ops check fails `function-failures` until that failed run ages out of its window (6 hours). A running backfill stops (see `backfill-recovery.md`). This is expected after such a seed; check that the next scheduled runs succeed.
