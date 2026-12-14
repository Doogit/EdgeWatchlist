# Architecture

Status: draft for review (rewritten 24 Nov 2026 for local-first matching, D-38). The matcher exists and is tested; everything else here is a design. Items marked **verify** were not checked against a primary source. Items marked **Proposed (D-5x)** are open design choices recorded in `docs/DECISIONS.md`; they need a yes or no before code depends on them.

## 1. Shape

```
  CVE List (cvelistV5)      CISA KEV        FIRST EPSS
        | deltaLog, 15 min     | hourly         | daily
        v                      v                v
  +---------------------------------------------------+
  | Supabase Edge Functions, started by pg_cron        |
  |   ingest-cves   ingest-kev   ingest-epss   worker  |
  +---------------------------------------------------+
        |  catalog vendors only, normalised once
        v
  +---------------------------------------------------+
  | Postgres (public data only, rebuildable)           |
  |   catalog:   vendors, products, product_aliases    |
  |   vulns:     cve_records, cve_signals,             |
  |              affected_entries (rules as JSON)      |
  |   ops:       jobs, ingest_state, ingest_runs,      |
  |              ingest_issues                         |
  +---------------------------------------------------+
        |  worker publishes static files
        v
  +---------------------------------------------------+
  | Public data host: Supabase Storage bucket (D-50)   |
  |   v1/index.json (fixed name, short cache)          |
  |   v1/catalog.<sha>.json  v1/signals.<sha>.json     |
  |   v1/vendors/<vendor>.<sha>.json                   |
  |   v1/safe-versions.<sha>.json                      |
  +---------------------------------------------------+
        |  plain HTTPS GET of whole files, no query
        v                                v
  +-----------------------+   +----------------------------+
  | CLI (MSPs)            |   | In-browser page (small     |
  | packages/cli          |   | shops), apps/web           |
  | inventory: CSV or     |   | list kept in a file the    |
  | console connector     |   | user saves                 |
  | matcher runs locally  |   | matcher runs in the tab    |
  +-----------------------+   +----------------------------+
     user's machine only         user's browser only
```

Three ideas carry the design:

1. **Normalise once, match on the user's side.** Turning a CVE record into rules happens once, on the server. Comparing a device's version against those rules happens in the user's CLI or browser. The server never learns what anyone runs.
2. **The verdict path is deterministic.** `packages/matcher` decides, in the CLI and in the browser. No model, no network call during matching.
3. **The server holds only public data.** Everything in the database can be rebuilt from cvelistV5, KEV, EPSS and `catalog/`. There are no user tables, tokens or write endpoints.

## 2. Components

| Component | Runs on | Does |
|---|---|---|
| `ingest-cves` | Supabase Edge Function, pg_cron every 15 min | Reads cvelistV5 `deltaLog.json`, fetches the changed record files, keeps records in scope (section 3.4), normalises CNA `affected` entries into rules, resolves product aliases, logs issues, queues `publish_vendor` |
| `ingest-kev` | Edge Function, hourly | Updates KEV fields in `cve_signals`. A new KEV entry for a catalog vendor older than the coverage window pulls that record in (and queues `publish_vendor`). Queues `publish_signals` |
| `ingest-epss` | Edge Function, hourly 14:00 to 17:00 UTC | Updates EPSS for CVEs we hold; queues `publish_signals` |
| `worker` | Edge Function, every minute | Drains `jobs` in small batches: `renormalize_cve`, `publish_vendor`, `publish_signals`, `publish_catalog`, `publish_index`, `publish_safe_versions`, `collect_old_files`. A run stops claiming after one `publish_vendor` or `publish_safe_versions` job, each of which can take most of the CPU limit on its own (U3.5), and claims such a job only as its first (U3.7). `renormalize_cve` is claimed ahead of every other kind (`claimFirst`), so during a re-normalisation drain vendor files are rebuilt from the new rules only after it, and signals and the index wait until it ends too. The publish handlers are registered since U3.7 (`PUBLISH_RELEASED` in `worker/publish.ts`); a run handles publish kinds only while it holds the publish lock (`ops.publish_lock`, `0022`): it calls `publish_lock_try` with a fresh holder id and a 180 s time to live before its first claim, claims no publish kind without it (renormalize still runs), and calls `publish_lock_release` when it ends, error or not. A crashed run's lock is taken over once its time to live passes. The lock is never renewed, so it relies on the Free plan's 150 s wall clock stopping every run before 180 s; on a plan with a longer wall clock (paid: 400 s) a run stuck past 180 s would let a second run publish at the same time, so raise the time to live above that wall clock, or renew the lock before each publish claim, before moving plans (`PUBLISH_LOCK_TTL_SECONDS`). Release steps: `docs/ops/publish-release.md` |
| Backfill | Node script, run by hand in GitHub Actions | Loads the coverage window from a cvelistV5 baseline or shallow clone. Also the recovery procedure (D-44). Runs with the service role key in the `supabase-prod` GitHub environment, like the other hosted workflows such as the catalog seed (deployment branch `main` only, dispatched by the owner or an agent, D-70; the owner is a required reviewer since the repo went public, D-58 2026-12-07) |
| Catalog seed | GitHub Actions, on merge to `main` when `catalog/` changes | Upserts `catalog/` into the database and queues `publish_vendor` for changed vendors (re-review B3) |
| Alias reconcile | pg_cron job `alias-reconcile`, every 15 min, as `postgres` (migration `0011`, U2.1) | Runs `ops.alias_reconcile()`. First one set-based pass puts every CNA entry's `product_id` and every `unmapped_product` issue back in line with the current `cna` aliases (an issue whose entries all lack a catalog vendor is resolved as an orphan), and appends vendors whose entries changed to `ops.alias_publish_queue`. Last, it drains the queue (those vendors and the ones alias changes marked stale) into one `publish_vendor` job per vendor, in queue order, so a drift fix is queued for publishing in the same sweep. The alias triggers never insert into `jobs`, and the sweep never holds a pending job while it locks an entry or issue (either order deadlocks with seed or ingest on pending job rows): its job inserts come after every entry and issue statement. The sweep does not wait long on any lock seed or ingest holds: its entry and issue steps lock their rows with `FOR UPDATE SKIP LOCKED` and leave a held row to its writer's resolve-at-write trigger and the next sweep, and its other waits are bounded by time, not per lock attempt (`lock_timeout` counts each attempt on its own, so short waits would add up). The job inserts get a 100 ms budget from the drain's start, and each try's `lock_timeout` is what is left of it; once it is spent, or a try times out, the drain stops and every vendor not yet drained goes back on the queue for the next sweep (counted in `publish_deferred`; a vendor whose try timed out goes back last, so it does not hold back the others). The issue inserts have their own 100 ms budget of waits: batches of up to 500 keys go in one insert that may not wait 1 ms on any lock, and a batch that would is undone and retried one key at a time (an insert taking over 1 ms counts in full); once the budget is spent, or a one-key try times out, the issue-opening step stops for this run (keys not opened counted in `issues_deferred`). Any rarer wait fails the run, which the next one retries. So under normal contention each of the two steps waits on locks for about 100 ms at most, whatever the number of entries or vendors, well below the deadlock timeout (1 s by default). This is not a hard bound: an insert with `on conflict` makes a fresh lock attempt each time the conflicting row's holder commits, so when several writers commit on the same issue keys during one step-3 retry, or on the same vendor's pending job during one drain try, the wait can run past the budget, and in that rare case an ingest batch may be the deadlock victim; it rolls back and is retried on its next run, with no data lost or duplicated (risk accepted 2026-12-05). Deferred work still counts as a successful run. It repairs what the alias triggers leave behind: an alias change and an ingest write that commit at the same moment, and entries the alias trigger skipped because ingest held them (`FOR UPDATE SKIP LOCKED`). Each success sets `ops.alias_reconcile_state.last_ok_at`; `ops.refresh_status()` copies it to `ops_status.alias_reconcile_last_ok_at` at the next `ops-status-refresh` run; the ops check fails when it is null or more than an hour old. Registered disabled; enabled after deploy |
| Ops check | GitHub Actions, every 4 hours | Reads health with no database credential: one `GET` to the `ops-status` Edge Function, which takes no auth and serves the single snapshot row of `public.ops_status` (public summary fields and `generated_at`), refreshed by the pg_cron job `ops-status-refresh` calling `ops.refresh_status()`; the request is also the keepalive (D-44, D-58 dated lines 2026-11-26 and 2026-12-03). Fails closed when the status is missing, unparseable or older than its threshold; fails the run (GitHub emails the owner) when ingestion is more than 2 hours behind, measured two ways (the last successful cvelist run is over 2 hours old: rule `cvelist-lag`; or the data lag, the newest deltaLog entry minus the ingest cursor, is over 2 hours, or is missing, never measured or unreadable: rule `cvelist-data-lag`; D-44, 2026-12-09), any job is `failed` or a function call failed; from U2.1, also when an unmapped product is older than 24 hours (D-13) or the alias reconcile sweep has not succeeded in the last hour; from U3.7, also when a job is held with no handler (`held-jobs`), the oldest pending job is more than 6 hours old (`queue-stale`) or a running job's lease expired more than an hour ago (`stuck-running`), and these three print a skip line instead when the server is older than `ops-status` 1.2. From U3.11 it also reads `catalog/vendors/*.json` from the checkout and prints `WARN` (never `FAIL`, no effect on the exit code) for each train row whose `as_of` is more than 9 months old (`train-stale`) or whose `eol_date` falls within the next 60 days while its status is not `end_of_life` (`train-eol-soon`; D-67; a passed date reads as end of life without an edit and does not warn); an empty catalog gives none, and an unreadable catalog gives one `WARN train-catalog-unreadable` while the status rules still run. Train warnings print on every path, are counted on the first line as `N train warnings` (not as acknowledged) and do not suppress the `ok` line. A standing failure may be acknowledged (D-44, 2026-12-09) by an entry in the `ACKS` constant in `scripts/ops-check.ts`: only `unmapped-products` and `cvelist-data-lag` are on the allow-list (`ACKABLE`; a missing or null data lag is never within a ceiling, and no ack for `cvelist-data-lag` is set), each ack has a ceiling on the metric, a reason and an expiry at most 14 days after its start (UTC, inclusive), and the list is changed only by a merged PR. An acknowledged rule within its ceiling and dates prints `WARN`, a `::warning::` annotation and a row in the run summary, and does not fail the run; above the ceiling, after expiry, before its start or with an invalid list it fails as before (`FAIL ack-invalid` applies no ack). The first log line gives the counts (`ops-check: N failing, M acknowledged`); liveness, status, config and job rules can never be acked |
| Public data host | Supabase Storage public bucket `published` (D-50) | Serves the published files over HTTPS. Public read only; only the worker writes; hashed files are write-once |
| `packages/matcher` | Library | Normalise CNA data to rules; evaluate a version against rules. Used by ingestion, the CLI and the browser page |
| `packages/cli` | The user's machine, one binary per OS from `deno compile` (D-51) | Sync public data, read inventory, match, prioritise, keep local history, write per-client JSON/CSV and an exit code |
| `apps/web` | Netlify, static files only | The in-browser page and the coverage page (Phase 6) |
| `catalog/` | Files in the repo (CC0) | Vendors, products, aliases, version patterns. Seeded into Postgres; the repo is the source of truth. Aliases are edited by hand (D-48) |

There are no Netlify Functions in v1 (D-52).

Edge Functions limits. Free plan: 150 s wall clock, **2 s CPU time per request**, 256 MB memory. Pro: 400 s wall clock, same CPU and memory. Source: supabase.com/docs/guides/functions/limits, checked 24 Nov 2026. Every function therefore works in small batches and resumes from a stored cursor. Batches are sized by CPU, not wall clock, and each run records CPU and duration in `ingest_runs.stats`.

## 3. Data model

The SQL is in `supabase/migrations/0001_init.sql`. Every table holds public data (D-47: catalog, vulnerability and operations tables only).

### 3.1 Catalog

| Table | Key columns | Notes |
|---|---|---|
| `vendors` | `slug`, `name`, `profile`, `own_filers[]`, `own_filer_org_ids[]`, `status`, `hosts[]`, `hardware_eol_url` | `profile` names the matcher profile. `own_filer_org_ids` holds CVE `assignerOrgId` values that are the vendor itself; `own_filers` keeps short names for display (review C7). `hosts` is the vendor's own hostnames: every `source_url`, `upgrade_url` and `hardware_eol_url` in its catalog file must be `https` on one of them (lint). `hardware_eol_url` links the vendor's hardware end-of-life page; hardware end of life is not modelled (D-67). Both null when not recorded (0020) |
| `products` | `vendor_id`, `slug`, `name`, `kind`, `version_pattern`, `version_hint`, `platforms[]`, `partial_exact_lists`, `reviewed`, `retired_at`, `trains`, `upgrade_url` | `slug` is unique across vendors (`0022`), since the published files name a product by its slug alone. A slug is never reused and never moved to another vendor, even after the product is retired: retired rows keep their slug, and the catalog lint checks only the current files, so a clash shows first as a failed hosted seed. `version_pattern` is a regular expression; a version that fails it is `unverified` (D-22). Null until a pattern is written from real records, and null makes every version `unverified` ("version pattern not set"); the column stays nullable (D-22, 2026-12-13). `platforms` is the closed list of models the vendor distinguishes (review C3). `partial_exact_lists` (boolean, default false; catalog field optional) marks a product whose vendor-filed exact-only records are known to list only some affected releases; such an entry gets the D-26 `unknown` catch-all, so other versions are `unverified`. Set only on evidence (D-26, 2026-12-11). Changing it needs a `NORMALIZER_VERSION` bump: stored rules do not re-normalise on a catalog change. `trains` (jsonb array) holds the hand-curated lifecycle rows `{ train, eol_date \| null, status: supported \| end_of_life \| unknown, source_url, as_of }` (D-67); a product-level unknown row `{ train: "*", status: "unknown", eol_date: null, source_url: null, as_of }` says the product is not checked yet and has no other rows beside it. `upgrade_url` links the vendor's upgrade tool (D-69). Both are display only, never a verdict or priority input, and null when not recorded (an empty `trains` or `hosts` array is stored as given and means the same as null): a train with no row is unknown, never supported (0020). Catalog 1.1 publishes them (U3.11) |
| `product_aliases` | `vendor_id`, `product_id`, `out_of_scope_reason`, `source`, `vendor_string`, `product_string`, `reviewed` | Maps the strings filers and consoles use to one product, or marks a known string as out of scope (for example Cisco Webex). An out-of-scope alias clears the vendor-wide `unverified` state of D-13 and is listed on the coverage page. This is identity resolution |

### 3.2 Vulnerabilities

| Table | Key columns | Notes |
|---|---|---|
| `cve_records` | `cve_id`, `state`, `withdrawn_at`, `filed_by`, `filed_by_org_id`, `in_scope`, `published_at`, `record_updated_at`, CVSS fields, `raw`, `raw_sha256` | One row per in-scope CVE. `state` is `published` or `withdrawn`; a REJECTED record is kept and published as `withdrawn` (D-47). `in_scope` is `since_2024` or `kev` (D-13), or `none` for a stored record whose newer version names no catalog vendor any more (migration `0007`, U1.4; 2026-12-03): such a record keeps its row, has no `affected_entries`, and returns to its window if it matches again (a record from before 2024 returns as `kev`). For a `none` record, `raw` is the last in-scope version, while `raw_sha256` and `record_updated_at` follow the latest upstream version. The CVSS columns hold one set with `cvss_source`; the per-container `cvss_cna` and `cvss_adp` objects in vendor files are derived from `raw` at publish time, with no column of their own (D-54, 2026-12-02) |
| `cve_signals` | `cve_id`, KEV fields, EPSS fields, SSVC fields | Changes independently of the record |
| `affected_entries` | `cve_id`, `container`, `vendor_raw`, `product_raw`, `vendor_id` (from the loose vendor match, so unmapped entries still know their vendor file), `product_id`, `default_status`, `platforms[]`, `rules` (JSON), `has_unparsed`, `exact_only`, `normalizer_version` | One row per entry in a CNA or ADP `affected` array. Only `container = 'cna'` decides a verdict; ADP entries are published as notes (D-47). Replaced wholesale, in one transaction with the record upsert, when the record changes |

`rules` is JSON, not rows, because matching runs in TypeScript and one Cisco entry can hold hundreds of enumerated versions.

Record limits in `ingest-cves` (`parse.ts` `LIMITS`; D-47, 2026-12-13). The whole fetched text over 4 MiB is `invalid_record`, and so is a CNA container over 1 MiB minified or over 1000 `affected` entries, and the record outside its ADP containers when it is nested deeper than 64 levels or holds U+0000 or an unpaired surrogate (Postgres `jsonb` refuses them). Each of the first 100 ADP containers is checked on its own with the same depth (record level 64), bad-text and 1000-entry limits and the `affected` shape check. A container nested too deep or holding bad text is dropped from the ADP notes and from `raw` (it would fail the `jsonb` insert), and so is never a CVSS or SSVC source. A container over 1000 entries or with a malformed `affected` list loses only its notes and stays in `raw`, so it can still give CVSS and SSVC. ADP notes are also capped at 1000 in all, taking containers in record order: a container that would pass the cap loses only its notes in the same way. Each such container gets one `invalid_record` issue whose `raw_value` starts `ADP container <shortName> #<hash>`, where the hash is the first 12 hex digits of the SHA-256 of the container's sorted-key JSON; there is no index, so re-normalisation (which re-parses `raw`, where keys come back in `jsonb` order and the dropped containers are gone) gives the same row, and identical containers share one row. Rows are capped at 10 per record, listing containers that stay in `raw` first. Containers past that, and containers past the first 100 (dropped unexamined), share one row with no count: `More ADP containers dropped or without notes, record kept (past 10 rows or the first 100 containers)`. Like other `invalid_record` rows, a resolved ADP row reopens when a re-fetch or re-normalisation reports it again, so resolve one only when its container has changed upstream. The record is stored with its CNA rules. Then `raw` is the record minus the dropped containers, while `raw_sha256` stays the hash of the fetched text; a kept container with no shortName (or an empty one) is labelled `adp<index in the stored raw>`, so re-normalisation gives the same label. An out-of-scope record stores nothing, so it raises no such issue. Known gap: ADP data still counts toward the 4 MiB hard cap, and an `adp` value that is not a list of objects still makes the record `invalid_record`.

The `publish_seq` sequence gives `index.json` a new, higher `seq` on every publish, so the CLI can refuse an index older than its own copy (D-59). The CLI detects changed files by hash, so records carry no sequence of their own.

### 3.3 Operations

| Table | Purpose |
|---|---|
| `jobs` | Work queue. Claimed with `FOR UPDATE SKIP LOCKED` and a lease (`locked_until`); `dedup_key` unique among pending rows, and a pending job is not claimed while the same key holds a live lease; capped attempts, then `failed` (including a lease that expires on the last attempt) and an alert; done jobs purged (review C8, re-review A3). From `0012` (U2.12) `claim_jobs` takes a required `p_kinds` (no default, so a caller that names no kinds claims nothing): the worker claims only the kinds it has handlers for, and every other kind is held (never claimed, failed or purged, one pending row per dedup key) until a later unit adds its handler. From U3.5 the worker has a handler for every kind, and from U3.7 it registers the publish handlers (`PUBLISH_RELEASED`), which released the held publish jobs. Migration `0022` queued the first publish (`ops.publish_bootstrap()`: one `publish_vendor` per vendor with a product not retired, plus `publish_signals` and `publish_catalog`, with the handlers' dedup keys) |
| `publish_log` | One row per record change: upstream time, ingest time, publish time. `published_at` is stamped by the `publish_vendor` job once the vendor file holding the record is uploaded (or already held those bytes), for the unstamped rows of that vendor's CVEs that `publish_vendor_source` read with the records (`log_ids`; `publish_stamp`, `0019`), so a change ingested after that read waits for a file that holds it. A multi-vendor record is stamped by whichever vendor file goes up first. A descoped record (`in_scope` `none`) is in no vendor file, so its change row stays unstamped. Unique on `(cve_id, upstream_at)`, so a re-run of the same delta adds nothing; `upstream_at` is the cvelistV5 deltaLog item's `dateUpdated`. The 60-minute p95 target (D-11) is not yet read by the ops check; no unit adds it so far. When it is read, two things bias it: `published_at` is the upload time, before a later `publish_index` names the file, so it reads a little optimistic; and the first vendor publish after the U3.7 release stamps every change held since ingest began with the release time, so the window must start at the release (review r3) |
| `ingest_state` | One row per source: `cursor`, `locked_until`, `last_ok_at`. The cursor moves in the same transaction as the batch (review C9) |
| `ingest_runs` | Log only: one row per run with counts, CPU, duration and errors. Gaps here trigger the backfill |
| `ingest_issues` | The maintainer's to-do list: `unparsed_version`, `unmapped_product` (D-13), `vendor_near_miss` (D-13). Unique per issue so re-ingest does not duplicate rows (review C12). `alerted_at` for the 24-hour alert |
| `ops_status` | One snapshot row for the ops check (migration `0009`, U1.8): `generated_at`, per-source `last_ok_at` (`cvelist`, `kev`, `epss`), `failed_jobs`, `function_failures`, and from `0011` (U2.1) `unmapped_over_24h` (open `unmapped_product` issues first seen more than 24 hours ago; D-13) and `alias_reconcile_last_ok_at` (when `ops.alias_reconcile()`, the `alias-reconcile` job, last succeeded; it records the time in `ops.alias_reconcile_state` and `ops.refresh_status()` copies it; null until the first sweep), and from `0012` (U2.12) `held_jobs` and `oldest_held_at` (pending jobs of a kind the worker has no handler for; from `0022` that leaves out `renormalize_cve` and every publish kind, and the ops check fails on any, rule `held-jobs`), and from `0017` (D2) `cvelist_data_lag_seconds` (the newest deltaLog entry minus the ingest cursor, read from `stats.lag_seconds` of the newest successful non-backfill cvelist run in `ingest_runs`; null until such a run exists; `ops-status` schema_version 1.1), and from `0022` (U3.7; `ops-status` schema_version 1.2) `queue_depth` (pending jobs, any kind), `oldest_pending_at` (the oldest one's `created_at`, null when none; rule `queue-stale` fails when it is more than 6 hours older than `generated_at`, so a normal queue does not trip it; during a planned re-normalisation drain of about 3.5 hours, and during the first release drain, a job already pending when the drain starts can still pass 6 hours, so `queue-stale` and `stuck-running` can FAIL then, and the other rules still print their own lines) and `stuck_running_jobs` (running jobs whose lease expired more than 1 hour ago; rule `stuck-running`); from `0022` none of `failed_jobs`, `stuck_running_jobs`, `queue_depth` and `oldest_pending_at` counts the anon-check self-test rows (`dedup_key` `anon-check-selftest-...`), which the self-test and the worker leave running and `claim_jobs` fails when the lease expires; `purge_done_jobs` removes such failed rows after the same age as done jobs. A server older than 1.2 omits the five fields 1.2 adds (`held_jobs`, `oldest_held_at` and the three queue fields); the ops check then prints a skip line for `held-jobs`, `queue-stale` and `stuck-running`. Timestamps and counts only; no error text, job payloads or fetched free text. The pg_cron job `ops-status-refresh` runs `ops.refresh_status()` as `postgres` every 5 minutes (registered disabled; enabled after deploy). The `ops-status` Edge Function reads the row and returns nothing else (D-58, 2026-12-03) |
| `ops.publish_files`, `ops.publish_indexes`, `ops.safe_version_rows` | Publisher state (migration `0019`, U3.5), in the internal `ops` schema, closed to every API role (RLS on, no policy, no grants). `publish_files`: the newest uploaded file per `(kind, name)`, recorded only after its upload succeeded; the next `index.json` names exactly these. The record is a compare-and-set on the file the job read before its source (`publish_file_set`): if another job made a different file current since (two overlapping `publish_safe_versions` jobs for different products), the stale file is not recorded, the job fails with 40001 and its retry rebuilds from fresh data (review r3). `publish_indexes`: every recorded index (`seq`, time, paths), recorded before the index upload and pruned after 30 days; `collect_old_files` reads the live one and the last 7 days. `safe_version_rows`: one product's safe-version rows, so each `publish_safe_versions` job builds one product's table. The worker reaches them only through `service_role` RPCs (`publish_*`, `SECURITY DEFINER`), each returning one JSON value |

### 3.4 Coverage window (D-13)

A record is in scope when it names a catalog vendor (by profile pattern or known assigner, matched loosely) and either was published on or after 2024-01-01 or is in KEV. Near-misses (a vendor string close to a catalog vendor but not matched) are logged in `ingest_issues`, not dropped. Every published file and every CLI output states the window.

### 3.5 When files are republished

| Trigger | Job | Scope |
|---|---|---|
| A record is new, changed or withdrawn | `publish_vendor` | Each vendor the record names, before and after the change |
| KEV or EPSS changed for a CVE | `publish_signals` | `v1/signals.<sha>.json` only; vendor files are untouched |
| An alias is added or a `product_id` resolves (catalog seed) | `publish_vendor` | That vendor. The alias trigger only appends the vendor to `ops.alias_publish_queue`; the next `alias-reconcile` sweep turns it into the job, so the republish is not at once: the job is queued within 15 minutes (one more sweep if the insert was deferred), and the file changes when the worker drains it (migration `0011`) |
| Catalog merge to `main` (seed Action, `seed.yml`) | `publish_vendor` | Each vendor the seed changed: vendor inserted or changed (including paused), product inserted, changed, retired or un-retired, mapped alias inserted, changed or deleted. `seed_catalog` appends those vendors to `ops.alias_publish_queue` and returns them as `vendors_queued`; the next `alias-reconcile` sweep turns each into one job, as for aliases. A seed that changes nothing queues nothing. It never queues `publish_signals` (signals are per CVE, not catalog data) and never touches `jobs` (migration `0013`, U2.3). `v1/catalog.<sha>.json` follows from the `publish_vendor` job (next row) |
| Every `publish_vendor` job | `publish_safe_versions` per product of the vendor that is not retired, `publish_catalog` and `publish_signals` | Queued whether or not the vendor file changed, since a pattern or alias edit changes rows or the catalog without changing it; each job writes its file only when its bytes change (U3.5). The signals file holds only CVEs some vendor file holds, so a CVE a vendor file newly holds (a rescope) gets its KEV, EPSS and SSVC data with no `cve_signals` change (review r4). The vendor job queues `publish_index` before these, and a run stops after each heavy job, so for a while (about two minutes per product: each safe-versions upload queues `publish_index`, which the next run takes first, and a run claims a heavy job only as its first) the index can name a new vendor file next to a safe-versions file not yet rebuilt from it. A run claims `publish_safe_versions` only when no other publish or renormalize job is pending (`claimLast`, review r2), so that backlog never holds back the index or another vendor's file; it drains when the rest of the queue is empty. A re-normalisation drain is not slowed by the `publish_vendor` jobs its batches queue: `renormalize_cve` is claimed ahead of every other kind (`claimFirst`, U3.7), so those jobs run after the drain |
| `affected_entries.normalizer_version` is older than the deployed matcher | `renormalize_cve`, then `publish_vendor` | Queued in batches (review C10). Each worker run calls `queue_renormalize` with its own `NORMALIZER_VERSION` (`0012`, U2.12): one job per published CVE with an entry below that version or not an integer, never for newer entries. The job re-parses `cve_records.raw` with ingest's parser and `renormalize_cve_apply` replaces the entries as ingest does (alias triggers, issues, `publish_vendor`). A job queued for another version fails without writing; a failed job for an older version does not stop the CVE being queued for the running version, and a failed job for the same version does, unless it failed only because a worker of another version refused it. The worker claims at most 50 jobs per run (`MAX_JOBS_PER_RUN`, sized for the 2 s CPU limit). No insert into `affected_entries` may carry an integer `normalizer_version` below the highest stored one (trigger `affected_entries_version_floor`, review r3): every function that imports `NORMALIZER_VERSION` (`worker`, `ingest-cves`, `ingest-kev`) is deployed from one commit, ingest first, and the version is never rolled back (roll forward with a new number). Cleanup of failed jobs after a bump: `docs/ops/renormalize.md`. Entries already at the version, or a record withdrawn or descoped since the job was queued, are a no-op, not a failure. The worker reads the catalog once per run before it claims a job, so a failed read fails the run and charges no job an attempt. A record whose `raw_sha256` changed since the worker read it is retried, so entries from an old raw are never stamped current. `entry_sha256` hashes the affected entry with its keys sorted, so ingest and re-normalisation give the same hash for the same entry |
| Any data file changed | `publish_index` | Queued by the job that uploaded the file, and again by a later job of that file whose bytes are already current but which the live index does not name (a retry after a failed queue). Deduplicated, so one run per batch. The index is always written last, and only once `catalog`, `signals` and `safe-versions` each have a current file, since the CLI refuses an index that lacks one: until then (the first publish after the U3.7 release, or a rebuild of `ops.publish_files`) the job uploads and records nothing, and the job that makes the missing file current queues it again (review r4). The first index therefore waits for the first `publish_safe_versions` job, which `claimLast` runs once the rest of the queue is empty; it names that one product's rows, and a product with no row yet is unknown, never clear (4.2) |
| Hourly (pg_cron `publish-index`) | `publish_index` | Keeps `status.last_ingest_at` fresh when no data file changed. Registered disabled in `0019`; enabled by the release runbook after the first index is read back (U3.7, `docs/ops/publish-release.md`) |
| Daily (pg_cron `collect-old-files`) | `collect_old_files` | Deletes content-addressed files 7 days after the last index that named them. Registered disabled in `0019`; enabled by the release runbook after a Storage list and remove probe passes (U3.7) |

Publish jobs never run in two worker runs at once: each run takes the publish lock first (section 2, `worker`), so `collect_old_files` cannot race a `writeData` of another run. During a re-normalisation drain every publish kind waits for `renormalize_cve` (`claimFirst`; about 50 jobs a minute, so a 10,000-job drain holds publishing for about 3.5 hours).

A data file is written only when its content hash changes. Data files are content-addressed and never overwritten (section 4.1).

## 4. Published data contract (D-47)

All files are static JSON under a version prefix (`v1/`). The CLI and the browser page fetch whole files only; there is no query interface, so a fetch never says which product or version a user runs. Format and incremental fetch are D-53, with the owner's 2026-11-24 amendments.

### 4.1 Rules

| File | Contents |
|---|---|
| `v1/index.json` | The only file with a fixed name, served with a short cache lifetime. `schema_version`, `generated_at`, `seq` (from `publish_seq`, always rising), `rules_format` (semver), `latest_cli_version`, `coverage` (`since`, `plus_kev`), `status` (`last_ingest_at`, `ingest_lag_minutes`), `attribution`, and `files[]` with `kind`, `name`, `path`, `sha256`, `bytes` |
| `v1/catalog.<sha>.json` | Vendors, products, aliases (including out-of-scope ones), version patterns, version hints and platforms. Used to resolve CSV and console strings to products. From 1.1 (U3.11) also each vendor's `hosts` and `hardware_eol_url` and each product's `trains` (lifecycle rows, section 3.1) and `upgrade_url`; all four keys always present, `null` when not recorded (an empty `trains` or `hosts` array in the catalog is published as `null`) (D-67, D-69) |
| `v1/vendors/<vendor>.<sha>.json` | Every in-scope CVE for that vendor: id, `state` (`published` or `withdrawn`), title, dates, `filed_by`, `filed_by_vendor`, CVSS from the record, `cvss_cna` and `cvss_adp` (each `{ score, version, vector }`: of the version picked in the order v3.1, v3.0, v4.0, v2.0, the first metric whose score is 0 to 10 and whose vector parses for that version; when none of that version does, the first one with a 0 to 10 score and a non-empty vector, published as filed so the CLI marks the CVE's signals invalid (U3.7); absent when that container has no CVSS, or no metric of that version has a 0 to 10 score and a non-empty vector, which 1.0 has no way to publish; additive, D-54, 2026-12-02), `http`/`https` references, CNA entries with `product`, `default_status`, `platforms`, `rules`, `has_unparsed`, `exact_only`, ADP notes; plus `unmapped_products[]` (D-13). Changes only when rules or records change |
| `v1/signals.<sha>.json` | KEV, EPSS and SSVC per CVE (D-54), for the CVEs the vendor files hold (in scope, with a CNA entry of a catalog vendor). Changes daily |
| `v1/safe-versions.<sha>.json` | Section 4.2 |

The JSON Schemas in `schemas/v1/` are the normative 1.x shape of each file and of the CLI output (U3.4); where this table is shorter, the schema decides. The schemas also fix the key names the table gives in prose, for example the top-level lists (`cves`, `rows`, `vendors`), `published_at` and `updated_at`, KEV `date_added` and `due_date`, and the CLI header's `cli_version` and `data.seq` and `data.age_minutes`. Beyond the fields named above, 1.0 requires: `coverage` in the catalog, vendor, signals and safe-versions files; `vendor` (the slug) in a vendor file; `profile` per vendor and `reason` per out-of-scope alias in the catalog; in the CLI output, `devices[]` with `counts` (`affected`, `unverified`, `not_affected`, `not_listed`), and `vendor`, `product` and `version` on every device and row (client and device names stay optional, D-66). Vendor entries always name a `product`; an unmapped product string goes in `unmapped_products[]` as `{ product_raw, cves[] }`, not in `entries[]`. ADP notes are `{ container, vendor_raw, product_raw, default_status, rules }` as generated: the ADP entries of the record whose vendor string (trimmed, any case) is one the record's CNA entries for that vendor use. A withdrawn CVE carries no entries, no ADP notes and no CVSS (the single set is `null`, `cvss_cna` and `cvss_adp` absent). Every catalog vendor is published whatever its `status` (`pilot`, `supported` or `paused`); `status` has no publishing meaning in 1.0. SSVC fields in the signals file may be `null` (not assessed), and so may a KEV entry's `due_date` and `ransomware`. `ransomware` is `true` for CISA's "Known" and `false` for "Unknown" (CISA never states "not used"); `null` means the value was not given or could not be read. Data files carry no `generated_at`, so their hash changes only when their content does.

Data files are content-addressed (`<sha>` is the first 16 hex characters of the file's SHA-256), immutable and served with a long cache lifetime. The worker writes every data file before the index that names it, so an index never points at a file that is not there yet.

The CLI keeps a local copy. Each run it fetches `index.json` (conditional on `ETag`) and then every file whose `sha256` differs from its copy. It always fetches every vendor file, not only the vendors in the inventory, so the request pattern reveals nothing about what the user runs. There is no per-vendor option. Every `files[].path` of a kind the CLI fetches (`vendor`, `catalog`, `signals`, `safe-versions`) must match `^v1/(vendors/[a-z0-9-]+|catalog|signals|safe-versions)\.[0-9a-f]{16}\.json$` or the sync fails, so a hostile index cannot write outside the data folder. From U4.3, an entry of a site-only kind (`texts`, `model-text`; Phases 6 and 7) is skipped: never fetched, and the sync does not fail (D-53, 2026-12-02). An entry of a kind the CLI does not know is skipped the same way, with a warning, so a later 1.x kind does not break released CLIs (D-47). An index that lists more than 1,000 files, or whose fetched data files add up to more than 256 MiB, fails the sync.

Sync fetches `index.json` first, then the data files one at a time in the order `index.json` lists them, so the order cannot put the user's vendors first. Parallel fetches are ruled out for v1 because their order would vary; the U4.11a privacy recorder enforces this order (2026-12-07, PR #69 review r5).

Sync checks:

| Check | Result |
|---|---|
| A hashed file returns 404 | Refetch the index once, then treat as a mismatch |
| A file's hash does not match the index, after one retry | That vendor's devices are `unverified` ("data out of sync"); for catalog, signals or safe-versions, exit 2 |
| `index.json`'s `seq` is lower than the local copy's | Refuse the index and keep the local copy; warn (rollback, D-59) |
| A CVE in local history is missing from a newer vendor file | `unverified` ("record missing from published data"); withdrawn records are never deleted, so this should not happen (D-59). It does happen, and stays, when a record leaves the vendor's file for good: its newer version names no catalog vendor (`in_scope` `none`) or no longer has a CNA entry of that vendor; the device stays `unverified`, never silently clear. If the previous held copy cannot be read, warn that vanished CVEs cannot be listed |
| A vendor in the local copy is missing from a newer `index.json` | Every CVE its held file named is `unverified` ("record missing from published data"); warn, naming the vendor (D-59) |
| `status.last_ingest_at` is more than 24 hours old, or more than 24 hours in the future | Exit 2 ("data is stale", or staleness cannot be checked) |
| `latest_cli_version` is newer than the CLI | Print an update notice; carry on. The worker publishes the `CLI_VERSION` of the source it was deployed from, so it is redeployed only after that version's binaries are released (review r3) |

Contract rules:

- Every file, and the CLI's own output, carries `schema_version`. Within `1.x` only fields are added; anything else is `v2/`.
- Consumers ignore unknown fields and unknown enum values, **except** in the verdict path: a rule kind, status, comparison or vendor profile id the CLI does not know makes that entry `unverified` for every device of that product ("update the CLI"). Ignoring it would be a silent "not affected" (D-22). The matcher's fallback to the generic profile for an unknown id applies only on the server. A rule key the CLI does not know counts as an unknown comparison (it could change how a bound compares), so adding a rule field turns that entry `unverified` for older CLIs; fields that do not affect a verdict go on the entry, not the rule. A rule or entry the CLI cannot read (wrong types, an exact rule with no version, a range with no comparable bound) is `unverified` the same way (U3.3).
- A withdrawn CVE stays in its vendor file with `state: "withdrawn"`. The CLI moves any local match to withdrawn in its history.
- The matcher carries two versions (D-47, 2026-11-24). `normalizer_version` changes on any normalisation change and only triggers re-normalisation on the server. `rules_format` is semver; its major changes only when an older evaluator would misread the rules or profiles. If the CLI's `rules_format` major is lower than `index.json`'s, the CLI reports every device `unverified` ("update the CLI") rather than matching with rules it may not understand.

### 4.2 Safe-version table (D-39 (1))

One row per product and release train, built by `buildSafeVersionTable` in `packages/matcher/src/safe-versions.ts` (U3.6). The train is `trainOf(product, version)` in `packages/matcher/src/train.ts`: the first two dot-separated numeric components as written, after the product's version pattern (D-22) and the vendor profile's cleaning ("7.10.1" is train 7.10, never 7.1; "23.05.1" is 23.05). A version the pattern rejects, or a product with no pattern, has no train.

| Field | Meaning |
|---|---|
| `product`, `train` | Which line of firmware |
| `lowest_clear` | The lowest version in this train from which `evaluate()` finds no CVE `affected` or `unverified`, for a device with no platform, a platform an entry names, or a platform no entry names, and with no qualifier, a qualifier a rule names, or one no rule names; or `null` |
| `lowest_clear_kind` | `first_fixed` (an exclusive bound: this exact version is clear) or `later_than` (an inclusive bound: any version after this one), as in section 5.1; `null` when no version is given |
| `status` | `clear_from` (a version is given), `no_fix` (a CVE with no fixed version in this train), `enumerated_only` (only exact versions listed, so nothing can be called clear), `unparsed` (data we could not read), `unmapped` (vendor has unmapped product strings), `no_data_in_window` (no CVE in the coverage window lists this train as affected or unknown; not a claim that it is clear), `pattern_not_set` (the product has no version pattern yet, so no version can be checked; added in U3.6) |
| `cves`, `not_listed` | How many CVEs decided the row; how many did not mention this train |
| `as_of`, `coverage` | Data date and window |
| `eol` | From 1.1 (U3.11, D-67), optional: `{ status, eol_date, source_url, as_of }` copied from the product's catalog lifecycle row for this train, or from its `"*"` row, which applies to every train. Absent when neither exists; a reader shows a missing `eol` as unknown, never supported. Display only: it never changes `status`, `lowest_clear` or the counts. The reader decides what to show with `eolDisplay(eol, today)` (`packages/display/src/eol.ts`) on its own clock: `end_of_life` when the row says so or `eol_date` has passed; a row whose `as_of` is more than 12 months old is stale, and a stale `supported` row reads `unknown (stale)`; an unrecognised `status` reads unknown |

When several causes apply, the first in this order wins: `unmapped`, `pattern_not_set`, `no_data_in_window`, `unparsed`, `no_fix`, `enumerated_only`, then `clear_from`. A version is given only after the matcher's own `evaluate()` passes it against every CVE for the product, with no platform and with a platform no entry names, and, when any rule carries a qualifier (QNAP "QTS", "QuTS hero"), with no qualifier, each qualifier a rule names and one no rule names. The probes are the version itself for `first_fixed` and the next version for `later_than`; every rule bound that lies above it in the train by position, even one that fails the version pattern, since "7.0.7.0" equals an installed 7.0.7; and, where they pass the pattern, the start and end of each wildcard listing ("9.18.3.x" holds 9.18.3 up to 9.18.4), the versions just above the given version, each bound and each wildcard end ("7.2.6.1", "7.2.7" or "7.2.6-1" above "7.2.6", and the next version at each part from the third, so "9.18.5" above "9.18.4.999"), where an entry falls back to its default, and the shorter forms of each bound, as written or with their parts joined by "." or "-", since an installed "9.18.6" is `unverified` against a "9.18.6.2" bound and "7.0.6-1" against "7.0.6.1-100". If that check finds `affected` the row is `no_fix`, and if it finds `unverified` the row is `unparsed`. Also `unparsed`: an entry read with another vendor profile than the product's (it may not order a decorated form the pattern admits, such as "26.07.2-RELEASE"); a bound at or above the given version that lies in the train by value but is spelled as another train ("7.04.6" in train 7.4); a train-scoped statement (D-24) that literally covers a train no statement names; and a caller-supplied train that is not two numeric components. Also `enumerated_only`: a record filed by someone other than the vendor that lists only exact versions (D-26). Its catch-all makes every other version `unverified`, so it blocks every train of the product, including trains it does not list, and counts in `cves` for each of them. Within one CVE it outranks a fix in the train. A status-unknown catch-all from any other source stays `unparsed`. The probes are complete only while every catalog version pattern admits a pattern-passing bound with its later parts set to zero ("9.18.5.000" for "9.18.4.999"). A pattern that forbids zeros in a part would need more probes. A bound with too many parts to list its shorter forms makes the row `unparsed`.

Rows exist only for trains a rule bound names and for the trains the caller passes (`knownTrains`). A range such as "0 to before 26.07.1" also covers 25.07, which gets no row unless the caller names it. A missing row says nothing: consumers treat a train with no row as unknown, never as clear. The publisher passes every train it knows: each catalog lifecycle row's `train` other than `"*"` (U3.11), so each gets a row and its `eol`. A catalog train key must be what `trainOf` returns for a version in that train (F-08; `scripts/check-train-keys.ts`, tested over every catalog file).

Wording is fixed: the public name is "lowest version with no listed CVE" (D-68), never "safe". `not_listed` counts as "not mentioned", not clear (D-21).

### 4.3 CLI output

Per client, one JSON file and one CSV file. Each row is one device and one CVE whose verdict is `affected` or `unverified`, with `verdict`, `reason`, `note`, `fix`, `priority`, `priority_reasons`, `change` (`new`, `verdict_changed`, `priority_changed`, `record_updated`, `withdrawn`), `first_seen`, `acknowledged_at`. A verdict that covers the whole device (an unmapped product string with no CVE list, D-13; data out of sync; a rules format too new) is a row with `cve` null and the reason. Input rows that map to no device (a row error, a product not in the catalog, an ambiguous or out-of-scope product) go in the top-level `input_rows` list, each with `line` (a required integer in 1.x: the CSV line, and a later console connector's rows will carry a row index), `verdict` and `reason`, so none is dropped (rule 2). Each device also carries counts for all four verdicts, including `not_listed` (D-21). The file header carries `schema_version`, `generated_at`, data `seq` and age, `rules_format`, the CLI version, coverage and attribution.

| Exit code | Meaning |
|---|---|
| 0 | Ran; nothing new at `act` |
| 1 | Ran; at least one new or changed `act` item, or new `unverified` item |
| 2 | Could not run (bad input, no data, data older than the stale limit) |

## 5. Matching

Implemented in `packages/matcher`. Read `src/types.ts` first.

1. `normalizeEntry(cnaAffectedEntry)` returns rules. Each rule is one of `range`, `exact`, `all`, `unspecified`, `unparsed`.
2. `evaluate(entries, { version, platform?, qualifier? })` returns a verdict:

| Verdict | Meaning | In CLI output |
|---|---|---|
| `affected` | A rule with status affected contains the version, or the vendor default is affected and no fixed version matched | Yes |
| `unverified` | A rule could not be parsed, the version could not be compared or fails the product's pattern (or the product has no pattern yet), the platform is ambiguous, the train was not mentioned (D-24), the record is exact-only from a non-vendor filer (D-26), or the product string is not mapped (D-13) | Yes |
| `not_listed` | Outside every stated rule and the vendor declared no default | Counted per device, with drill-down; never called noise (D-21) |
| `not_affected` | The vendor says so | Counted; the only verdict "noise removed" counts |

### Matcher changes owed

None of these are built. Each needs fixtures and a `normalizer_version` bump.

| Change | Source | Phase |
|---|---|---|
| Export `NORMALIZER_VERSION` (bumped on every normalisation change) and `RULES_FORMAT` (semver; major only when an older evaluator would misread rules or profiles) | review C2, D-47 | 2 |
| A hit on a status-`unknown` rule is `unverified`; a wildcard upper bound (`7.0.*`) is a train prefix; a non-empty `changes` array or unknown `versionType` is `unparsed` | review C1 | 2 |
| Version pattern per product; a version that fails it, or is over 64 characters, is `unverified` ("version format not recognised"); a pattern that does not compile, quantifies a group containing a quantifier or a `|` with anything but `?` (`*`, `+` and `{n,m}` are refused; `?` is allowed), uses a lookaround or a backreference, is over 200 characters, or allows over 10,000 backtracking choices (the product of quantifier and alternation choices, `?` counting 1 plus its operand's choices, unbounded quantifiers counting 65) is `unverified` ("version pattern could not be read"), and the catalog lint fails it too; a version less precise than a rule bound is `unverified` only where the verdict would be `not_affected` or `not_listed` (extra all-zero bound tokens do not count) | D-22 | 2 |
| SonicWall asymmetric train scoping: below the lowest or between stated trains is `unverified` | D-24 | 2 |
| Exact-only record from a non-vendor filer makes other versions `unverified`. Check CVE-2026-92182's `defaultStatus` first; `own_filer_org_ids` is seeded for all seven vendors (U2.4, #103) | D-26, review C4 | 2 |
| Platform from the catalog's closed list; a platform matching no entry while model-specific entries exist is a note, and a differing verdict is `unverified` | D-25, review C3 | 2 |
| Unknown rule kind, status or profile id from published data is `unverified` | D-47, section 4.1 | 3 |
| Fix hints | section 5.1 | 4 |
| Safe-version computation per train | D-39 (1) | 3 |

Property check (D-45): no `not_affected` or `not_listed` may come from an entry with unparsed data.

### 5.1 Fix hint

When the matching rule has an upper bound: an exclusive bound (`< 4.3.24`) gives `fix.kind = first_fixed`, `fix.version = 4.3.24`. An inclusive bound (`<= 7.4.12`) gives `fix.kind = later_than`, `fix.version = 7.4.12`. Enumerated versions give no hint.

### 5.2 Known gaps (D-49)

Stated on the coverage page and in launch notes, not coded around yet:

- Fortinet "all versions" ranges freeze at the newest release when the record was filed.
- Flaws in bundled components (OpenSSH, OpenSSL, FreeBSD) are filed against the upstream project, not the appliance.

## 6. Priority (D-34)

Computed in the CLI from published signals and the user's own tags (D-48). If the signals file is missing, stale or fails its hash check, priority is "unknown (signals unavailable)", never a lower level; signals never change a verdict (D-54). A fixed table, evaluated top to bottom, first match wins. Applies to `affected`; for `unverified` the same table runs but the result is always `check`, with the would-be level in `priority_reasons`.

The table was adopted on 2026-12-02 with three amendments (D-34) and is built in Phase 4 (the pilot is skipped, 2026-12-07; it ships as the provisional v1 thresholds). It reads KEV, EPSS, CVSS and the SSVC fields from CISA's ADP container (Exploitation, Automatable, Technical Impact), all from the signals and vendor files, plus the device's internet-facing tag.

| # | Condition | Priority |
|---|---|---|
| 1 | In CISA KEV, or SSVC Exploitation = active | `act` |
| 2 | Device is internet-facing and Automatable = yes and Technical Impact = total | `act` |
| 3 | Device is internet-facing and EPSS >= 0.10 | `act` |
| 4 | Automatable = yes, or Exploitation = poc, or EPSS >= 0.04, or (network-reachable with no login, CVSS AV:N and PR:N, and CVSS >= 7.0) | `schedule` |
| 5 | Anything else | `track` |

Rules around the table:

- **Untagged device.** A device with no internet-facing tag is treated as internet-facing, and `priority_reasons` says so. Only an explicit "no" turns rows 2 and 3 off.
- **Missing SSVC.** A record with any SSVC field missing shows "not assessed" and takes the higher of this table and the 2026-11-24 table below. A missing field never matches a row on its own.
- **CVSS.** Read from the vendor file's `cvss_cna` and `cvss_adp` objects (section 4.1). Each holds a metric of the first version its container has in the order v3.1, v3.0, v4.0, v2.0 (CISA-ADP only for `cvss_adp`): the first valid one of that version, or, when none is valid, a malformed one as filed, which makes the CVE's signals invalid (section 4.1). Where the CNA and CISA ADP scores differ, the more severe is used, and the attack vector and privileges come from that same vector; on a tie, CNA is used. With only one, that one is used. A v2.0 vector has no PR metric, so it never matches "no login". This is the order the measured counts used (`docs/research/scripts/priority_table_recheck.mjs`).
- **Urgent.** A row 1 item carries an "urgent" badge when the device is also internet-facing, or the CVE is Automatable = yes or Technical Impact = total. It is a badge, not a level. An `unverified` item keeps the badge of its would-be level, while its level stays `check` (the maintainer decided, 2026-12-11).
- **KEV with no due date.** A KEV entry whose `due_date` is null is still in KEV: row 1 applies as with a date (`act`), `priority_reasons` adds `kev_no_due_date`, and "no due date" is shown where the due date would be. No date is derived. A `ransomware` of null reads as not known ransomware; it is a display flag and never changes the level. A due date that is neither null nor a real YYYY-MM-DD date is still "unknown (signals invalid)" (the maintainer decided, 2026-12-12).
- **Sort.** Within a level, KEV items sort by KEV due date, earliest first, then KEV items with no due date, and show KEV's ransomware flag. Device criticality (D-55) is a sort key, not a row.
- **CLI adapter (U4.18).** `packages/cli/src/priority/adapter.ts` feeds P1 (`packages/display/src/priority.ts`). A signals file that the shared loader refuses, has no `cves` list, or holds an entry with no valid CVE id gives "unknown (signals unavailable)" for every item. A CVE with no entry, or an entry without `kev`, `epss` or `ssvc`, has those signals absent, not zero. A bad value for one CVE (EPSS, KEV, CVSS, or an SSVC entry that is not an object or has a field that is neither a string nor null), or two entries for one CVE that disagree, gives "unknown (signals invalid)" for that CVE only. A KEV entry with `due_date` or `ransomware` null is passed through as null (see "KEV with no due date"). Each device tag stands alone (csv-spec section 5): an invalid tag is dropped, the other is kept, and `device_tag_invalid` is added.

The 2026-11-24 table is kept only as the floor for records with missing SSVC. It uses the same CVSS choice and the same internet-facing rule:

| # | Condition | Priority |
|---|---|---|
| 1 | In CISA KEV | `act` |
| 2 | Device is internet-facing and (EPSS >= 0.10 or CVSS >= 9.0) | `act` |
| 3 | Device criticality is 3 (high) and CVSS >= 9.0 | `act` |
| 4 | CVSS >= 7.0 or EPSS >= 0.10 | `schedule` |
| 5 | Anything else | `track` |

`priority_reasons` records which inputs fired, for example `["kev", "internet_facing"]`. Values: `kev`, `kev_no_due_date` (the KEV entry has no due date; the level is the same as with a date), `ssvc_active`, `ssvc_poc`, `automatable`, `total_impact`, `epss_0.10`, `epss_0.04`, `network_no_login_cvss_7`, `internet_facing`, `internet_facing_assumed` (no tag), `ssvc_not_assessed`, `floor_2026_11_24` (the floor set the level), `cvss_adp` (the ADP score was used), `would_be_act`, `would_be_schedule` and `would_be_track` (an `unverified` item's would-be level), `signals_unavailable` (signals file missing, stale or failing its hash), `signals_invalid` (this CVE's signals entry is malformed; the level is "unknown (signals invalid)"), `status_unrecognised` (an item status other than `affected` or `unverified`; the level is `check`) and `device_tag_invalid` (an invalid device tag; the device ranks as untagged) (the last seven added with P1, PR #41, 2026-12-03). The thresholds are a first guess (Q-02), revisited after launch feedback (no pilot, 2026-12-07).

## 7. CLI (Phase 4 onward)

Packaging: one binary per OS that needs nothing installed (D-51). Releases are built only by tagged CI runs and published with `SHA256SUMS` and GitHub artifact attestations. The binary's network access is limited to the data host and the chosen console hosts. Download counts come from GitHub release statistics (D-49).

| Command | Does |
|---|---|
| `sync` | Fetch `index.json` and changed files into a local data folder (section 4.1) |
| `check --inventory <csv>` | Sync if needed, resolve devices, match, prioritise, update history, write per-client output, set the exit code |
| `check --connector <name>` | Same, reading devices from a vendor console (Phase 5) |
| `ack <client> <device> <cve> [--note <text>]` | Mark a match acknowledged in local history, with the date and an optional one-line note (at most 1000 characters). Client and device compare by the inventory's key rule. Exit 1 for bad usage or a client, device or CVE that is not in the history (never a silent no-op); exit 2 when the history file cannot be read or written |
| `safe-versions` | Print the safe-version table (section 4.2) from the local copy, one line per product and train, worded "lowest version with no listed CVE" (D-68). Exit 2 and no table when there is no synced data, the data is stale (older than 24 hours), the table is out of sync, missing or malformed. Prints a warning line when the table's earliest `as_of` is more than 24 hours before, or more than 24 hours after, the index's `last_ingest_at`; the first warning holds only if the publisher moves `as_of` on every rebuild of the table (U3.5). Prints "the window differs between rows" in place of the window when a row's own `coverage` differs from the top-level one. Takes no arguments and does not fetch |

### 7.1 Inventory

| Source | Notes |
|---|---|
| Canonical CSV | Columns per D-55: `client`, `device`, `vendor`, `product`, `version` required; `model`, `internet_facing`, `criticality` optional. A published, versioned CSV spec covers encoding, headers and allowed values. Row errors name the line and are reported, never skipped. Vendor and product strings resolve through `catalog.json` aliases |
| Console connector | Reads the MSP's own vendor console with their read-only key. Deferred to after v1 (D-39, 2026-12-07); v1 is CSV only. First connector is WatchGuard, Meraki second (no pilot). See `docs/research/console-apis.md`. Console firmware labels (for example Meraki `wireless-25-14`) need a per-vendor mapping to CVE versions. A console sees only part of the estate (WatchGuard: devices in WatchGuard Cloud; UniFi: consoles the key owner owns or is super admin on), so the output states scope per client account: accounts seen and devices returned. Devices returned with no firmware, or not cloud-managed, are `unverified`. At startup the connector asks the console what the key can do and refuses to run if it can write, unless the user passes an explicit override flag. Each connector talks only to the vendor's fixed API hosts; there is no user-set base URL (D-57) |
| Safe-version table | Needs no inventory at all |

A device the CLI cannot resolve to a catalog product and a version that passes the product's pattern is `unverified`, with the reason. It is never dropped.

### 7.2 Local state

Per client: first seen, verdict and priority changes, and acknowledgements for each device and CVE (D-35). Client names come from untrusted CSV or console data, so state and output file names are a slug of the name with a collision check; the real name is kept inside the file. Format is D-56. Data, state and the key file live in per-user directories (`%LOCALAPPDATA%\<name>` on Windows, XDG directories on Linux, `~/Library/Application Support/<name>` on macOS); on Unix, files are 0600 and folders 0700; on Windows they rely on the profile's ACLs, and the docs say so. The history is the evidence trail for "identify and rank" requirements (Q-04).

As built (U4.6, `packages/cli/src/state.ts`):

- **File.** `<state>/<slug>.json`, `schema_version` 1.0 (D-47: unknown fields are kept on rewrite; a newer major is refused, not rewritten). The slug is ASCII letters, digits and `-`, at most 40 characters, never a Windows device name; the file keeps the client's first spelling and its key, and a different client whose slug is taken gets `<slug>-2.json` and on. Per device (by the inventory key) and CVE: `verdict`, priority level, the record's `updated_at`, `first_seen`, `last_seen`, `withdrawn_at`, `acknowledged_at`, `note` and a dated event list. A device unverified as a whole has an entry with `cve` null per reason code.
- **Change values** (section 4.3), in this order: `new` (first time affected or unverified; for a device-level row, also when it was absent in the client's last run), `verdict_changed` (also to `not_affected` or `not_listed`, and when a withdrawn CVE is published again), `priority_changed` (the level), `record_updated` (the record's `updated_at` moved). `withdrawn`: a CVE that any local vendor file publishes as withdrawn gets `withdrawn_at` and is kept, never deleted. An acknowledgement is not a change.
- **Write.** `check` computes the rows first and saves only after the output was written. Each save writes a new 0600 temp file in the state folder, fsyncs it and renames it over the file, retrying a few times when Windows reports the file busy; the current file, if it is a good one, is first saved the same way as the one `.bak`. A file changed by another run since it was read is not overwritten.
- **Unreadable file.** The `.bak` is used with a warning; if it is unusable too, the run stops with exit 2 and the file is left as it is. It is never replaced by an empty history (rule 2). Messages name the CSV line of the client's first device, not the client.
- **Permissions.** A missing state folder is made 0700. An existing one, such as a `--state-dir` the user chose, is never chmodded; on Unix a folder or state file readable by group or others gives a warning on every run. On Windows nothing is checked: the files rely on the profile's ACLs under `%LOCALAPPDATA%`.

## 8. In-browser page (Phase 6)

A static page on Netlify. It fetches `index.json` and every vendor file whatever the user picks, so the set of files fetched does not depend on the device list. It runs `packages/matcher` in the tab, and keeps the device list in a file the user saves and reopens. No inventory leaves the browser; there is no upload endpoint to send it to. A coverage page beside it shows vendors, the coverage window, accuracy per vendor (D-45) and the known gaps (section 5.2).

## 9. Security

The server holds no user data. What is sensitive now lives on the user's side, so most rules are about what the CLI and the browser page must never do.

**User side**

- Inventory, local state and output files are sensitive: they list what each client runs and what is unpatched. They live only on the user's machine. The CLI writes them with user-only permissions where the OS supports it, and the docs say so.
- The CLI and the browser page never send inventory, versions, client names or device names anywhere. No telemetry. The CLI's `User-Agent` carries only its own version.
- Console API keys are read from an environment variable or a file readable only by the account running the CLI. They never appear in logs, output, state, error messages or test snapshots. Connectors refuse a key that can write unless overridden, and talk only to pinned vendor hosts (D-57). The docs tell users how to create a read-only credential (WatchGuard has one; Meraki needs a read-only admin).
- Data from consoles (device names, model strings) is untrusted input, like CVE data.

**Published data**

- CVE records, KEV, EPSS and console responses are untrusted. They are parsed, never executed, and never treated as instructions.
- Only `http` and `https` reference URLs are kept; others are dropped at ingest (review C23).
- CLI CSV output neutralises cells starting with `=`, `+`, `-`, `@`, tab or carriage return, so a hostile CVE title cannot become a spreadsheet formula. JSON output holds plain strings.
- The browser page renders CVE text as text only: no `dangerouslySetInnerHTML`, a strict Content Security Policy, and `connect-src` limited to the data host.
- A hostile-record fixture test covers all three.
- Integrity (D-59): the CLI checks each file against the `sha256` in `index.json`. That catches corruption, not a compromised host. Signing is cut from v1: anyone who could replace files on the host could also replace the index, so signing only helps once the signing key lives off the host. Two cheap checks use the CLI's history instead: an index whose `seq` goes backwards is refused, and a CVE that vanishes from a vendor file is `unverified` (section 4.1). The real defence is keeping the service role key scarce (D-58). Revisit signing at Phase 7.

**Server**

- Row-level security is on for every table with no policies at all (D-42; the 2026-11-25 ops-role policies were dropped on 2026-11-26). All privileges on `public` tables, sequences and functions are revoked from `anon` and `authenticated`, with default privileges to match, and EXECUTE on future functions is revoked from PUBLIC globally (review C24, re-review A4). A CI test with the anon key reads, inserts, updates and deletes on every table, calls every function through RPC, and uploads or overwrites an object in the data bucket; it expects every attempt denied.
- The data bucket is public-read with no insert, update or delete policies; only the service role writes to it.
- The service role key can rewrite every published file, so it is kept scarce (D-58). It lives in Supabase Edge Function secrets and in one GitHub environment, `supabase-prod` (deployment branch `main` only; the owner is a required reviewer since the repo went public; D-58, 2026-12-07), used by the manual backfill and the catalog seed Action (D-58 lists every job that may use it). The ops check uses no database credential (the `ops-status` Edge Function takes no auth, answers `GET` only and returns one stored snapshot row of timestamps and counts; D-58, 2026-12-03). Actions are pinned to commit SHAs. The key never reaches the browser or the CLI. A CI step scans the CLI binaries (Phase 4) and the web bundle (Phase 6) for the key and any `SERVICE_ROLE` variable.
- The `public` schema stays exposed to the Data API so Edge Functions and CI use supabase-js with the service role key (`claim_jobs` over RPC). The anon-key test covers REST, RPC, `/graphql/v1` and Storage. No `postgres` connection string is stored in Edge Function secrets or CI, and no custom Postgres LOGIN role exists: Supabase's pg_net setup gives PUBLIC full DML on the `net` queue tables and execute on its functions, which `postgres` cannot revoke, so any LOGIN role would inherit them (D-42, D-58, dated lines 2026-11-26). Hosted Auth signup is turned off before H1 (K-AUTH), and H4 checks that signup returns `signup_disabled`.
- The data host must send CORS headers allowing the browser page's origin, and cache headers suited to a short-lived `index.json` (part of the D-50 verify list).
- Edge Functions accept only calls carrying a dedicated shared secret header, stored in Supabase Vault and read by pg_cron, never written in plain text into `cron.job` (review C20). The one exception is `ops-status`, which is public by design: no auth, `GET` only, one snapshot row of timestamps and counts (D-58, 2026-12-03).
- Download counts (D-49) are GitHub release statistics for the CLI only. There is no counter endpoint and no CLI ping.

## 10. Not in v1

Server-side watchlists, tokens, feeds or any write endpoint (D-38). Sign-in and email. Webhooks, Slack, Teams (D-48). A hosted push feed. SBOM or package matching. General-purpose Linux. Scraping vendor advisories. Any model in the verdict path. npm/JSR publishing of the matcher by launch (U7.5) (D-48; follows from the pilot skip, 2026-12-07). Signed data files.
