# Backfill and recovery (U1.7, D-44)

The database holds only public data that can be rebuilt from cvelistV5 (D-38). Supabase Free had no backups, so recovery was planned as a re-run of the backfill (D-44). Since 2026-12-16 the project is on Pro, where Supabase also keeps daily backups; the backfill stays the documented recovery. The backfill is `scripts/backfill.ts`, run by hand through `.github/workflows/backfill.yml`.

## When to run it

- First load of the coverage window (K-BACKFILL): `--from 2024-01-01 --to <yesterday>`.
- The database was lost, reset or restored from nothing: run the migrations, seed the catalog (`seed.yml`), let `ingest-cves` run once, then backfill the whole window.
- The scheduled ingest was stopped longer than the deltaLog covers (about 30 days, `docs/research/deltalog-schema.md`), or `ingest_runs` shows a gap the ingest did not catch up: backfill the missing days.
- A record you expect is missing and you want it reloaded: backfill the day it was published.

It is safe to run more than once: a record already stored with the same content is left alone (same rows, same ids, no new jobs).

## Before you run it

1. `ingest_state` must have a `cvelist` cursor, so `ingest-cves` must have run once. The backfill refuses before any write when there is no cursor yet, because it never sets one.
2. The catalog is seeded. A vendor added to the catalog later needs a new backfill for its past records.

## How to run it

GitHub, Actions, "Backfill CVE records", Run workflow on `main`, with:

- `from`: first day, `YYYY-MM-DD`, UTC.
- `to`: last day, `YYYY-MM-DD`, UTC, inclusive.

The job runs in the `supabase-prod` environment (the only place the service role key is), downloads the newest cvelistV5 release's midnight baseline zip, and runs:

```bash
npx tsx backfill.ts --from <from> --to <to> --dir <baseline>/cves
```

Locally, against a scratch stack (never the hosted project from a laptop: the key stays in `supabase-prod`):

```bash
SUPABASE_URL=http://127.0.0.1:<port> SUPABASE_SERVICE_ROLE_KEY=<local key> \
  npx tsx scripts/backfill.ts --from 2026-10-01 --to 2026-11-24 --dir <cvelistV5>/cves
```

Optional: `--batch-records N` (default 50) and `--batch-bytes N` (default 4,000,000).

A record is in the window when its `cveMetadata.datePublished` falls in `[--from 00:00Z, the day after --to 00:00Z)`. A REJECTED record that was never published has no `datePublished` and is in no window.

## What it does

Before the first batch it reads the ids of every stored record once. Then, for each batch of records (ascending CVE id):

1. It takes the ingest lock with `ingest_cvelist_start`, as the scheduled `ingest-cves` run does, so the two never write at the same time. If the scheduled run holds the lock, it waits 15 s and tries again, at most 20 times, then fails without writing.
2. Under the lock it reads the `finished_at` of the newest `ok` `cvelist` run in `ingest_runs` that has no `stats.backfill` (the last live ingest; null if there is none), and the stored `record_updated_at` of the batch's records. A file older than the stored row is not sent (`skipped_newer`): an old baseline never undoes a newer ingested version.
3. It calls `ingest_cvelist_apply` with `p_cursor_from` equal to `p_cursor_to`, both the cursor that start returned. **The deltaLog cursor never moves**: the scheduled ingest carries on from where it was. The apply clears the lock.
4. The apply sets `last_ok_at` as an ingest run does. The backfill puts back the value from step 2, but only while `last_ok_at` still equals its own run's `finished_at`; if a scheduled ingest has finished since, its value stays. So **a backfill never reads as a healthy ingest** to the lag alert (U1.8). The value comes from `ingest_runs`, not from `ingest_state.last_ok_at`, because the latter can hold a backfill's own stamp after a lost apply response or a killed run. It equals the live run's `last_ok_at` exactly: `ingest_cvelist_apply` sets both with the same `now()` (0007).

Rows are built by the ingest-cves parse (`supabase/functions/ingest-cves/parse.ts`, imported, not copied), so a backfilled record and an ingested one are the same rows. Out-of-scope records are sent as descoped rows, as ingest-cves sends them, but only when their id is stored: for any other id the apply would change nothing. Most of a window is out of scope, so on a fresh database most batches would carry nothing; a batch with no rows and no issues is not applied, which keeps the lock free for the scheduled ingest. Two differences, on purpose:

- No `publish_log` rows (`p_changes` is empty): the D-11 latency figure measures upstream changes, and a backfill is not one.
- Each batch's `ingest_runs` row has `source = 'cvelist'` and `stats.backfill = true`.

Records published before 2024 are stored only when they are already stored (as KEV records); after a full rebuild, run the KEV ingest too.

## Output

Per batch, a `backfill: batch N applied ...` line naming the first and last CVE id. At the end, one `backfill: vendor <slug> <n>` line per vendor (records in the window with a CNA entry matched to that vendor) and `backfill: OK {...}` with the counts: `scanned`, `in_window`, `stored`, `withdrawn`, `out_of_scope` (all out-of-scope records in the window, sent or not), `invalid`, `skipped_newer`, `batches`, `written`, `skipped`, `per_vendor`.

A malformed or oversized file, or a published record with no valid `datePublished`, is logged by CVE id, sent to `ingest_issues` as `invalid_record` and counted in `invalid`. A file whose name is not `CVE-<year>-<n>.json` is only logged and counted in `invalid` (it has no CVE id, so no issue row; the directory source does not yield one). The run goes on and exits 0; check `invalid` and `ingest_issues`.

Record text is never printed. The key is never printed: it is redacted from every message, including database error bodies.

## When it fails

The run exits 1 and prints `backfill: failed: stopped in batch N (the last applied record is CVE-...)`. Each failed attempt marks its `ingest_runs` row failed and releases the lock.

- A network error, HTTP 429, 5xx or SQLSTATE 40001 is retried up to 3 times per batch, 2 s and 4 s apart, from a new start.
- Any other error (a 4xx, a refused record) fails at once.
- A seed that changes a `kev_attributions` or `unverified_overrides` row while the backfill runs makes every later batch fail with 40001 ("the attribution rows changed"): the backfill reads the catalog once, so its retries carry the same old rows and the run stops. Run it again; the new run reads the new rows.

To resume, run the same workflow with the same `from` and `to`. Batches already applied are unchanged rows and write nothing again; only in-scope records and stored out-of-scope ones are sent again, so a re-run costs about as many batches as there are in-scope records, not the whole window.

If the run fails with `putting back ingest_state.last_ok_at failed`, the batch was applied but `last_ok_at` may read as fresh until the next scheduled ingest run sets it; the lag alert can miss a stalled ingest for that time. The same holds when the run was killed (job cancelled, runner lost) between an apply and its restore. Run the same command again: its first applied batch puts back the last live ingest's `finished_at`. If the re-run applies no batch (`batches` is 0), nothing is put back; the next scheduled ingest run sets `last_ok_at` itself, if it succeeds. Check that `ingest-cves` runs are succeeding.

While a batch holds the lock, a scheduled ingest tick that finds it held does nothing until the next tick. A long backfill can therefore delay ingest; because `last_ok_at` is put back, the lag alert shows that delay rather than hiding it.
