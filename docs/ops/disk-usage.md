# Disk usage alert

The ops check's `disk-usage` rule (from `ops-status` 1.5, migration `0028`) adds `database_bytes` (every database) and `wal_bytes` (`pg_wal`) and compares the sum with `DISK_BYTES` in `scripts/ops-check.ts`, the provisioned disk. It prints WARN from 70% and fails from 85%. It is not ackable. Other system files are not counted, so the real disk use is a little higher than the line says.

## Deploy order

Apply `0028` before deploying `ops-status` from a commit that has it. A function deployed first selects columns that do not exist and returns 503, and every ops check run fails until the migration lands. Read back `GET <base>/functions/v1/ops-status`: `schema_version` is `"1.5"` and the body has `database_bytes` and `wal_bytes`. Until then the ops check prints a skip line for `disk-usage`.

## On a WARN or FAIL

1. Read the line: it gives the database and WAL shares.
2. Check the disk size on the Supabase dashboard (Database settings). Supabase grows the disk by 50% when use reaches 90% ([Understanding Database and Disk Size](https://supabase.com/docs/guides/platform/database-size), read 2026-12-16). If the disk is now larger than `DISK_BYTES`, raise the constant in a PR, citing the dashboard and the date; until then the rule over-reports.
3. If WAL is the large share, WAL is not being recycled. Look for a replication slot that holds it back:

   ```sql
   select slot_name, active, pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) as held
   from pg_replication_slots;
   ```

   Ask Supabase support before dropping a slot you did not create. Avoid large one-off queries on hosted (such as a whole-vendor `EXPLAIN ANALYZE`) while use is high: their temporary files take disk too.
4. If the database is the large share, find the biggest tables (`select relname, pg_size_pretty(pg_total_relation_size(oid)) from pg_class where relkind = 'r' order by pg_total_relation_size(oid) desc limit 10`) and check that `purge_done_jobs` is running.

Deleting data on hosted is destructive and needs the maintainer's go-ahead.
