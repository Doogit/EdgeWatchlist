-- U7.10 disk and WAL usage (P6 panel 2026-12-16; number provisional, assigned at merge). supabase/tests/ops-disk.sql is
-- the spec.
--
-- ops-status 1.5 (additive): two nullable bigint columns on public.ops_status for the ops check's disk-usage rule.
-- ops.refresh_status() is 0027's text plus these columns; nothing else changes.
--
-- 1. database_bytes: the sum of pg_database_size over every database. pg_database_size works on every row as
--    postgres (checked on the local stack).
-- 2. wal_bytes: the sum of pg_ls_waldir() sizes (pg_wal). A full pg_wal filled the disk on 2026-12-15.
-- This function never writes null today (a sum over a non-empty pg_database, and coalesce for WAL); the ops check
-- still fails on null ("not measured"). If either read raises (say postgres lost pg_monitor), the whole refresh fails,
-- the snapshot goes stale and the ops check's snapshot-fresh rule fails.
--
-- Supabase docs (https://supabase.com/docs/guides/platform/database-size, read 2026-12-16): disk size = database size
-- + WAL + other system files; the primary database is provisioned with an 8 GB disk.
--
-- Cost: refreshed every 5 minutes. One listing of pg_wal and one directory walk per database (pg_database_size); no
-- user table is read.
-- pg_ls_waldir() relies on postgres's pg_monitor membership (the Supabase default), as this security definer
-- function runs as its owner postgres. This grants nothing to any role.

alter table public.ops_status add column database_bytes bigint;
alter table public.ops_status add column wal_bytes bigint;

-- 0027's definition plus the two columns above. Nothing else changes.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h, alias_reconcile_last_ok_at, held_jobs, oldest_held_at, cvelist_data_lag_seconds,
                                 queue_depth, oldest_pending_at, stuck_running_jobs, kev_not_pulled_in_over_24h,
                                 kev_not_pulled_in_bad_ids, oldest_unpublished_at, index_last_at, unparsed_version_over_24h,
                                 vendor_near_miss_over_24h, invalid_record_over_24h, invalid_signal_over_24h,
                                 record_fetch_failed_over_24h, other_issues_over_24h, database_bytes, wal_bytes)
  select 1, pg_catalog.now(),
    (select last_ok_at from public.ingest_state where source = 'cvelist'),
    (select last_ok_at from public.ingest_state where source = 'kev'),
    (select last_ok_at from public.ingest_state where source = 'epss'),
    (select count(*) from public.jobs
      where status = 'failed' and coalesce(dedup_key, '') not like 'anon-check-selftest-%'),
    (select count(*) from ops.function_failures()),
    (select count(*) from public.ingest_issues
      where kind = 'unmapped_product' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select last_ok_at from ops.alias_reconcile_state where id = 1),
    (select count(*) from public.jobs where status = 'pending' and kind not in (
       'renormalize_cve', 'publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog', 'publish_index',
       'publish_safe_versions', 'collect_old_files')),
    (select pg_catalog.min(created_at) from public.jobs where status = 'pending' and kind not in (
       'renormalize_cve', 'publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog', 'publish_index',
       'publish_safe_versions', 'collect_old_files')),
    (select case when r.lag ~ '^[0-9]{1,9}(\.[0-9]+)?$' then pg_catalog.round(r.lag::numeric)::integer end
       from (select case when pg_catalog.jsonb_typeof(stats->'lag_seconds') = 'number' then stats->>'lag_seconds' end as lag
               from public.ingest_runs
              where source = 'cvelist' and status = 'ok' and finished_at is not null and stats->>'backfill' is null
              order by finished_at desc, id desc
              limit 1) r),
    (select count(*) from public.jobs
      where status = 'pending' and coalesce(dedup_key, '') not like 'anon-check-selftest-%'),
    (select pg_catalog.min(created_at) from public.jobs
      where status = 'pending' and coalesce(dedup_key, '') not like 'anon-check-selftest-%'),
    (select count(*) from public.jobs
      where status = 'running' and locked_until < pg_catalog.now() - interval '1 hour'
        and coalesce(dedup_key, '') not like 'anon-check-selftest-%'),
    (select coalesce(pg_catalog.array_agg(k.cve_id order by k.cve_id), '{}')
       from (select distinct i.cve_id from public.ingest_issues i
              where i.kind = 'invalid_record' and i.resolved_at is null
                and i.first_seen_at < pg_catalog.now() - interval '24 hours'
                and pg_catalog.starts_with(i.raw_value, 'record names no catalog vendor in its CNA data; not pulled in')
                and i.cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
              order by i.cve_id
              limit 400) k),
    (select count(*) from public.ingest_issues i
      where i.kind = 'invalid_record' and i.resolved_at is null
        and i.first_seen_at < pg_catalog.now() - interval '24 hours'
        and pg_catalog.starts_with(i.raw_value, 'record names no catalog vendor in its CNA data; not pulled in')
        and i.cve_id !~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    (select pg_catalog.min(r.last_changed_at)
       from public.publish_log l
       join public.cve_records r on r.cve_id = l.cve_id
      where l.published_at is null
        and l.ingested_at <= r.last_changed_at
        and r.in_scope <> 'none'
        and exists (select 1 from public.affected_entries e
                      join public.vendors v on v.id = e.vendor_id
                     where e.cve_id = l.cve_id and e.container = 'cna'
                       and not exists (select 1 from public.jobs j
                                        where j.kind in ('publish_vendor', 'publish_vendor_part') and j.status = 'pending'
                                          and j.payload->>'vendor' = v.slug
                                          and j.run_after > pg_catalog.now() + interval '24 hours'))),
    (select pg_catalog.max(x.at) from ops.publish_indexes x),
    (select count(*) from public.ingest_issues
      where kind = 'unparsed_version' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select count(*) from public.ingest_issues
      where kind = 'vendor_near_miss' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select count(*) from public.ingest_issues i
      where i.kind = 'invalid_record' and i.resolved_at is null
        and i.first_seen_at < pg_catalog.now() - interval '24 hours'
        and not pg_catalog.starts_with(i.raw_value, 'record names no catalog vendor in its CNA data; not pulled in')),
    (select count(*) from public.ingest_issues
      where kind = 'invalid_signal' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select count(*) from public.ingest_issues i
      where i.kind = 'record_fetch_failed' and i.resolved_at is null
        and i.first_seen_at < pg_catalog.now() - interval '24 hours'
        and not exists (select 1 from public.ingest_issues q
                         where q.cve_id = i.cve_id and q.kind = 'invalid_record' and q.last_seen_at > i.last_seen_at)
        and not exists (select 1 from public.cve_records c
                         where c.cve_id = i.cve_id and c.in_scope <> 'none')),
    (select count(*) from public.ingest_issues
      where kind not in ('unparsed_version', 'unmapped_product', 'vendor_near_miss', 'invalid_record', 'invalid_signal',
                         'record_fetch_failed')
        and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select pg_catalog.sum(pg_catalog.pg_database_size(d.oid))::bigint from pg_catalog.pg_database d),
    (select coalesce(pg_catalog.sum(w.size), 0)::bigint from pg_catalog.pg_ls_waldir() w)
  on conflict (id) do update set
    generated_at = excluded.generated_at, cvelist_last_ok_at = excluded.cvelist_last_ok_at,
    kev_last_ok_at = excluded.kev_last_ok_at, epss_last_ok_at = excluded.epss_last_ok_at,
    failed_jobs = excluded.failed_jobs, function_failures = excluded.function_failures,
    unmapped_over_24h = excluded.unmapped_over_24h,
    alias_reconcile_last_ok_at = excluded.alias_reconcile_last_ok_at,
    held_jobs = excluded.held_jobs, oldest_held_at = excluded.oldest_held_at,
    cvelist_data_lag_seconds = excluded.cvelist_data_lag_seconds,
    queue_depth = excluded.queue_depth, oldest_pending_at = excluded.oldest_pending_at,
    stuck_running_jobs = excluded.stuck_running_jobs,
    kev_not_pulled_in_over_24h = excluded.kev_not_pulled_in_over_24h,
    kev_not_pulled_in_bad_ids = excluded.kev_not_pulled_in_bad_ids,
    oldest_unpublished_at = excluded.oldest_unpublished_at,
    index_last_at = excluded.index_last_at,
    unparsed_version_over_24h = excluded.unparsed_version_over_24h,
    vendor_near_miss_over_24h = excluded.vendor_near_miss_over_24h,
    invalid_record_over_24h = excluded.invalid_record_over_24h,
    invalid_signal_over_24h = excluded.invalid_signal_over_24h,
    record_fetch_failed_over_24h = excluded.record_fetch_failed_over_24h,
    other_issues_over_24h = excluded.other_issues_over_24h,
    database_bytes = excluded.database_bytes,
    wal_bytes = excluded.wal_bytes;
$$;
-- create or replace keeps 0024's grants; restated so this file reads on its own.
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

select ops.refresh_status();
