-- U7.4 monitoring (D-44, D-11, dated lines 2026-12-16). supabase/tests/ops-monitoring.sql is the spec.
--
-- ops-status 1.4 (additive): eight columns on public.ops_status for the ops check's new rules. Timestamps and
-- counts only, no free text. ops.refresh_status() is 0024's text plus these columns; nothing else changes.
--
-- 1. oldest_unpublished_at: the oldest ingested_at of a publish_log row not yet stamped published, counting only a
--    change that some vendor file will carry: its record is in scope, and it has a CNA entry of a catalog vendor whose
--    publish is not deliberately held. Held means a pending publish_vendor job for that vendor with run_after more
--    than 24 hours out (a retry backoff is shorter, so it is not hidden; a hold such as U3.12's is reported by
--    queue-stale instead). A record in no vendor file is never stamped by design, so it is not lag. Also left out
--    (review r1): a row whose record has not changed since a stamped row of it was logged. Ingest logs a change
--    whose fetched record is unchanged (0007, v_same) and queues no publish job for it, but the vendor file already
--    holds that content. Ingest writes a record and logs its change in one transaction, so that row's ingested_at
--    equals last_changed_at, and a publish that stamps it read the record after the change. The stamp time is not
--    used: a publish that read the record before a change can stamp after it. null = none. For publish-lag (D-11).
-- 2. index_last_at: when the newest index.json was recorded (ops.publish_indexes). null = never. For index-stale.
--    The worker records an index before its upload, so this is the newest recorded index; a failing upload is
--    reported by failed-jobs once its retries run out.
-- 3. unparsed_version_over_24h, vendor_near_miss_over_24h, invalid_record_over_24h, invalid_signal_over_24h,
--    record_fetch_failed_over_24h: open ingest issues of that kind first seen over 24 hours ago. The invalid_record
--    count leaves out ingest-kev's no-catalog-vendor not-pulled-in text, which kev_not_pulled_in_over_24h already
--    reports.
-- 4. other_issues_over_24h: the same for any kind not named above or unmapped_product, so a kind added later is
--    seen, not dropped (rule 2).
--
-- Cost: refreshed every 5 minutes. The unstamped rows are read through the partial predicate published_at is null
-- and the issue counts through resolved_at is null; each probe per row is by cve_id. No whole-vendor read.
--
-- U3.12's vendor-part migration also redefines ops.refresh_status() from 0024's text. Whichever of this file and
-- U3.12's vendor-part migration is applied second must carry both changes to ops.refresh_status()
-- (supabase/tests/ops-monitoring.sql M-U4 checks that every allowed job kind is named here). Not yet handled: a held
-- publish_vendor_part job is not treated as a hold below, so its records also count as publish lag; that
-- double-reports beside queue-stale, which fails safe.

alter table public.ops_status add column oldest_unpublished_at timestamptz;
alter table public.ops_status add column index_last_at timestamptz;
alter table public.ops_status add column unparsed_version_over_24h integer not null default 0;
alter table public.ops_status add column vendor_near_miss_over_24h integer not null default 0;
alter table public.ops_status add column invalid_record_over_24h integer not null default 0;
alter table public.ops_status add column invalid_signal_over_24h integer not null default 0;
alter table public.ops_status add column record_fetch_failed_over_24h integer not null default 0;
alter table public.ops_status add column other_issues_over_24h integer not null default 0;

-- 0024's definition plus the eight columns above. Nothing else changes.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h, alias_reconcile_last_ok_at, held_jobs, oldest_held_at, cvelist_data_lag_seconds,
                                 queue_depth, oldest_pending_at, stuck_running_jobs, kev_not_pulled_in_over_24h,
                                 kev_not_pulled_in_bad_ids, oldest_unpublished_at, index_last_at, unparsed_version_over_24h,
                                 vendor_near_miss_over_24h, invalid_record_over_24h, invalid_signal_over_24h,
                                 record_fetch_failed_over_24h, other_issues_over_24h)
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
       'renormalize_cve', 'publish_vendor', 'publish_signals', 'publish_catalog', 'publish_index',
       'publish_safe_versions', 'collect_old_files')),
    (select pg_catalog.min(created_at) from public.jobs where status = 'pending' and kind not in (
       'renormalize_cve', 'publish_vendor', 'publish_signals', 'publish_catalog', 'publish_index',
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
    (select l.ingested_at from public.publish_log l
      where l.published_at is null
        and exists (select 1 from public.cve_records r
                     where r.cve_id = l.cve_id and r.in_scope <> 'none'
                       and not exists (select 1 from public.publish_log p
                                        where p.cve_id = l.cve_id and p.published_at is not null
                                          and p.ingested_at >= r.last_changed_at))
        and exists (select 1 from public.affected_entries e
                      join public.vendors v on v.id = e.vendor_id
                     where e.cve_id = l.cve_id and e.container = 'cna'
                       and not exists (select 1 from public.jobs j
                                        where j.kind = 'publish_vendor' and j.status = 'pending'
                                          and j.payload->>'vendor' = v.slug
                                          and j.run_after > pg_catalog.now() + interval '24 hours'))
      order by l.ingested_at
      limit 1),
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
    (select count(*) from public.ingest_issues
      where kind = 'record_fetch_failed' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select count(*) from public.ingest_issues
      where kind not in ('unparsed_version', 'unmapped_product', 'vendor_near_miss', 'invalid_record', 'invalid_signal',
                         'record_fetch_failed')
        and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours')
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
    other_issues_over_24h = excluded.other_issues_over_24h;
$$;
-- create or replace keeps 0024's grants; restated so this file reads on its own.
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

select ops.refresh_status();
