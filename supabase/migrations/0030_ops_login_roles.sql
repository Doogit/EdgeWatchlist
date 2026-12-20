-- U7.3e custom LOGIN role drift count (ops-status 1.6, additive, D-47, D-58 panel 2026-12-20).
-- supabase/tests/ops-login-roles.sql is the spec.
--
-- 1. ops.allowed_login_roles(): single source of truth for the Supabase-managed LOGIN role allow-list, shared between
--    ops.refresh_status() and supabase/tests/access.sql. Includes hosted-managed cli_login_postgres (read back from
--    hosted 2026-12-20 01:06Z). Immutable, security invoker, empty search_path, revoked from public/anon/authenticated/
--    service_role.
-- 2. public.ops_status.custom_login_roles: integer NOT NULL (no default; added nullable, populated by refresh_status(),
--    then set NOT NULL), check >= 0. Counts pg_catalog.pg_roles rows with rolcanlogin outside ops.allowed_login_roles().
--    No role names are stored or returned.
-- 3. ops.refresh_status() is 0029's definition plus custom_login_roles.
--
-- Deploy order: apply 0030 before deploying ops-status 1.6 (handler.ts selects explicit column names and returns 503 if
-- a column is missing). Applying 0030 first leaves ops-status 1.5 serving 1.5 until 1.6 deploys.

create or replace function ops.allowed_login_roles() returns text[]
language sql immutable set search_path = '' as $$
  select array[
    'authenticator',
    'cli_login_postgres',
    'pgbouncer',
    'postgres',
    'supabase_admin',
    'supabase_auth_admin',
    'supabase_etl_admin',
    'supabase_functions_admin',
    'supabase_read_only_user',
    'supabase_replication_admin',
    'supabase_storage_admin'
  ]::text[];
$$;
revoke all on function ops.allowed_login_roles() from public, anon, authenticated, service_role;

alter table public.ops_status add column custom_login_roles integer;

-- 0029's definition plus custom_login_roles above. Nothing else changes.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h, alias_reconcile_last_ok_at, held_jobs, oldest_held_at, cvelist_data_lag_seconds,
                                 queue_depth, oldest_pending_at, stuck_running_jobs, kev_not_pulled_in_over_24h,
                                 kev_not_pulled_in_bad_ids, oldest_unpublished_at, index_last_at, unparsed_version_over_24h,
                                 vendor_near_miss_over_24h, invalid_record_over_24h, invalid_signal_over_24h,
                                 record_fetch_failed_over_24h, other_issues_over_24h, database_bytes, wal_bytes,
                                 custom_login_roles)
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
       'publish_safe_versions', 'publish_texts', 'collect_old_files')),
    (select pg_catalog.min(created_at) from public.jobs where status = 'pending' and kind not in (
       'renormalize_cve', 'publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog', 'publish_index',
       'publish_safe_versions', 'publish_texts', 'collect_old_files')),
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
    (select coalesce(pg_catalog.sum(w.size), 0)::bigint from pg_catalog.pg_ls_waldir() w),
    (select count(*)::integer from pg_catalog.pg_roles
      where rolcanlogin and rolname <> all (ops.allowed_login_roles()))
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
    wal_bytes = excluded.wal_bytes,
    custom_login_roles = excluded.custom_login_roles;
$$;
-- create or replace keeps 0029's grants (initial revoke in 0009); restated so this file reads on its own.
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

select ops.refresh_status();

alter table public.ops_status alter column custom_login_roles set not null;
alter table public.ops_status add constraint ops_status_custom_login_roles_nonneg check (custom_login_roles >= 0);
