-- D2: cvelist data lag in the ops snapshot (D-44 dated line 2026-12-09; trace
-- docs/reviews/2026-12-09-ingest-lag-trace.md section 4).
--
-- "Behind" is measured two ways: the time since the last successful run
-- (cvelist_last_ok_at, unchanged) and the data lag: the newest deltaLog entry
-- minus the ingest cursor after the newest successful live run. The ingest
-- function already stores the second as stats.lag_seconds (backfill runs set
-- stats.backfill and are ignored here). Add only: one nullable column, and
-- 0012's refresh_status() body with that one field added. The value is a count
-- derived from public data (D-58 dated line 2026-12-09).
--
-- Rollout order: apply this migration first, then deploy the ops-status
-- function. The function selects the new column, so deployed first it returns
-- 503 until the column exists. If the number 0017 changes at merge, rename the
-- file and the "0017 (D2)" mention in docs/ARCHITECTURE.md (and its root copy).
--
-- Merge order: merge with or after D1 (the ingest throughput fix). Without D1 a
-- 3,024-item deltaLog entry takes 7.5 to 9 h to drain, so the new rule would
-- fail the daily check on every such day. Hosted order: D1's ingest-cves
-- deploy, then this migration, then the ops-status redeploy.

alter table public.ops_status add column cvelist_data_lag_seconds integer;

-- 0012's definition with cvelist_data_lag_seconds added; nothing else changes.
-- The newest ok non-backfill cvelist run is picked first (finished_at, then id),
-- then its lag_seconds is read: a newer run with no usable value gives null,
-- never an older run's value. The text is checked before the cast so a bad
-- value gives null instead of an error that would stop the snapshot.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h, alias_reconcile_last_ok_at, held_jobs, oldest_held_at, cvelist_data_lag_seconds)
  select 1, pg_catalog.now(),
    (select last_ok_at from public.ingest_state where source = 'cvelist'),
    (select last_ok_at from public.ingest_state where source = 'kev'),
    (select last_ok_at from public.ingest_state where source = 'epss'),
    (select count(*) from public.jobs where status = 'failed'),
    (select count(*) from ops.function_failures()),
    (select count(*) from public.ingest_issues
      where kind = 'unmapped_product' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select last_ok_at from ops.alias_reconcile_state where id = 1),
    (select count(*) from public.jobs where status = 'pending' and kind <> 'renormalize_cve'),
    (select pg_catalog.min(created_at) from public.jobs where status = 'pending' and kind <> 'renormalize_cve'),
    (select case when r.lag ~ '^[0-9]{1,9}(\.[0-9]+)?$' then pg_catalog.round(r.lag::numeric)::integer end
       from (select case when pg_catalog.jsonb_typeof(stats->'lag_seconds') = 'number' then stats->>'lag_seconds' end as lag
               from public.ingest_runs
              where source = 'cvelist' and status = 'ok' and finished_at is not null and stats->>'backfill' is null
              order by finished_at desc, id desc
              limit 1) r)
  on conflict (id) do update set
    generated_at = excluded.generated_at, cvelist_last_ok_at = excluded.cvelist_last_ok_at,
    kev_last_ok_at = excluded.kev_last_ok_at, epss_last_ok_at = excluded.epss_last_ok_at,
    failed_jobs = excluded.failed_jobs, function_failures = excluded.function_failures,
    unmapped_over_24h = excluded.unmapped_over_24h,
    alias_reconcile_last_ok_at = excluded.alias_reconcile_last_ok_at,
    held_jobs = excluded.held_jobs, oldest_held_at = excluded.oldest_held_at,
    cvelist_data_lag_seconds = excluded.cvelist_data_lag_seconds;
$$;
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

select ops.refresh_status();
