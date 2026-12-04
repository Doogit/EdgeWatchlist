-- U1.8 ops status snapshot (D-44, D-58 dated line 2026-12-03).
-- One row of timestamps and counts, refreshed by pg_cron as postgres. The public
-- ops-status Edge Function reads it with the service role; nothing here touches net.
-- The refresh job is registered disabled (function-auth.sql N9: no schedule is
-- active after migrations); enable it after deploy.
create table public.ops_status (
  id smallint primary key default 1 check (id = 1),
  generated_at timestamptz not null,
  cvelist_last_ok_at timestamptz,
  kev_last_ok_at timestamptz,
  epss_last_ok_at timestamptz,
  failed_jobs integer not null,
  function_failures integer not null
);
alter table public.ops_status enable row level security;
revoke all on public.ops_status from anon, authenticated, service_role;
grant select on public.ops_status to service_role;

create function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures)
  select 1, pg_catalog.now(),
    (select last_ok_at from public.ingest_state where source = 'cvelist'),
    (select last_ok_at from public.ingest_state where source = 'kev'),
    (select last_ok_at from public.ingest_state where source = 'epss'),
    (select count(*) from public.jobs where status = 'failed'),
    (select count(*) from ops.function_failures())
  on conflict (id) do update set
    generated_at = excluded.generated_at, cvelist_last_ok_at = excluded.cvelist_last_ok_at,
    kev_last_ok_at = excluded.kev_last_ok_at, epss_last_ok_at = excluded.epss_last_ok_at,
    failed_jobs = excluded.failed_jobs, function_failures = excluded.function_failures;
$$;
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

select cron.schedule('ops-status-refresh', '*/5 * * * *', 'select ops.refresh_status()');
select cron.alter_job((select jobid from cron.job where jobname = 'ops-status-refresh'), active := false);
