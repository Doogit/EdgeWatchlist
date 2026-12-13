-- U3.7: release the publish jobs (ARCHITECTURE 3.5, 5; docs/ops/publish-release.md). The worker registers every
-- publish kind from this release (supabase/functions/worker/publish.ts PUBLISH_RELEASED).
--
-- 1. ops.publish_lock: one run-level lock, so two overlapping worker runs never run publish handlers at once. A run
--    takes it with publish_lock_try before its first claim and frees it with publish_lock_release in finally; a run
--    that does not get it claims no publish kind (renormalize_cve still runs). The lock has a time to live, so a
--    crashed run's lock is taken over once it passes. RPCs SECURITY DEFINER with an empty search_path, execute for
--    service_role only, as 0019's.
-- 2. ops.refresh_status(), 0017's definition with held_jobs / oldest_held_at counting only pending jobs of a kind
--    the released worker has no handler for (a guard: jobs_kind_check currently allows only handled kinds, so it reads
--    0 until a kind is added without a handler; a rollback is seen by queue-stale, see the runbook), plus queue_depth (pending, any kind), oldest_pending_at and
--    stuck_running_jobs (running, lease expired more than 1 hour ago). ops-status serves them as schema 1.2.
--    The anon-check self-test rows count in none of failed_jobs, stuck_running_jobs, queue_depth and
--    oldest_pending_at, and public.purge_done_jobs() now also deletes failed self-test rows past its cutoff.
-- 3. ops.publish_bootstrap(): queues one publish_vendor per vendor with a product not retired, plus publish_signals
--    and publish_catalog, with the payloads and dedup keys the handlers use (pending-key dedup: idempotent). Called
--    once at the end of this migration when the catalog has a product. Owner only, like every ops function.
-- 4. A unique index on products(slug): the published files name a product by its slug alone (safe-versions,
--    catalog), so a slug must not be shared across vendors. Hosted had none shared (read 2026-12-12).
--
-- Rollout: apply this migration, then deploy the worker and ops-status (docs/ops/publish-release.md). The worker
-- deployed first would fail every run on the missing publish_lock_try RPC.

-- -------------------------------------------------------------------- product slugs
create unique index products_slug_unique on public.products (slug);

-- -------------------------------------------------------------------- publish lock
create table ops.publish_lock (
  id          boolean primary key default true check (id),
  holder      uuid,
  expires_at  timestamptz
);
alter table ops.publish_lock enable row level security;
revoke all on ops.publish_lock from public, anon, authenticated, service_role;

-- True when p_holder has the lock after the call: it was free, expired, or already this holder's (renewed). The
-- expiry is now() + p_ttl_seconds. A concurrent try waits on the row and then sees the winner's holder.
create function public.publish_lock_try(p_holder uuid, p_ttl_seconds integer) returns boolean
language plpgsql security definer set search_path = '' as $$
declare
  got uuid;
begin
  if p_holder is null then
    raise exception 'publish_lock_try: a holder is required' using errcode = '22023';
  end if;
  if p_ttl_seconds is null or p_ttl_seconds < 1 or p_ttl_seconds > 3600 then
    raise exception 'publish_lock_try: ttl must be 1 to 3600 seconds, got %', coalesce(p_ttl_seconds::text, '<null>')
      using errcode = '22023';
  end if;
  insert into ops.publish_lock as l (id, holder, expires_at)
  values (true, p_holder, pg_catalog.now() + pg_catalog.make_interval(secs => p_ttl_seconds))
  on conflict (id) do update set holder = excluded.holder, expires_at = excluded.expires_at
   where l.holder is null or l.holder = excluded.holder or l.expires_at is null or l.expires_at <= pg_catalog.now()
  returning l.holder into got;
  return got is not null;
end;
$$;

-- Frees the lock if p_holder has it; otherwise nothing changes (no error).
create function public.publish_lock_release(p_holder uuid) returns void
language sql security definer set search_path = '' as $$
  update ops.publish_lock set holder = null, expires_at = null where holder = p_holder;
$$;

-- -------------------------------------------------------------------- bootstrap
create function ops.publish_bootstrap() returns void
language sql security definer set search_path = '' as $$
  insert into public.jobs (kind, payload, dedup_key)
  select 'publish_vendor', pg_catalog.jsonb_build_object('vendor', v.slug), 'vendor:' || v.slug
    from public.vendors v
   where exists (select 1 from public.products p where p.vendor_id = v.id and p.retired_at is null)
   order by v.slug
  on conflict (dedup_key) where status = 'pending' do nothing;
  insert into public.jobs (kind, payload, dedup_key)
  values ('publish_signals', '{}'::jsonb, 'signals'), ('publish_catalog', '{}'::jsonb, 'catalog')
  on conflict (dedup_key) where status = 'pending' do nothing;
$$;

revoke all on function public.publish_lock_try(uuid, integer), public.publish_lock_release(uuid)
  from public, anon, authenticated;
grant execute on function public.publish_lock_try(uuid, integer), public.publish_lock_release(uuid) to service_role;
-- ops functions are internal: only the owner (this migration, or the maintainer as postgres) runs it.
revoke all on function ops.publish_bootstrap() from public, anon, authenticated, service_role;

-- -------------------------------------------------------------------- ops_status
alter table public.ops_status add column queue_depth integer not null default 0;
alter table public.ops_status add column oldest_pending_at timestamptz;
alter table public.ops_status add column stuck_running_jobs integer not null default 0;

-- 0017's definition. Changed: held_jobs / oldest_held_at leave out every kind the released worker handles
-- (renormalize_cve and the publish kinds, 0019's jobs_kind_check list); added queue_depth, oldest_pending_at and
-- stuck_running_jobs; failed_jobs, stuck_running_jobs, queue_depth and oldest_pending_at leave out the anon-check
-- self-test rows (dedup_key 'anon-check-selftest-...', worker loop.ts SELFTEST_PREFIX): the self-test claims its
-- row and leaves it, the worker leaves it too (isSelftest), and claim_jobs fails it once the lease expires, so it
-- would trip the ops check after every hosted anon-check run. Nothing else changes.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h, alias_reconcile_last_ok_at, held_jobs, oldest_held_at, cvelist_data_lag_seconds,
                                 queue_depth, oldest_pending_at, stuck_running_jobs)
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
        and coalesce(dedup_key, '') not like 'anon-check-selftest-%')
  on conflict (id) do update set
    generated_at = excluded.generated_at, cvelist_last_ok_at = excluded.cvelist_last_ok_at,
    kev_last_ok_at = excluded.kev_last_ok_at, epss_last_ok_at = excluded.epss_last_ok_at,
    failed_jobs = excluded.failed_jobs, function_failures = excluded.function_failures,
    unmapped_over_24h = excluded.unmapped_over_24h,
    alias_reconcile_last_ok_at = excluded.alias_reconcile_last_ok_at,
    held_jobs = excluded.held_jobs, oldest_held_at = excluded.oldest_held_at,
    cvelist_data_lag_seconds = excluded.cvelist_data_lag_seconds,
    queue_depth = excluded.queue_depth, oldest_pending_at = excluded.oldest_pending_at,
    stuck_running_jobs = excluded.stuck_running_jobs;
$$;
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

-- -------------------------------------------------------------------- purge
-- 0006's definition, plus failed anon-check self-test rows finished before the same cutoff: every hosted
-- anon-check run leaves one, which the counts above ignore, so nothing else would ever remove it. Other failed
-- jobs, and pending or running ones, are still never touched. create or replace keeps 0006's grants.
create or replace function public.purge_done_jobs(p_older_than interval default '7 days')
returns integer
language plpgsql as $$
declare
  n integer;
begin
  delete from public.jobs
   where finished_at < now() - p_older_than
     and (status = 'done' or (status = 'failed' and coalesce(dedup_key, '') like 'anon-check-selftest-%'));
  get diagnostics n = row_count;
  return n;
end;
$$;

-- -------------------------------------------------------------------- release
-- The publish-index and collect-old-files schedules (0019) stay disabled here; the release runbook enables them
-- after the first index is read back and the Storage probe passes. An empty catalog (a fresh local or CI database,
-- seeded after the migrations) queues nothing, so no test starts with stray publish jobs.
select ops.publish_bootstrap() where exists (select 1 from public.products where retired_at is null);

-- After the bootstrap, so the first snapshot counts the jobs it queued.
select ops.refresh_status();
