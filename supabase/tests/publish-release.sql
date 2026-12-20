-- U3.7 release of the publish jobs (pgTAP, run by `supabase test db`). Spec for migration 0022 (the worker side is
-- pinned in supabase/functions/worker/publish_test.ts and loop_test.ts).
--   L1-L8   ops.publish_lock: one row (holder uuid, expires_at timestamptz), RLS on, no privilege for anon,
--           authenticated or service_role. public.publish_lock_try(p_holder uuid, p_ttl_seconds integer) returns
--           boolean, public.publish_lock_release(p_holder uuid) returns void and ops.publish_bootstrap() are
--           SECURITY DEFINER with an empty search_path. The two lock RPCs are executable by service_role only;
--           ops.publish_bootstrap() by its owner only (the migration calls it; ops functions are internal).
--   L9-L18  lock semantics: a free lock is taken; a lock held by another holder is refused until it expires, then
--           taken over; the same holder renews (expires_at = now() + ttl); only the holder releases it; a null
--           holder or a ttl that is not positive is refused.
--   B1-B6   ops.publish_bootstrap() (0022 calls it; at migration time CI has no vendors, so the function is tested):
--           one pending publish_vendor {vendor: slug}, key vendor:<slug>, per vendor with a product not retired,
--           none for a vendor without one, plus publish_signals {} key signals and publish_catalog {} key catalog;
--           a second call queues nothing more.
--   S1-S2   unique index on products(slug): a second vendor's product with an existing slug is refused (23505).
--   R1-R5   ops.refresh_status(): held_jobs and oldest_held_at count only pending jobs of a kind the released worker
--           has no handler for (not renormalize_cve, not a publish kind); queue_depth = pending jobs of any kind;
--           oldest_pending_at = their oldest created_at; stuck_running_jobs = running jobs whose lease expired more
--           than 1 hour ago, any kind.
--   R6-R7   the anon-check self-test rows (dedup_key 'anon-check-selftest-...', claimed and left, then failed by
--           claim_jobs when the lease expires) count in neither stuck_running_jobs nor failed_jobs; a failed job
--           with no dedup_key still counts.
--   R8      a pending self-test row counts in neither queue_depth nor oldest_pending_at.
--   U1-U2   public.purge_done_jobs() also deletes failed self-test rows finished before the cutoff; every other
--           failed job, and a running self-test row, is kept.
-- Rolled back. Calls go through pg_temp helpers, so a missing object fails one test, not the file.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(37);

create function pg_temp.val(q text) returns text
language plpgsql as $$
declare
  r text;
begin
  execute q into r;
  return coalesce(r, '(null)');
exception when others then
  return 'ERR ' || sqlstate || ' ' || sqlerrm;
end;
$$;

create function pg_temp.state(q text) returns text
language plpgsql as $$
begin
  execute q;
  return 'ok';
exception when others then
  return sqlstate;
end;
$$;

create temp table t_fn (sig text);
insert into t_fn values
  ('public.publish_lock_try(uuid,integer)'), ('public.publish_lock_release(uuid)'), ('ops.publish_bootstrap()');

-- ------------------------------------------------------------ L1-L8 objects

select ok(to_regclass('ops.publish_lock') is not null, 'L1 ops.publish_lock exists');
select is(
  pg_temp.val($q$select string_agg(column_name || ' ' || data_type, ', ' order by column_name)
                   from information_schema.columns
                  where table_schema = 'ops' and table_name = 'publish_lock' and column_name in ('holder', 'expires_at')$q$),
  'expires_at timestamp with time zone, holder uuid',
  'L2 ops.publish_lock has holder uuid and expires_at timestamptz');
select is(pg_temp.val($q$select relrowsecurity::text from pg_class where oid = to_regclass('ops.publish_lock')$q$),
  'true', 'L3 ops.publish_lock has row-level security on');
select is_empty($$
  select r.r || ' ' || p.p
    from (values ('anon'), ('authenticated'), ('service_role')) r (r)
   cross join (values ('select'), ('insert'), ('update'), ('delete'), ('truncate'), ('references'), ('trigger')) p (p)
   where to_regclass('ops.publish_lock') is not null and has_table_privilege(r.r, to_regclass('ops.publish_lock'), p.p)
$$, 'L4 anon, authenticated and service_role have no privilege on ops.publish_lock');
select is((select count(*)::int from t_fn where to_regprocedure(sig) is not null), 3,
  'L5 publish_lock_try, publish_lock_release and ops.publish_bootstrap exist');
select is_empty($$
  select t.sig from t_fn t join pg_proc p on p.oid = to_regprocedure(t.sig)
   where not p.prosecdef or p.proconfig is null or not ('search_path=""' = any (p.proconfig))
$$, 'L6 each is SECURITY DEFINER with an empty search_path');
select is_empty($$
  select a.grantee::text || ' ' || t.sig
    from t_fn t
    join pg_proc p on p.oid = to_regprocedure(t.sig)
   cross join lateral aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
   where a.privilege_type = 'EXECUTE'
     and a.grantee in (0::oid, 'anon'::regrole::oid, 'authenticated'::regrole::oid)
$$, 'L7 PUBLIC, anon and authenticated are not granted execute on any of them');
select is_empty($$
  select t.sig from t_fn t
   where t.sig like 'public.%'
     and to_regprocedure(t.sig) is not null and not has_function_privilege('service_role', to_regprocedure(t.sig), 'execute')
$$, 'L8 service_role is granted execute on publish_lock_try and publish_lock_release');
select is(
  pg_temp.val($q$select coalesce(string_agg(a.grantee::regrole::text, ',' order by a.grantee::regrole::text), '-')
                   from aclexplode((select coalesce(proacl, acldefault('f', proowner)) from pg_proc
                                     where oid = to_regprocedure('ops.publish_bootstrap()'))) a
                  where a.privilege_type = 'EXECUTE' and a.grantee <> 0$q$) || '|' ||
  pg_temp.val($q$select has_function_privilege('service_role', to_regprocedure('ops.publish_bootstrap()'), 'execute')::text$q$),
  'postgres|false', 'L8b ops.publish_bootstrap() is executable by its owner only (no service_role grant)');

-- ---------------------------------------------------------- L9-L18 semantics
-- Holders: A 1111..., B 2222..., C 3333.... now() is fixed in this transaction, so expiry is simulated by moving
-- expires_at into the past.

-- Labelled: a bare 'ok' row would be read as a TAP line.
select 'clear: ' || pg_temp.state('delete from ops.publish_lock');

select is(pg_temp.val($q$select public.publish_lock_try('11111111-1111-4111-8111-111111111111', 160)::text$q$),
  'true', 'L9 a free lock is taken');
select is(pg_temp.val($q$select public.publish_lock_try('22222222-2222-4222-8222-222222222222', 160)::text$q$),
  'false', 'L10 a lock held by another run and not expired is refused');
select is(pg_temp.val($q$select format('%s|%s', holder, (expires_at = now() + interval '160 seconds')::text) from ops.publish_lock$q$),
  '11111111-1111-4111-8111-111111111111|true', 'L11 the refused try leaves the first holder and its expiry');
select is(
  pg_temp.val($q$select public.publish_lock_try('11111111-1111-4111-8111-111111111111', 300)::text$q$) || '|' ||
  pg_temp.val($q$select (expires_at = now() + interval '300 seconds')::text from ops.publish_lock$q$),
  'true|true', 'L12 the same holder renews: true, expires_at = now() + the new ttl');
select is(
  pg_temp.state($q$select public.publish_lock_release('22222222-2222-4222-8222-222222222222')$q$) || '|' ||
  pg_temp.val($q$select public.publish_lock_try('22222222-2222-4222-8222-222222222222', 160)::text$q$),
  'ok|false', 'L13 a release by a run that does not hold the lock does nothing (no error, still held)');
select is(
  pg_temp.state($q$select public.publish_lock_release('11111111-1111-4111-8111-111111111111')$q$) || '|' ||
  pg_temp.val($q$select public.publish_lock_try('22222222-2222-4222-8222-222222222222', 160)::text$q$),
  'ok|true', 'L14 after the holder releases, another run takes the lock');
select 'expire: ' || pg_temp.state($q$update ops.publish_lock set expires_at = now() - interval '1 second'$q$);
select is(
  pg_temp.val($q$select public.publish_lock_try('33333333-3333-4333-8333-333333333333', 160)::text$q$) || '|' ||
  pg_temp.val($q$select holder::text from ops.publish_lock$q$),
  'true|33333333-3333-4333-8333-333333333333', 'L15 an expired lock (a crashed run) is taken over');
select is(pg_temp.val('select count(*)::text from ops.publish_lock'), '1', 'L16 the lock table holds one row');
select is(
  left(pg_temp.val($q$select public.publish_lock_try(null, 160)::text$q$), 3) || '|' ||
  left(pg_temp.val($q$select public.publish_lock_try('44444444-4444-4444-8444-444444444444', 0)::text$q$), 3) || '|' ||
  pg_temp.val($q$select holder::text from ops.publish_lock$q$),
  'ERR|ERR|33333333-3333-4333-8333-333333333333', 'L17 a null holder or a ttl of 0 is refused and changes nothing');
select is(
  pg_temp.state($q$select public.publish_lock_release('33333333-3333-4333-8333-333333333333')$q$) || '|' ||
  pg_temp.state($q$select public.publish_lock_release('33333333-3333-4333-8333-333333333333')$q$),
  'ok|ok', 'L18 releasing a lock that is already free does not raise');

-- ------------------------------------------------------------ B1-B6 bootstrap

delete from public.jobs;
insert into public.vendors (slug, name) values
  ('u37-a', 'U37 A'), ('u37-b', 'U37 B'), ('u37-c', 'U37 C (only retired products)'), ('u37-d', 'U37 D (no product)');
insert into public.products (vendor_id, slug, name, retired_at)
select v.id, x.slug, x.slug, x.retired
  from public.vendors v
  join (values ('u37-a', 'u37-a-one', null::timestamptz), ('u37-a', 'u37-a-two', null),
               ('u37-b', 'u37-b-one', null), ('u37-b', 'u37-b-old', now()),
               ('u37-c', 'u37-c-old', now())) x (vendor, slug, retired) on x.vendor = v.slug;

-- Every vendor with a product not retired (the test vendors and any others in the database).
create temp table t_active as
select v.slug from public.vendors v
 where exists (select 1 from public.products p where p.vendor_id = v.id and p.retired_at is null);

select is(pg_temp.state('select ops.publish_bootstrap()'), 'ok', 'B1 ops.publish_bootstrap() runs');
select is_empty($$
  select a.slug from t_active a
   where (select count(*) from public.jobs j
           where j.kind = 'publish_vendor' and j.status = 'pending' and j.dedup_key = 'vendor:' || a.slug
             and j.payload = jsonb_build_object('vendor', a.slug)) <> 1
$$, 'B2 each vendor with a product not retired has exactly one pending publish_vendor {vendor: slug}, key vendor:<slug>');
select is(
  pg_temp.val($q$select coalesce(string_agg(dedup_key, ',' order by dedup_key), '-') from public.jobs
                  where kind = 'publish_vendor' and dedup_key in ('vendor:u37-c', 'vendor:u37-d')$q$),
  '-', 'B3 a vendor with only retired products, or none, gets no publish_vendor');
select is(
  pg_temp.val($q$select string_agg(format('%s %s %s', kind, dedup_key, payload), ',' order by kind)
                   from public.jobs where status = 'pending' and kind in ('publish_signals', 'publish_catalog', 'publish_texts')$q$),
  'publish_catalog catalog {},publish_signals signals {},publish_texts texts {}', 'B4 one pending publish_signals, publish_catalog and publish_texts, with the keys the worker uses');
select is((select count(*)::int from public.jobs), (select count(*)::int + 3 from t_active),
  'B5 nothing else is queued');
select is(
  pg_temp.state('select ops.publish_bootstrap()') || ' ' || (select count(*) from public.jobs),
  'ok ' || (select count(*) + 3 from t_active),
  'B6 a second call is idempotent: no job is added');

-- --------------------------------------------------- S1-S2 unique product slug

select is(pg_temp.state($q$insert into public.products (vendor_id, slug, name)
                          select id, 'u37-a-one', 'clash' from public.vendors where slug = 'u37-b'$q$),
  '23505', 'S1 a second vendor''s product with a slug another vendor already uses is refused (unique products.slug)');
select is(pg_temp.state($q$insert into public.products (vendor_id, slug, name)
                          select id, 'u37-b-new', 'new' from public.vendors where slug = 'u37-b'$q$),
  'ok', 'S2 a product with a new slug is still accepted');

-- ------------------------------------------------------ R1-R5 refresh_status
-- An unknown kind stands for one no released handler takes: jobs_kind_check is dropped in this transaction only.

delete from public.jobs;
alter table public.jobs drop constraint jobs_kind_check;
insert into public.jobs (kind, payload, dedup_key, status, created_at, locked_until) values
  ('renormalize_cve', '{}', 'r-renorm',   'pending', now() - interval '3 hours',  null),
  ('publish_vendor',  '{}', 'r-vendor',   'pending', now() - interval '5 hours',  null),
  ('publish_index',   '{"selftest": true}', 'r-selftest', 'pending', now() - interval '1 hour', null),
  ('u37_legacy',      '{}', 'r-legacy-1', 'pending', now() - interval '2 hours',  null),
  ('u37_legacy',      '{}', 'r-legacy-2', 'pending', now() - interval '30 minutes', null),
  ('publish_vendor',  '{}', 'r-stuck',    'running', now() - interval '4 hours',  now() - interval '2 hours'),
  ('publish_signals', '{}', 'r-late',     'running', now() - interval '1 hour',   now() - interval '30 minutes'),
  ('renormalize_cve', '{}', 'r-live',     'running', now() - interval '1 minute', now() + interval '1 minute'),
  ('publish_catalog', '{}', 'r-done',     'done',    now() - interval '9 hours',  null),
  ('publish_catalog', '{}', 'r-failed',   'failed',  now() - interval '9 hours',  null);
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(
  pg_temp.val($q$select format('%s|%s', held_jobs, (oldest_held_at = now() - interval '2 hours')::text) from public.ops_status$q$),
  '2|true', 'R1 held_jobs counts only pending jobs of a kind with no released handler (not renormalize_cve, not a publish kind)');
select is(pg_temp.val('select queue_depth::text from public.ops_status'), '5',
  'R2 queue_depth counts every pending job, any kind (not running, done or failed)');
select is(pg_temp.val($q$select (oldest_pending_at = now() - interval '5 hours')::text from public.ops_status$q$), 'true',
  'R3 oldest_pending_at is the created_at of the oldest pending job');
select is(pg_temp.val('select stuck_running_jobs::text from public.ops_status'), '1',
  'R4 stuck_running_jobs counts running jobs whose lease expired more than 1 hour ago (not 30 minutes ago, not live)');

delete from public.jobs where status = 'pending';
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
select is(
  pg_temp.val($q$select format('%s|%s|%s|%s', held_jobs, (oldest_held_at is null)::text, queue_depth, (oldest_pending_at is null)::text) from public.ops_status$q$),
  '0|true|0|true', 'R5 with no pending job: held_jobs 0, queue_depth 0, both oldest timestamps null');

-- Left from R1-R5: r-stuck (running, lease expired 2 h ago), r-late, r-live, r-done and r-failed (failed).
insert into public.jobs (kind, payload, dedup_key, status, created_at, locked_until, max_attempts) values
  ('publish_index', '{"selftest": true}', 'anon-check-selftest-r6-running', 'running', now() - interval '3 hours', now() - interval '2 hours', 1),
  ('publish_index', '{"selftest": true}', 'anon-check-selftest-r6-failed',  'failed',  now() - interval '3 hours', null, 1),
  ('publish_catalog', '{}', null, 'failed', now() - interval '3 hours', null, 1);
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
select is(pg_temp.val('select stuck_running_jobs::text from public.ops_status'), '1',
  'R6 an anon-check self-test row left running with an expired lease is not a stuck running job');
select is(pg_temp.val('select failed_jobs::text from public.ops_status'), '2',
  'R7 a self-test row failed by claim_jobs is not a failed job; a failed job with no dedup_key still counts');

insert into public.jobs (kind, payload, dedup_key, status, created_at, locked_until) values
  ('publish_index',   '{"selftest": true}', 'anon-check-selftest-r8-pending', 'pending', now() - interval '10 hours', null),
  ('publish_catalog', '{}', 'r8-pending', 'pending', now() - interval '1 hour', null);
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
select is(
  pg_temp.val($q$select format('%s|%s', queue_depth, (oldest_pending_at = now() - interval '1 hour')::text) from public.ops_status$q$),
  '1|true', 'R8 a pending self-test row counts in neither queue_depth nor oldest_pending_at');

-- ------------------------------------------------------ U1-U2 purge_done_jobs
delete from public.jobs;
insert into public.jobs (kind, payload, dedup_key, status, created_at, locked_until, finished_at, max_attempts) values
  ('publish_index',   '{"selftest": true}', 'anon-check-selftest-u-old', 'failed',  now() - interval '9 days', null, now() - interval '8 days', 1),
  ('publish_index',   '{"selftest": true}', 'anon-check-selftest-u-new', 'failed',  now() - interval '2 days', null, now() - interval '1 day', 1),
  ('publish_index',   '{"selftest": true}', 'anon-check-selftest-u-run', 'running', now() - interval '9 days', now() - interval '8 days', null, 1),
  ('publish_catalog', '{}', 'u-failed', 'failed', now() - interval '9 days', null, now() - interval '8 days', 1),
  ('publish_catalog', '{}', null,       'failed', now() - interval '9 days', null, now() - interval '8 days', 1),
  ('publish_catalog', '{}', 'u-done',   'done',   now() - interval '9 days', null, now() - interval '8 days', 1);
select is(pg_temp.val('select public.purge_done_jobs()'), '2',
  'U1 purge_done_jobs also deletes a failed self-test row finished more than 7 days ago (with the old done job)');
select is(
  pg_temp.val($q$select string_agg(coalesce(dedup_key, '(null)'), ',' order by dedup_key nulls last) from public.jobs$q$),
  'anon-check-selftest-u-new,anon-check-selftest-u-run,u-failed,(null)',
  'U2 a recent failed self-test row, a running one and every other failed job are kept');

select * from finish();
rollback;
