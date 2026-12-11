-- U3.5 publish jobs (pgTAP, run by `supabase test db`). Checks migration 0019, written after it (the
-- handlers' expected behaviour is pinned in supabase/functions/worker/publish_test.ts).
--   B1 jobs.kind accepts publish_catalog, still refuses an unknown kind.
--   B2 claim_jobs with the worker's p_kinds (renormalize_cve and every publish kind) releases held publish
--      jobs: each is claimed once, none is claimed again while its lease holds.
--   B3 the 14 publish RPCs are SECURITY DEFINER with an empty search_path, executable by service_role only.
--   B4 the ops publisher tables: RLS on, no policy, no privilege for anon, authenticated or service_role.
--   B5 publish_next_seq only increases.
--   B6 publish_queue refuses a non-publish kind and a blank key, and keeps one pending row per key.
--   B7 publish_stamp stamps only unstamped rows of the CVEs it names.
--   B8 publish_indexes: live is the highest seq; since unions the paths of indexes at or after the cutoff.
--   B9 publish_vendor_source: null for an unknown vendor; a withdrawn record stays (D-47).
--   B10 publish_file_set refuses a path outside the CLI allowlist.
--   B11 the publish-index and collect-old-files schedules exist, disabled, and only queue their job.
-- Rolled back. Calls go through pg_temp helpers, so a failing call fails one test, not the file.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(29);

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

-- Dedup keys claimed by claim_jobs(n, 5 minutes, kinds), sorted, or '-'.
create function pg_temp.claim(n int, kinds text[]) returns text
language plpgsql as $$
declare
  r text;
begin
  select coalesce(string_agg(dedup_key, ',' order by dedup_key), '-') into r
    from public.claim_jobs(n, interval '5 minutes', kinds);
  return r;
exception when others then
  return 'ERR ' || sqlstate || ' ' || sqlerrm;
end;
$$;

-- The kinds the worker claims from U3.5 (worker/index.ts: renormalize_cve and PUBLISH_KINDS).
create temp table t_worker_kinds as
select array['renormalize_cve', 'publish_vendor', 'publish_signals', 'publish_catalog', 'publish_index',
             'publish_safe_versions', 'collect_old_files']::text[] k;

-- --------------------------------------------------------------- B1 kinds

delete from public.jobs;
select is(pg_temp.val($q$insert into public.jobs (kind, payload, dedup_key) values ('publish_catalog', '{}', 'b1-catalog') returning 'ok'$q$),
  'ok', 'B1 a publish_catalog job can be inserted');
select is(left(pg_temp.val($q$insert into public.jobs (kind, payload, dedup_key) values ('publish_bogus', '{}', 'b1-bogus') returning 'ok'$q$), 9),
  'ERR 23514', 'B1 an unknown kind is still refused by jobs_kind_check');

-- ------------------------------------------------- B2 held jobs released

delete from public.jobs;
insert into public.jobs (kind, payload, dedup_key, run_after)
select k, '{}', 'held:' || k, '-infinity'
  from unnest(array['publish_vendor', 'publish_signals', 'publish_catalog', 'publish_index',
                    'publish_safe_versions', 'collect_old_files']) k;
select is(pg_temp.claim(10, (select k from t_worker_kinds)),
  'held:collect_old_files,held:publish_catalog,held:publish_index,held:publish_safe_versions,held:publish_signals,held:publish_vendor',
  'B2 the worker''s kinds claim every held publish job');
select is(pg_temp.claim(10, (select k from t_worker_kinds)), '-',
  'B2 a second claim takes none of them again (each claimed once while its lease holds)');
select is((select count(*)::int from public.jobs where status = 'running' and attempts = 1), 6,
  'B2 all six are running with one attempt');

-- ------------------------------------------------------- B3 RPC privileges

create temp table t_rpc (sig text);
insert into t_rpc values
  ('public.publish_vendor_source(text)'), ('public.publish_signals_source()'), ('public.publish_catalog_source()'),
  ('public.publish_safe_versions_source(text)'), ('public.publish_safe_versions_save(text,jsonb)'),
  ('public.publish_safe_versions_rows()'), ('public.publish_files()'),
  ('public.publish_file_set(text,text,text,text,integer)'), ('public.publish_next_seq()'),
  ('public.publish_index_record(bigint,timestamp with time zone,text[])'), ('public.publish_indexes(timestamp with time zone)'),
  ('public.publish_ingest_status()'), ('public.publish_stamp(text[],timestamp with time zone)'),
  ('public.publish_queue(text,jsonb,text)');

select is((select count(*)::int from t_rpc where to_regprocedure(sig) is not null), 14, 'B3 the 14 publish RPCs exist');
select is_empty($$
  select t.sig from t_rpc t join pg_proc p on p.oid = to_regprocedure(t.sig)
   where not p.prosecdef or p.proconfig is null or not ('search_path=""' = any (p.proconfig))
$$, 'B3 every publish RPC is SECURITY DEFINER with an empty search_path');
select is_empty($$
  select r.r || ' ' || t.sig from t_rpc t cross join (values ('anon'), ('authenticated')) r (r)
   where to_regprocedure(t.sig) is not null and has_function_privilege(r.r, to_regprocedure(t.sig), 'execute')
$$, 'B3 anon and authenticated cannot execute any publish RPC');
select is_empty($$
  select t.sig from t_rpc t
   where to_regprocedure(t.sig) is not null and not has_function_privilege('service_role', to_regprocedure(t.sig), 'execute')
$$, 'B3 service_role can execute every publish RPC');

-- ------------------------------------------------------ B4 ops state tables

create temp table t_ops (rel text);
insert into t_ops values ('ops.publish_files'), ('ops.publish_indexes'), ('ops.safe_version_rows');
select is((select count(*)::int from t_ops where to_regclass(rel) is not null), 3, 'B4 the three ops publisher tables exist');
select is_empty($$
  select t.rel from t_ops t join pg_class c on c.oid = to_regclass(t.rel) where not c.relrowsecurity
$$, 'B4 RLS is on for every ops publisher table');
select is_empty($$
  select schemaname || '.' || tablename from pg_policies
   where schemaname = 'ops' and tablename in ('publish_files', 'publish_indexes', 'safe_version_rows')
$$, 'B4 no ops publisher table has a policy');
select is_empty($$
  select r.r || ' ' || p.p || ' on ' || t.rel
    from t_ops t
   cross join (values ('anon'), ('authenticated'), ('service_role')) r (r)
   cross join (values ('select'), ('insert'), ('update'), ('delete'), ('truncate'), ('references'), ('trigger')) p (p)
   where to_regclass(t.rel) is not null and has_table_privilege(r.r, to_regclass(t.rel), p.p)
$$, 'B4 anon, authenticated and service_role have no privilege on the ops publisher tables');

-- ----------------------------------------------------------- B5 publish_seq

create temp table t_seq as
select g, public.publish_next_seq() s from generate_series(1, 3) g;
select is((select bool_and(s > coalesce(prev, s - 1)) from (select s, lag(s) over (order by g) prev from t_seq) x), true,
  'B5 publish_next_seq gives a higher value on every call');

-- ----------------------------------------------------------- B6 publish_queue

delete from public.jobs;
select is(left(pg_temp.val($q$select public.publish_queue('renormalize_cve', '{}', 'b6-x')::text$q$), 9), 'ERR 22023',
  'B6 a non-publish kind is refused with 22023');
select is(left(pg_temp.val($q$select public.publish_queue('publish_index', '{}', '')::text$q$), 9), 'ERR 22023',
  'B6 a blank dedup key is refused with 22023');
select pg_temp.val($q$select public.publish_queue('publish_index', '{}', 'index')::text$q$) from generate_series(1, 3);
select is((select count(*)::int from public.jobs where dedup_key = 'index' and status = 'pending' and kind = 'publish_index'), 1,
  'B6 queueing the same key three times leaves one pending row');

-- ----------------------------------------------------------- B7 publish_stamp

insert into public.publish_log (cve_id, upstream_at, ingested_at, published_at) values
  ('CVE-2099-0701', '2026-12-01T00:00:00Z', now(), null),
  ('CVE-2099-0701', '2026-12-02T00:00:00Z', now(), '2026-12-02T01:00:00Z'),
  ('CVE-2099-0702', '2026-12-01T00:00:00Z', now(), null);
select is(pg_temp.val($q$select public.publish_stamp(array['CVE-2099-0701'], '2026-12-11T00:00:00Z')::text$q$), '1',
  'B7 publish_stamp returns the one unstamped row of the named CVE');
select is((select string_agg(cve_id || '@' || coalesce(to_char(published_at at time zone 'UTC', 'MM-DD"T"HH24'), 'null'), ',' order by cve_id, upstream_at)
             from public.publish_log where cve_id like 'CVE-2099-07%'),
  'CVE-2099-0701@12-11T00,CVE-2099-0701@12-02T01,CVE-2099-0702@null',
  'B7 an already stamped row and another CVE''s row are unchanged');

-- ---------------------------------------------------------- B8 publish_indexes

delete from ops.publish_indexes;
select public.publish_index_record(9001, now() - interval '10 days', array['v1/catalog.000000000000000a.json']);
select public.publish_index_record(9002, now() - interval '2 days', array['v1/catalog.000000000000000b.json', 'v1/signals.000000000000000c.json']);
select public.publish_index_record(9003, now() - interval '1 hour', array['v1/catalog.000000000000000b.json']);
select is(pg_temp.val($q$select (public.publish_indexes(null) -> 'live' ->> 'seq')$q$), '9003',
  'B8 live is the index with the highest seq');
select is(pg_temp.val($q$select (public.publish_indexes(null) -> 'since')::text$q$), 'null',
  'B8 a null cutoff gives no since record');
select is(pg_temp.val($q$select (public.publish_indexes(now() - interval '7 days') -> 'since' -> 'paths')::text$q$),
  '["v1/catalog.000000000000000b.json", "v1/signals.000000000000000c.json"]',
  'B8 since unions the paths of every index in the last 7 days, once each, and leaves out older ones');

-- ------------------------------------------------------ B9 publish_vendor_source

insert into public.vendors (slug, name) values ('u35v', 'U35 Vendor');
insert into public.cve_records (cve_id, in_scope, state, withdrawn_at, raw, raw_sha256)
values ('CVE-2099-0901', 'since_2024', 'withdrawn', now(), '{}', repeat('a', 64));
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
values ('CVE-2099-0901', 'cna', 'U35 Vendor', 'Prod', (select id from public.vendors where slug = 'u35v'), '[]', '6', repeat('b', 64));
select is(pg_temp.val($q$select public.publish_vendor_source('u35-no-such-vendor')::text$q$), '(null)',
  'B9 an unknown vendor gives null (the handler fails the job)');
select is(pg_temp.val($q$select string_agg(r ->> 'cve_id' || ':' || (r ->> 'state'), ',')
                         from jsonb_array_elements(public.publish_vendor_source('u35v') -> 'records') r$q$),
  'CVE-2099-0901:withdrawn', 'B9 a withdrawn record stays in its vendor''s source, as withdrawn (D-47)');

-- ------------------------------------------------------- B10 publish_file_set

select is(left(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/../x.json', repeat('a', 64), 1)::text$q$), 9),
  'ERR 23514', 'B10 a path outside the CLI allowlist is refused');
select is(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/catalog.0123456789abcdef.json', repeat('a', 64), 1)::text$q$),
  '', 'B10 an allowlisted path is stored');

-- ------------------------------------------------------------- B11 schedules

select is((select count(*)::int from cron.job where jobname in ('publish-index', 'collect-old-files') and not active), 2,
  'B11 the publish-index and collect-old-files schedules exist and are disabled (U3.7 enables them)');
select is((select command from cron.job where jobname = 'publish-index'),
  $c$select public.publish_queue('publish_index', '{}'::jsonb, 'index')$c$,
  'B11 publish-index only queues a publish_index job, keyed as the handlers queue it');
select is((select command from cron.job where jobname = 'collect-old-files'),
  $c$select public.publish_queue('collect_old_files', '{}'::jsonb, 'collect_old_files')$c$,
  'B11 collect-old-files only queues a collect_old_files job');

select * from finish();
rollback;
