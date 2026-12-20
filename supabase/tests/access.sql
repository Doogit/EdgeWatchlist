-- U0.6 access tests (pgTAP, run by `supabase test db`). Rule 4, deny by default
-- (D-42, D-58). Every object list is read from the catalog at test time, so a
-- table, function or sequence added by a later migration is covered without
-- editing this file. Everything runs in one transaction and is rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(88);

-- Runs one statement as role r and returns its SQLSTATE, or 'ok' if it ran.
-- The role is reset before returning, so the caller stays postgres.
create function pg_temp.attempt(r text, q text) returns text
language plpgsql as $$
declare
  state text := 'ok';
begin
  execute format('set local role %I', r);
  begin
    execute q;
  exception when others then
    state := sqlstate;
  end;
  execute 'reset role';
  return state;
end;
$$;

-- Calls claim_jobs(n) once as role r and returns what it claimed. p_kinds is
-- required from 0012; these tests use only these two kinds.
create function pg_temp.claim_as(r text, n int) returns setof public.jobs
language plpgsql as $$
begin
  execute format('set local role %I', r);
  return query select * from public.claim_jobs(n, interval '1 minute', array['publish_vendor', 'publish_index']);
  execute 'reset role';
end;
$$;

-- ------------------------------------------- guards against a vacuous pass

select cmp_ok(
  (select count(*)::int from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind in ('r', 'p')),
  '>=', 11, 'public has at least the 11 tables from 0001');

select has_function('public', 'claim_jobs', array['integer', 'interval', 'text[]'],
  'public.claim_jobs(integer, interval, text[]) exists (U2.12, 0012)');

select cmp_ok(
  (select count(*)::int from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind = 'S'),
  '>=', 1, 'public has at least one sequence');

-- ------------------------------------------------- privileges, from catalog

-- The object checks below read only public. Any other schema anon or
-- authenticated can use must be one Supabase manages, so a new schema granted
-- to them fails here. The list is the local stack's set (CLI 2.122.1,
-- Postgres 17), read with has_schema_privilege(role, oid, 'usage').
select is_empty($$
  select r.r || ' usage on ' || n.nspname
    from pg_namespace n cross join (values ('anon'), ('authenticated')) r (r)
   where has_schema_privilege(r.r, n.oid, 'usage') and n.nspname !~ '^pg_(toast_)?temp_'
     and n.nspname not in ('auth', 'extensions', 'graphql', 'graphql_public', 'information_schema',
                           'net', 'pg_catalog', 'public', 'realtime', 'storage', 'supabase_functions')
$$, 'anon and authenticated have usage only on public and the Supabase-managed schemas');

select is_empty($$
  select r.r || ' create on ' || n.nspname
    from pg_namespace n cross join (values ('anon'), ('authenticated')) r (r)
   where has_schema_privilege(r.r, n.oid, 'create') and n.nspname !~ '^pg_(toast_)?temp_'
$$, 'anon and authenticated cannot create objects in any schema (temp schemas aside)');

select is_empty($$
  select r.r || ' ' || p.p || ' on ' || c.relname
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    cross join (values ('anon'), ('authenticated')) r (r)
    cross join (values ('select'), ('insert'), ('update'), ('delete'),
                       ('truncate'), ('references'), ('trigger')) p (p)
   where n.nspname = 'public' and c.relkind in ('r', 'p', 'v', 'm', 'f')
     and has_table_privilege(r.r, c.oid, p.p)
$$, 'anon and authenticated have no table privileges in public');

select is_empty($$
  select r.r || ' ' || p.p || ' on a column of ' || c.relname
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    cross join (values ('anon'), ('authenticated')) r (r)
    cross join (values ('select'), ('insert'), ('update'), ('references')) p (p)
   where n.nspname = 'public' and c.relkind in ('r', 'p', 'v', 'm', 'f')
     and has_any_column_privilege(r.r, c.oid, p.p)
$$, 'anon and authenticated have no column privileges in public');

select is_empty($$
  select r.r || ' execute ' || p.oid::regprocedure::text
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    cross join (values ('anon'), ('authenticated')) r (r)
   where n.nspname = 'public' and has_function_privilege(r.r, p.oid, 'execute')
$$, 'anon and authenticated cannot execute any function in public');

select is_empty($$
  select r.r || ' ' || p.p || ' on ' || c.relname
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    cross join (values ('anon'), ('authenticated')) r (r)
    cross join (values ('usage'), ('select'), ('update')) p (p)
   where n.nspname = 'public' and c.relkind = 'S'
     and has_sequence_privilege(r.r, c.oid, p.p)
$$, 'anon and authenticated have no sequence privileges in public');

-- has_function_privilege follows PUBLIC too, but this reads the ACL itself, so
-- a grant to PUBLIC is named even if a later role change hides it.
select is_empty($$
  select p.oid::regprocedure::text
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   cross join lateral aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
   where n.nspname = 'public' and a.privilege_type = 'EXECUTE' and a.grantee = 0
$$, 'no function in public is executable by PUBLIC');

-- Default privileges (0001 revokes them), so a later object does not get a
-- grant on creation. A global entry is the whole ACL; a schema entry adds to it.
select is_empty($$
  select d.defaclobjtype::text || ' in ' || coalesce(nullif(d.defaclnamespace, 0)::regnamespace::text, 'all schemas')
         || ' to ' || case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from pg_default_acl d cross join lateral aclexplode(d.defaclacl) a
   where d.defaclrole = 'postgres'::regrole
     and d.defaclnamespace in (0, 'public'::regnamespace)
     and (a.grantee = 0 or a.grantee in ('anon'::regrole, 'authenticated'::regrole))
$$, 'postgres default privileges give anon, authenticated and PUBLIC nothing');

-- With no global entry for functions, the built-in default gives PUBLIC execute.
select ok(exists (select 1 from pg_default_acl
                   where defaclrole = 'postgres'::regrole and defaclnamespace = 0 and defaclobjtype = 'f'),
  'postgres has a global default for functions (the built-in PUBLIC execute is revoked)');

-- ------------------------------------------------ real attempts, as the role

-- Each table, each verb, as anon and as authenticated. A denial is SQLSTATE
-- 42501. An INSERT that is granted also fails with 42501 (RLS, no policy), so
-- this cannot see an INSERT grant; the catalog checks above catch that.
create temp table attempts on commit drop as
select r.r as role, c.relname as tbl, v.verb,
       pg_temp.attempt(r.r, case v.verb
         when 'select' then format('select 1 from public.%I limit 1', c.relname)
         when 'insert' then format('insert into public.%I default values', c.relname)
         -- `= default` is valid even for an identity column (428C9 otherwise)
         when 'update' then format('update public.%I set %I = default where false', c.relname, a.attname)
         when 'delete' then format('delete from public.%I where false', c.relname)
       end) as state
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  join lateral (select attname from pg_attribute
                 where attrelid = c.oid and attnum > 0 and not attisdropped
                 order by attnum limit 1) a on true
 cross join (values ('anon'), ('authenticated')) r (r)
 cross join (values ('select'), ('insert'), ('update'), ('delete')) v (verb)
 where n.nspname = 'public' and c.relkind in ('r', 'p');

select cmp_ok((select count(*)::int from attempts), '>=', 11 * 2 * 4,
  'a real select, insert, update and delete was tried on every public table');

select is_empty($$
  select role || ' ' || verb || ' on ' || tbl || ' gave ' || state
    from attempts where state <> '42501'
$$, 'every real table attempt as anon or authenticated fails with 42501');

select is(pg_temp.attempt('anon', $q$select public.claim_jobs(1, interval '1 minute', array['publish_vendor'])$q$),
  '42501', 'anon calling claim_jobs fails with 42501');

select is(pg_temp.attempt('authenticated', $q$select public.claim_jobs(1, interval '1 minute', array['publish_vendor'])$q$),
  '42501', 'authenticated calling claim_jobs fails with 42501');

select is(pg_temp.attempt('anon', $q$select nextval('public.publish_seq')$q$),
  '42501', 'anon calling nextval on publish_seq fails with 42501');

-- ------------------------------------------------------------- RLS (rule 4)

select is_empty($$
  select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
   where n.nspname = 'public' and c.relkind in ('r', 'p') and not c.relrowsecurity
$$, 'every table in public has row-level security enabled');

-- Every schema, so a storage.objects policy (an anon upload is a write
-- endpoint, D-38) fails too. The two cron policies are pg_cron's own: they
-- filter on username = current_user, and anon has no usage on cron (below).
select is_empty($$
  select schemaname || '.' || tablename || ': ' || policyname from pg_policies
   where (schemaname, tablename, policyname) not in (
     ('cron', 'job', 'cron_job_policy'), ('cron', 'job_run_details', 'cron_job_run_details_policy'))
$$, 'no table in any schema has a policy, except pg_cron''s own two');

-- -------------------------------------------------------------- claim_jobs

-- Read from the ACL, not has_function_privilege, so a grant to PUBLIC (grantee
-- 0) is caught. postgres is the owner.
select results_eq($$
  select distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure('public.claim_jobs(integer, interval, text[])')),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure('public.claim_jobs(integer, interval, text[])'))))) a
   where a.privilege_type = 'EXECUTE'
   order by 1
$$, $$ values ('postgres'), ('service_role') $$,
  'claim_jobs is executable by its owner and service_role only');

select ok(coalesce(has_function_privilege('service_role', to_regprocedure('public.claim_jobs(integer, interval, text[])'), 'execute'), false),
  'service_role can execute claim_jobs');

-- Dedup race (re-review A3, fixed in PR #2, commit a247a76). An expired running
-- job and a pending job share a dedup_key. Before the fix the "same key is
-- running" check also required r.locked_until >= now(), so the expired job did
-- not block the pending one: one call claimed both (count 2) and two publishes
-- of one vendor ran at once. After the fix it claims only the expired job.
insert into public.jobs (kind, payload, dedup_key, status, attempts, run_after, locked_until, started_at)
values ('publish_vendor', '{}', 'u06-race', 'running', 1,
        now() - interval '2 hours', now() - interval '1 hour', now() - interval '2 hours');
insert into public.jobs (kind, payload, dedup_key, status, run_after)
values ('publish_vendor', '{}', 'u06-race', 'pending', now() - interval '1 hour');

-- The call runs as service_role, so it also proves service_role can call it.
create temp table claimed on commit drop as select * from pg_temp.claim_as('service_role', 10);

select is((select count(*)::int from claimed where dedup_key = 'u06-race'), 1,
  'one claim_jobs call claims only one of two jobs that share a dedup_key');

select is((select array_agg(attempts order by attempts) from claimed where dedup_key = 'u06-race'), array[2],
  'the claimed job is the expired running one (attempt 2), not the pending one');

select is((select status from public.jobs where dedup_key = 'u06-race' and attempts = 0), 'pending',
  'the pending job with the same dedup_key stays pending');

-- anon-check.sh's self-test row has run_after -infinity, so claim_jobs(1)
-- takes it even if a real job with a past run_after appears just before.
insert into public.jobs (kind, payload, dedup_key, max_attempts, run_after)
values ('publish_index', '{"selftest": true}', 'anon-check-selftest-u06', 1, '-infinity');
insert into public.jobs (kind, payload, dedup_key, run_after)
values ('publish_vendor', '{}', 'vendor:u06-real', now() - interval '1 hour');

select results_eq($$ select dedup_key from pg_temp.claim_as('service_role', 1) $$,
  $$ values ('anon-check-selftest-u06'::text) $$,
  'claim_jobs(1) takes the run_after -infinity self-test row before a real job');

-- ---------------------------------------------- ingest-cves RPCs (U1.4, 0007)

-- Named here as well as by the catalog checks above, so a missing function
-- fails (42883) instead of passing an empty list.
select is(pg_temp.attempt('anon', $q$select public.ingest_cvelist_start()$q$),
  '42501', 'anon calling ingest_cvelist_start fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_cvelist_start()$q$),
  '42501', 'authenticated calling ingest_cvelist_start fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.ingest_cvelist_apply(1, null, 'x', '[]', '[]', '[]', '{}', '[]')$q$),
  '42501', 'anon calling ingest_cvelist_apply fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_cvelist_apply(1, null, 'x', '[]', '[]', '[]', '{}', '[]')$q$),
  '42501', 'authenticated calling ingest_cvelist_apply fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.ingest_cvelist_fail(1, 'x', '{}')$q$),
  '42501', 'anon calling ingest_cvelist_fail fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_cvelist_fail(1, 'x', '{}')$q$),
  '42501', 'authenticated calling ingest_cvelist_fail fails with 42501');

select results_eq($$
  select f, string_agg(distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end, ',' order by
                       case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end)
    from (values ('public.ingest_cvelist_start()'),
                 ('public.ingest_cvelist_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb)'),
                 ('public.ingest_cvelist_fail(bigint, text, jsonb)')) v (f)
   cross join lateral aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure(v.f)),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure(v.f))))) a
   where a.privilege_type = 'EXECUTE'
   group by f order by f
$$, $$ values ('public.ingest_cvelist_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb)', 'postgres,service_role'),
              ('public.ingest_cvelist_fail(bigint, text, jsonb)', 'postgres,service_role'),
              ('public.ingest_cvelist_start()', 'postgres,service_role') $$,
  'the ingest-cves RPCs are executable by their owner and service_role only');

-- ------------------------------------ ingest-kev and ingest-epss RPCs (U1.6, 0010)

select is(pg_temp.attempt('anon', $q$select public.ingest_kev_start()$q$), '42501', 'anon calling ingest_kev_start fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_kev_start()$q$), '42501', 'authenticated calling ingest_kev_start fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.ingest_kev_held(array['CVE-2022-1'])$q$), '42501', 'anon calling ingest_kev_held fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_kev_held(array['CVE-2022-1'])$q$), '42501', 'authenticated calling ingest_kev_held fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.ingest_kev_apply(1, null, 'x', '[]', '[]', '[]', '{}', '[]')$q$), '42501', 'anon calling ingest_kev_apply fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_kev_apply(1, null, 'x', '[]', '[]', '[]', '{}', '[]')$q$), '42501', 'authenticated calling ingest_kev_apply fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.ingest_epss_start()$q$), '42501', 'anon calling ingest_epss_start fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_epss_start()$q$), '42501', 'authenticated calling ingest_epss_start fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.ingest_epss_held_ids('', 10)$q$), '42501', 'anon calling ingest_epss_held_ids fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_epss_held_ids('', 10)$q$), '42501', 'authenticated calling ingest_epss_held_ids fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.ingest_epss_apply(1, null, 'x', '[]', '[]', '{}')$q$), '42501', 'anon calling ingest_epss_apply fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_epss_apply(1, null, 'x', '[]', '[]', '{}')$q$), '42501', 'authenticated calling ingest_epss_apply fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.ingest_signals_skip('kev', 1, '{}')$q$), '42501', 'anon calling ingest_signals_skip fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_signals_skip('kev', 1, '{}')$q$), '42501', 'authenticated calling ingest_signals_skip fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.ingest_signals_fail('kev', 1, 'x', '{}')$q$), '42501', 'anon calling ingest_signals_fail fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.ingest_signals_fail('kev', 1, 'x', '{}')$q$), '42501', 'authenticated calling ingest_signals_fail fails with 42501');

select results_eq($$
  select f, string_agg(distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end, ',' order by
                       case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end)
    from (values ('public.ingest_kev_start()'),
                 ('public.ingest_kev_held(text[])'),
                 ('public.ingest_kev_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb)'),
                 ('public.ingest_epss_start()'),
                 ('public.ingest_epss_held_ids(text, integer)'),
                 ('public.ingest_epss_apply(bigint, text, text, jsonb, jsonb, jsonb)'),
                 ('public.ingest_signals_skip(text, bigint, jsonb)'),
                 ('public.ingest_signals_fail(text, bigint, text, jsonb)')) v (f)
   cross join lateral aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure(v.f)),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure(v.f))))) a
   where a.privilege_type = 'EXECUTE'
   group by f order by f
$$, $$ values ('public.ingest_epss_apply(bigint, text, text, jsonb, jsonb, jsonb)', 'postgres,service_role'),
              ('public.ingest_epss_held_ids(text, integer)', 'postgres,service_role'),
              ('public.ingest_epss_start()', 'postgres,service_role'),
              ('public.ingest_kev_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb)', 'postgres,service_role'),
              ('public.ingest_kev_held(text[])', 'postgres,service_role'),
              ('public.ingest_kev_start()', 'postgres,service_role'),
              ('public.ingest_signals_fail(text, bigint, text, jsonb)', 'postgres,service_role'),
              ('public.ingest_signals_skip(text, bigint, jsonb)', 'postgres,service_role') $$,
  'the ingest-kev and ingest-epss RPCs are executable by their owner and service_role only');

-- Every 0010 RPC is SECURITY INVOKER (settled decision); the SSVC trigger function is not an RPC (it lives in ops).
select is_empty($$
  select p.oid::regprocedure::text from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   where n.nspname = 'public' and p.prosecdef and (p.proname like 'ingest\_kev\_%' or p.proname like 'ingest\_epss\_%' or p.proname like 'ingest\_signals\_%')
$$, 'no ingest-kev, ingest-epss or ingest-signals RPC in public is SECURITY DEFINER');

-- ------------------------------------ renormalize RPCs (U2.12, 0012)

select is(pg_temp.attempt('anon', $q$select public.queue_renormalize('3', 10)$q$), '42501', 'anon calling queue_renormalize fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.queue_renormalize('3', 10)$q$), '42501', 'authenticated calling queue_renormalize fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.renormalize_cve_apply(1, 1, 'CVE-2099-1', '3', repeat('a', 64), '[]', '[]')$q$), '42501', 'anon calling renormalize_cve_apply fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.renormalize_cve_apply(1, 1, 'CVE-2099-1', '3', repeat('a', 64), '[]', '[]')$q$), '42501', 'authenticated calling renormalize_cve_apply fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.claim_jobs(1, interval '1 minute', array['renormalize_cve'])$q$), '42501', 'anon calling claim_jobs with kinds fails with 42501');

select results_eq($$
  select f, string_agg(distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end, ',' order by
                       case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end)
    from (values ('public.queue_renormalize(text, integer)'),
                 ('public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb)'),
                 ('public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb, text)')) v (f)
   cross join lateral aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure(v.f)),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure(v.f))))) a
   where a.privilege_type = 'EXECUTE'
   group by f order by f collate "C"
$$, $$ values ('public.queue_renormalize(text, integer)', 'postgres,service_role'),
              ('public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb)', 'postgres,service_role'),
              ('public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb, text)', 'postgres,service_role') $$,
  'the renormalize RPCs are executable by their owner and service_role only');

-- ------------------------------------ publish lock and bootstrap (U3.7, 0022)

select is(pg_temp.attempt('anon', $q$select public.publish_lock_try('11111111-1111-4111-8111-111111111111', 160)$q$), '42501', 'anon calling publish_lock_try fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.publish_lock_try('11111111-1111-4111-8111-111111111111', 160)$q$), '42501', 'authenticated calling publish_lock_try fails with 42501');
select is(pg_temp.attempt('anon', $q$select public.publish_lock_release('11111111-1111-4111-8111-111111111111')$q$), '42501', 'anon calling publish_lock_release fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.publish_lock_release('11111111-1111-4111-8111-111111111111')$q$), '42501', 'authenticated calling publish_lock_release fails with 42501');

select results_eq($$
  select f, string_agg(distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end, ',' order by
                       case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end)
    from (values ('ops.publish_bootstrap()'),
                 ('public.publish_lock_release(uuid)'),
                 ('public.publish_lock_try(uuid, integer)')) v (f)
   cross join lateral aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure(v.f)),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure(v.f))))) a
   where a.privilege_type = 'EXECUTE'
   group by f order by f
$$, $$ values ('ops.publish_bootstrap()', 'postgres'),
              ('public.publish_lock_release(uuid)', 'postgres,service_role'),
              ('public.publish_lock_try(uuid, integer)', 'postgres,service_role') $$,
  'the publish lock RPCs are executable by their owner and service_role only; ops.publish_bootstrap() by its owner only');

-- ------------------------------------ catalog_kev (0024, D-13 2026-12-14)

select is(pg_temp.attempt('anon', $q$select public.catalog_kev()$q$), '42501', 'anon calling catalog_kev fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.catalog_kev()$q$), '42501', 'authenticated calling catalog_kev fails with 42501');

select results_eq($$
  select distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure('public.catalog_kev()')),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure('public.catalog_kev()'))))) a
   where a.privilege_type = 'EXECUTE'
   order by 1
$$, $$ values ('postgres'), ('service_role') $$,
  'catalog_kev is executable by its owner and service_role only');

select is(pg_temp.attempt('anon', $q$select public.renormalize_cve_descope(1, 1, 'CVE-2099-1', '3', repeat('a', 64), '[]', 'r')$q$), '42501', 'anon calling renormalize_cve_descope fails with 42501');
select is(pg_temp.attempt('authenticated', $q$select public.renormalize_cve_descope(1, 1, 'CVE-2099-1', '3', repeat('a', 64), '[]', 'r')$q$), '42501', 'authenticated calling renormalize_cve_descope fails with 42501');

select results_eq($$
  select distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure('public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text)')),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure('public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text)'))))) a
   where a.privilege_type = 'EXECUTE'
   order by 1
$$, $$ values ('postgres'), ('service_role') $$,
  'renormalize_cve_descope is executable by its owner and service_role only');

-- ------------------------------------------ published bucket (U3.2, D-50)

-- Public read goes through the Storage API's public route, which needs no
-- policy. Writes are the service role's only: Supabase grants anon and
-- authenticated DML on storage tables, so RLS with no policy (asserted above for
-- every schema) is what refuses them. These attempts prove it on the bucket.
select results_eq($$
  select public, file_size_limit, allowed_mime_types from storage.buckets where id = 'published'
$$, $$ values (true, 10485760::bigint, array['application/json']::text[]) $$,
  'the published bucket is public, 10 MiB per file, application/json only');

select is_empty($$
  select c.oid::regclass::text from pg_class c
   where c.oid in ('storage.objects'::regclass, 'storage.buckets'::regclass) and not c.relrowsecurity
$$, 'row-level security is on for storage.objects and storage.buckets');

-- An object to aim the update and delete attempts at, seeded as postgres.
insert into storage.objects (bucket_id, name, metadata)
select 'published', 'v1/access-test.json', '{"mimetype": "application/json"}'
 where exists (select 1 from storage.buckets where id = 'published');

select is((select count(*)::int from storage.objects where bucket_id = 'published' and name = 'v1/access-test.json'), 1,
  'a test object is in the published bucket (seeded as postgres)');

-- Runs one statement as role r: 'rows N' if it ran, else its SQLSTATE.
create function pg_temp.rows_as(r text, q text) returns text
language plpgsql as $$
declare
  n bigint;
  state text;
begin
  execute format('set local role %I', r);
  begin
    execute q;
    get diagnostics n = row_count;
    state := 'rows ' || n;
  exception when others then
    state := sqlstate;
  end;
  execute 'reset role';
  return state;
end;
$$;

-- An insert must fail (42501, RLS). An update or delete may fail (42501) or
-- touch no row (rows 0); the read-back below proves
-- nothing changed.
create temp table storage_attempts on commit drop as
select r.r as role, v.what, pg_temp.rows_as(r.r, v.q) as state, v.allowed
  from (values ('anon'), ('authenticated')) r (r)
 cross join (values
   ('insert object', $q$insert into storage.objects (bucket_id, name) values ('published', 'v1/index.json')$q$, array['42501']),
   ('update object', $q$update storage.objects set metadata = '{}' where bucket_id = 'published'$q$, array['42501', 'rows 0']),
   ('delete object', $q$delete from storage.objects where bucket_id = 'published'$q$, array['42501', 'rows 0']),
   ('insert bucket', $q$insert into storage.buckets (id, name, public) values ('anon-bucket', 'anon-bucket', true)$q$, array['42501']),
   ('update bucket', $q$update storage.buckets set public = false, allowed_mime_types = null where id = 'published'$q$, array['42501', 'rows 0']),
   ('delete bucket', $q$delete from storage.buckets where id = 'published'$q$, array['42501', 'rows 0'])
 ) v (what, q, allowed);

select is((select count(*)::int from storage_attempts), 12,
  'six storage writes were tried as anon and as authenticated');

select is_empty($$
  select role || ' ' || what || ' gave ' || state from storage_attempts where state <> all (allowed)
$$, 'anon and authenticated cannot insert, update or delete storage objects or buckets');

select results_eq($$
  select b.public, b.allowed_mime_types,
         (select count(*)::int from storage.objects o
           where o.bucket_id = b.id and o.name = 'v1/access-test.json'
             and o.metadata = '{"mimetype": "application/json"}'),
         (select count(*)::int from storage.objects o where o.bucket_id = b.id),
         (select count(*)::int from storage.buckets x where x.id = 'anon-bucket')
    from storage.buckets b where b.id = 'published'
$$, $$ values (true, array['application/json']::text[], 1, 1, 0) $$,
  'after the attempts the bucket is unchanged, holds only the test object, and no bucket was added');

-- ---------------------------------------------------------------- roles

-- No custom LOGIN role (D-42, D-58 2026-11-26, U7.3e 2026-12-20): the PUBLIC
-- grants on `net` are accepted only while this holds. The allowlist comes from
-- ops.allowed_login_roles() (single source of truth shared with ops.refresh_status()):
-- the Supabase-managed set plus hosted-managed `cli_login_postgres` (the CLI's
-- temporary remote-login role, read back on hosted 2026-12-20).
select is_empty($$
  select rolname from pg_roles
   where rolcanlogin and rolname <> all (ops.allowed_login_roles())
$$, 'no LOGIN role outside the Supabase-managed set');

select is_empty($$
  select rolname from pg_roles where rolname in ('anon', 'authenticated') and rolcanlogin
$$, 'anon and authenticated cannot log in');

-- has_*_privilege follows only inherited membership, so a grant of a
-- BYPASSRLS role WITH INHERIT FALSE (then SET ROLE) passes every check above.
select is_empty($$
  select m.member::regrole::text || ' is a member of ' || m.roleid::regrole::text
    from pg_auth_members m
   where m.member in ('anon'::regrole, 'authenticated'::regrole)
$$, 'anon and authenticated are members of no role');

-- ------------------------------------------------------------ net and cron

-- D-58 accepted exception, not asserted away here: Supabase's pg_net setup gives
-- PUBLIC usage on schema net, full DML on net.http_request_queue and
-- net._http_response, and execute on the net functions; anon and authenticated
-- get usage on net and execute on http_get/http_post. postgres cannot revoke
-- them. They are safe only while no custom LOGIN role exists (above), net and
-- cron are not exposed through the Data API, and no exposed function uses them.

select is_empty($$
  select r.r from (values ('anon'), ('authenticated')) r (r)
   where has_schema_privilege(r.r, 'cron', 'usage')
$$, 'anon and authenticated have no usage on schema cron');

-- The exposed schemas come from config.toml [api] schemas (PGRST_DB_SCHEMAS on
-- the local stack; not visible from SQL). PostgREST also reads pgrst.db_schemas
-- from the authenticator role's settings, which would override it: assert that
-- any such setting exposes public and graphql_public only. anon-check.sh reads
-- the effective list from the live API (the PGRST106 hint).
select is_empty($$
  select s.cfg from pg_db_role_setting d
    join pg_roles r on r.oid = d.setrole
   cross join lateral unnest(d.setconfig) s (cfg)
   where r.rolname = 'authenticator' and s.cfg like 'pgrst.db_schemas=%'
     and exists (select 1 from unnest(string_to_array(substr(s.cfg, length('pgrst.db_schemas=') + 1), ',')) x (nsp)
                  where btrim(x.nsp) not in ('public', 'graphql_public'))
$$, 'authenticator has no pgrst.db_schemas setting that exposes more than public and graphql_public');

-- A BEGIN ATOMIC body is in prosqlbody, not prosrc, so read it deparsed.
select is_empty($$
  select p.oid::regprocedure::text
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   where n.nspname in ('public', 'graphql_public')
     and (p.prosrc ~* '"?\m(net|cron)\M"?\s*\.'
          or (p.prosqlbody is not null and pg_get_function_sqlbody(p.oid) ~* '"?\m(net|cron)\M"?\s*\.'))
$$, 'no function in an exposed schema calls into net or cron (dynamic SQL is not seen)');

-- ------------------------------------------------------------ U3.12 vendor parts (0025, spec test 19)

create temp table t_u312_rpc (sig text);
insert into t_u312_rpc values
  ('public.publish_vendor_source(text,integer,integer)'),
  ('public.publish_file_set(text,text,text,text,integer,text,integer)');
select is((select count(*)::int from t_u312_rpc where to_regprocedure(sig) is not null), 2,
  'U3.12 the part forms of publish_vendor_source and publish_file_set exist');
select is_empty($$
  select r.r || ' ' || t.sig from t_u312_rpc t cross join (values ('anon'), ('authenticated')) r (r)
   where to_regprocedure(t.sig) is not null and has_function_privilege(r.r, to_regprocedure(t.sig), 'execute')
$$, 'U3.12 anon and authenticated cannot execute the part forms');
select is((select count(*)::int from t_u312_rpc
            where to_regprocedure(sig) is not null and has_function_privilege('service_role', to_regprocedure(sig), 'execute')), 2,
  'U3.12 service_role can execute the part forms');
select is(to_regprocedure('public.publish_vendor_source(text)')::text, null,
  'U3.12 the one-argument publish_vendor_source(text) no longer exists');
select isnt(to_regprocedure('ops.vendor_part(text,integer)')::text, null, 'U3.12 ops.vendor_part(text, integer) exists');
-- has_function_privilege follows PUBLIC too, so a grant to PUBLIC shows here as well.
select is_empty($$
  select r.r from (values ('anon'), ('authenticated'), ('service_role')) r (r)
   where to_regprocedure('ops.vendor_part(text,integer)') is not null
     and has_function_privilege(r.r, to_regprocedure('ops.vendor_part(text,integer)'), 'execute')
$$, 'U3.12 no role can execute ops.vendor_part');

-- Catalog-wide search_path pin for every SECURITY DEFINER function in public
-- and ops (U7.3e, G12): new functions are covered automatically.
select is_empty($$
  select case when n.nspname = 'public' then 'public.' else '' end || p.oid::regprocedure::text
    from pg_proc p
    join pg_namespace n on n.oid = p.pronamespace
   where n.nspname in ('public', 'ops')
     and p.prosecdef
     and not coalesce(p.proconfig, '{}'::text[]) @> array['search_path=""']
$$, 'every SECURITY DEFINER function in public and ops pins search_path = ''''');

-- ------------------------------------------------------------ U6.11 texts source (0029, spec test 13)

select is(pg_temp.attempt('anon', $q$select public.publish_texts_source()$q$),
  '42501', 'U6.11 anon calling publish_texts_source fails with 42501');

select is(pg_temp.attempt('authenticated', $q$select public.publish_texts_source()$q$),
  '42501', 'U6.11 authenticated calling publish_texts_source fails with 42501');

select * from finish();
rollback;
