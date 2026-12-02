-- U1.3 function auth and schedule helpers (pgTAP, run by `supabase test db`).
-- C20: the Edge Function secret lives in Vault and is never in cron.job text.
-- C21: pg_net calls have a timeout and failed responses are listed. The secret
-- values below are fake test literals. Everything runs in one transaction and
-- is rolled back, so the Vault secrets, cron rows and queued requests vanish.
-- Calls into ops go through pg_temp.run or pg_temp.state, so a missing
-- function fails one test instead of aborting the file.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(35);

-- Runs q and returns its first column as text, or 'ERROR <sqlstate>: <message>'.
-- The block is a subtransaction, so a failed call leaves nothing behind.
create function pg_temp.run(q text) returns text
language plpgsql as $$
declare
  v text;
begin
  execute q into v;
  return v;
exception when others then
  return 'ERROR ' || sqlstate || ': ' || sqlerrm;
end;
$$;

-- Runs q and returns 'ok' or the SQLSTATE it raised.
create function pg_temp.state(q text) returns text
language plpgsql as $$
begin
  execute q;
  return 'ok';
exception when others then
  return sqlstate;
end;
$$;

-- --------------------------------------------------------- P3: signatures

select has_schema('ops', 'schema ops exists');

select has_function('ops', 'call_function', array['text', 'jsonb'],
  'ops.call_function(text, jsonb) exists');

select has_function('ops', 'register_schedule', array['text', 'text', 'text', 'boolean'],
  'ops.register_schedule(text, text, text, boolean) exists');

select has_function('ops', 'function_failures', array['interval'],
  'ops.function_failures(interval) exists');

select function_returns('ops', 'call_function', array['text', 'jsonb'], 'bigint',
  'ops.call_function returns bigint (the pg_net request id)');

select function_returns('ops', 'register_schedule', array['text', 'text', 'text', 'boolean'], 'bigint',
  'ops.register_schedule returns bigint (the cron jobid)');

-- ------------------------------------------------------ N8: privileges

-- Guard: the ACL checks below pass vacuously if ops has no functions.
select cmp_ok(
  (select count(*)::int from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'ops'),
  '>=', 3, 'ops has at least the three helper functions');

-- Read from the ACL so a grant to PUBLIC (grantee 0) is named.
select is_empty($$
  select case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from pg_namespace n
   cross join lateral aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
   where n.nspname = 'ops' and a.privilege_type = 'USAGE'
     and (a.grantee = 0 or a.grantee in ('anon'::regrole, 'authenticated'::regrole))
$$, 'PUBLIC, anon and authenticated have no usage on schema ops');

select is_empty($$
  select p.oid::regprocedure::text || ' to '
         || case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   cross join lateral aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
   where n.nspname = 'ops' and a.privilege_type = 'EXECUTE'
     and (a.grantee = 0 or a.grantee in ('anon'::regrole, 'authenticated'::regrole))
$$, 'no function in ops is executable by PUBLIC, anon or authenticated (ACL)');

select is_empty($$
  select r.r || ' can use ops or execute ' || coalesce(p.oid::regprocedure::text, '-')
    from pg_namespace n
    left join pg_proc p on p.pronamespace = n.oid
   cross join (values ('anon'), ('authenticated')) r (r)
   where n.nspname = 'ops'
     and (has_schema_privilege(r.r, n.oid, 'usage')
          or (p.oid is not null and has_function_privilege(r.r, p.oid, 'execute')))
$$, 'anon and authenticated have no effective usage on ops or execute on its functions');

-- ops is internal: pg_cron runs as postgres, so service_role gets nothing either.
select is_empty($$
  select 'usage on ops' from pg_namespace n
   cross join lateral aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
   where n.nspname = 'ops' and a.privilege_type = 'USAGE' and a.grantee = 'service_role'::regrole
  union all
  select 'execute ' || p.oid::regprocedure::text
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   cross join lateral aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
   where n.nspname = 'ops' and a.privilege_type = 'EXECUTE' and a.grantee = 'service_role'::regrole
$$, 'service_role has no usage on schema ops and no execute on its functions (ACL)');

-- ------------------------------------------------------- N9: no schedules

select is((select count(*)::int from cron.job), 0,
  'cron.job is empty after migrations (this unit registers no schedule)');

-- ------------------------------------- N12: call_function needs both secrets

select is_empty($$
  select name from vault.secrets
   where name in ('edge_function_secret', 'edge_function_base_url', 'edge_function_base_url_off')
$$, 'precondition: no edge_function Vault secrets exist before the test creates them');

select vault.create_secret('http://127.0.0.1:54321', 'edge_function_base_url');

select is(pg_temp.state($q$select ops.call_function('ingest-cves')$q$), 'P0002',
  'call_function raises P0002 when the edge_function_secret Vault secret is missing');

select vault.create_secret('test-only-not-a-secret-u13', 'edge_function_secret');
select vault.update_secret(id, null, 'edge_function_base_url_off')
  from vault.secrets where name = 'edge_function_base_url';

select is(pg_temp.state($q$select ops.call_function('ingest-cves')$q$), 'P0002',
  'call_function raises P0002 when the edge_function_base_url Vault secret is missing');

select is((select count(*)::int from net.http_request_queue where url like '%/functions/v1/ingest-cves'), 0,
  'no request was queued while a Vault secret was missing');

select vault.update_secret(id, null, 'edge_function_base_url')
  from vault.secrets where name = 'edge_function_base_url_off';

-- ------------------------------------------- P6: call_function queues a POST

create temp table call_r on commit drop as
select pg_temp.run($q$select ops.call_function('ingest-cves')$q$) as v;

select matches((select v from call_r), '^[0-9]+$',
  'call_function returns a pg_net request id when both secrets exist');

select is(
  (select count(*)::int from net.http_request_queue q
    where q.id::text = (select v from call_r)
      and q.url = 'http://127.0.0.1:54321/functions/v1/ingest-cves'
      and q.method = 'POST'),
  1, 'the queued request is a POST to <base_url>/functions/v1/ingest-cves');

-- A function may use its full 150 s wall clock; a shorter pg_net timeout (the
-- 5000 ms default) would make function_failures report false timeouts.
select cmp_ok(
  (select q.timeout_milliseconds from net.http_request_queue q where q.id::text = (select v from call_r)),
  '>=', 150000, 'the queued request has timeout_milliseconds >= 150000');

-- D-58: the secret sits in the pg_net queue headers; only its presence is checked.
select is(
  (select count(*)::int from net.http_request_queue q
    where q.id::text = (select v from call_r) and q.headers ? 'x-edge-secret'),
  1, 'the queued request carries the x-edge-secret header');

-- --------------------------------------- P4, N10: register_schedule, disabled

create temp table reg_r on commit drop as
select pg_temp.run($q$select ops.register_schedule('u13-test', '*/15 * * * *', 'ingest-cves')$q$) as v;

select is((select v from reg_r), (select jobid::text from cron.job where jobname = 'u13-test'),
  'register_schedule returns the jobid of the new u13-test cron row');

select is((select active from cron.job where jobname = 'u13-test'), false,
  'a schedule registered with the default p_active is disabled');

select is((select position('test-only-not-a-secret-u13' in command) from cron.job where jobname = 'u13-test'), 0,
  'cron.job.command does not contain the secret value');

select is((select position('x-edge-secret' in lower(command)) from cron.job where jobname = 'u13-test'), 0,
  'cron.job.command does not contain the x-edge-secret header name');

select is((select position('127.0.0.1' in command) + position('functions/v1' in command)
             from cron.job where jobname = 'u13-test'), 0,
  'cron.job.command does not contain the base URL');

select is((select position($s$ops.call_function('ingest-cves')$s$ in command) > 0
             from cron.job where jobname = 'u13-test'), true,
  'cron.job.command calls ops.call_function(''ingest-cves'')');

-- ---------------------------------------------------- P5: idempotent re-run

create temp table reg2_r on commit drop as
select pg_temp.run($q$select ops.register_schedule('u13-test', '*/15 * * * *', 'ingest-cves')$q$) as v;

select is((select count(*)::int from cron.job where jobname = 'u13-test'), 1,
  'registering the same job name again leaves exactly one row');

select is((select v from reg2_r), (select jobid::text from cron.job where jobname = 'u13-test'),
  'the re-run returns the jobid of the one u13-test row');

select pg_temp.run($q$select ops.register_schedule('u13-test', '*/15 * * * *', 'ingest-cves', p_active => true)$q$);

select is((select active from cron.job where jobname = 'u13-test'), true,
  'register_schedule with p_active => true makes the row active');

-- -------------------------------------------- N11: function name is checked

select is(pg_temp.state($q$select ops.register_schedule('u13-bad-1', '*/15 * * * *', 'x''); drop table jobs; --')$q$),
  '22023', 'register_schedule raises 22023 for a function name with SQL in it');

select is(pg_temp.state($q$select ops.register_schedule('u13-bad-2', '*/15 * * * *', '../x')$q$),
  '22023', 'register_schedule raises 22023 for a function name with a path in it');

select is(pg_temp.state($q$select ops.register_schedule('u13-bad-3', '*/15 * * * *', '')$q$),
  '22023', 'register_schedule raises 22023 for an empty function name');

select is((select array_agg(jobname order by jobname) from cron.job), array['u13-test']::text[],
  'the rejected names added no cron row (only u13-test exists)');

-- --------------------------------------------- P7: function_failures (C21)

insert into net._http_response (id, status_code, timed_out, error_msg, created) values
  (913000001, 500,  false, null,                    now() - interval '1 hour'),
  (913000002, null, true,  'Timeout was reached',   now() - interval '1 hour'),
  (913000003, null, false, 'Could not resolve host', now() - interval '1 hour'),
  (913000004, 200,  false, null,                    now() - interval '1 hour'),
  (913000005, 500,  false, null,                    now() - interval '2 days'),
  (913000006, 404,  false, null,                    now() - interval '1 hour');

select is(
  pg_temp.run($q$select string_agg(id::text, ',' order by id) from ops.function_failures()
                  where id between 913000001 and 913000006$q$),
  '913000001,913000002,913000003,913000006',
  'function_failures() lists recent 500, 404, timed-out and errored responses, not a 200 or one older than 1 day');

select is(
  pg_temp.run($q$select string_agg(id::text, ',' order by id) from ops.function_failures(interval '3 days')
                  where id between 913000001 and 913000006$q$),
  '913000001,913000002,913000003,913000005,913000006',
  'function_failures(3 days) also lists the 2-day-old 500');

select * from finish();
rollback;
