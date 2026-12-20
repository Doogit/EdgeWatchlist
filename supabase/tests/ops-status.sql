-- U1.8 ops-status snapshot (pgTAP, run by `supabase test db`). D-44, D-58 dated
-- line 2026-12-03. Spec for the migration that adds:
--   public.ops_status        one row (id = 1): generated_at, per-source
--                            last_ok_at, failed_jobs, function_failures.
--                            Timestamps and counts only. RLS on, no policies;
--                            anon and authenticated get nothing; service_role
--                            may select it and do nothing else.
--   ops.refresh_status()     upserts that row from ingest_state, jobs and
--                            ops.function_failures() (default 6-hour window).
--                            postgres only (ops is internal, 0004).
--   cron job ops-status-refresh, every 5 minutes, run as postgres, plain SQL
--                            (`select ops.refresh_status()`, never
--                            ops.call_function or net). Registered disabled, like
--                            every schedule (function-auth.sql N9); it is enabled
--                            after deploy.
-- Rolled back. Calls that may not exist yet go through pg_temp helpers, so a
-- missing object fails one test instead of aborting the file.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(51);

-- Runs a scalar query and returns it as text, or 'ERR <sqlstate> <message>'.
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

-- Runs q as role r and returns 'ok' or the SQLSTATE it raised.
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

-- The snapshot row as text, without generated_at and the two live-measured sizes (U7.10: they move between two
-- refreshes of the same transaction; supabase/tests/ops-disk.sql tests them), for before/after comparisons.
create function pg_temp.snap() returns text
language sql as $$
  select pg_temp.val($q$select (to_jsonb(s) - 'generated_at' - 'database_bytes' - 'wal_bytes')::text from public.ops_status s$q$);
$$;

-- --------------------------------------------------------------- the table

select has_table('public', 'ops_status', 'public.ops_status exists');

select is(
  (select string_agg(column_name || ' ' || data_type || ' ' || is_nullable, ', ' order by column_name)
     from information_schema.columns where table_schema = 'public' and table_name = 'ops_status'),
  'alias_reconcile_last_ok_at timestamp with time zone YES, '
  'custom_login_roles integer NO, '
  'cvelist_data_lag_seconds integer YES, '
  'cvelist_last_ok_at timestamp with time zone YES, database_bytes bigint YES, '
  'epss_last_ok_at timestamp with time zone YES, '
  'failed_jobs integer NO, function_failures integer NO, generated_at timestamp with time zone NO, '
  'held_jobs integer NO, id smallint NO, index_last_at timestamp with time zone YES, '
  'invalid_record_over_24h integer NO, invalid_signal_over_24h integer NO, '
  'kev_last_ok_at timestamp with time zone YES, '
  'kev_not_pulled_in_bad_ids integer NO, kev_not_pulled_in_over_24h ARRAY NO, '
  'oldest_held_at timestamp with time zone YES, oldest_pending_at timestamp with time zone YES, '
  'oldest_unpublished_at timestamp with time zone YES, other_issues_over_24h integer NO, '
  'queue_depth integer NO, record_fetch_failed_over_24h integer NO, stuck_running_jobs integer NO, '
  'unmapped_over_24h integer NO, unparsed_version_over_24h integer NO, vendor_near_miss_over_24h integer NO, wal_bytes bigint YES',
  'ops_status has exactly the snapshot columns: timestamps, counts and one list of CVE ids (K2 below), no free text or json (ops-status 1.6 (U7.3e) adds custom_login_roles, tested in ops-login-roles.sql; ops-status 1.5 (U7.10) adds database_bytes and wal_bytes, tested in ops-disk.sql; U2.1 adds unmapped_over_24h and alias_reconcile_last_ok_at; U2.12 adds held_jobs and oldest_held_at; D2 adds cvelist_data_lag_seconds; U3.7 adds queue_depth, oldest_pending_at and stuck_running_jobs; ops-status 1.3 adds kev_not_pulled_in_over_24h; ops-status 1.4 (U7.4) adds the eight columns tested in ops-monitoring.sql)');

select is(pg_temp.val($q$select relrowsecurity::text from pg_class where oid = 'public.ops_status'::regclass$q$),
  'true', 'ops_status has row-level security on');

select is(pg_temp.val($q$select count(*)::text from pg_policy where polrelid = 'public.ops_status'::regclass$q$),
  '0', 'ops_status has no policies');

select is(pg_temp.state($q$insert into public.ops_status (id, generated_at, failed_jobs, function_failures, custom_login_roles)
                            values (2, now(), 0, 0, 0)$q$),
  '23514', 'ops_status holds one row only: id other than 1 is refused (check violation)');

-- ---------------------------------------------------------- table privileges

select is(
  pg_temp.val($q$select string_agg(r || ' ' || p || ' ' || has_table_privilege(r, 'public.ops_status', p), ', ' order by r, p)
                   from (values ('anon'), ('authenticated')) r (r)
                  cross join (values ('select'), ('insert'), ('update'), ('delete'), ('truncate'), ('references'), ('trigger')) p (p)$q$),
  'anon delete false, anon insert false, anon references false, anon select false, anon trigger false, anon truncate false, anon update false, '
  'authenticated delete false, authenticated insert false, authenticated references false, authenticated select false, authenticated trigger false, authenticated truncate false, authenticated update false',
  'anon and authenticated have no privilege on ops_status');

select is(
  pg_temp.val($q$select string_agg(p || ' ' || has_table_privilege('service_role', 'public.ops_status', p), ', ' order by p)
                   from (values ('select'), ('insert'), ('update'), ('delete'), ('truncate')) p (p)$q$),
  'delete false, insert false, select true, truncate false, update false',
  'service_role may select ops_status and nothing else');

select is(pg_temp.attempt('anon', 'select 1 from public.ops_status'), '42501',
  'a real select on ops_status as anon is refused (42501)');

select is(pg_temp.attempt('authenticated', 'select 1 from public.ops_status'), '42501',
  'a real select on ops_status as authenticated is refused (42501)');

select is(pg_temp.attempt('service_role', 'select generated_at from public.ops_status'), 'ok',
  'a real select on ops_status as service_role succeeds (the ops-status function''s read)');

select is(pg_temp.attempt('service_role', 'update public.ops_status set failed_jobs = 0'), '42501',
  'service_role cannot change the snapshot (42501)');

-- ---------------------------------------------------------- the function

select has_function('ops', 'refresh_status', array[]::text[], 'ops.refresh_status() exists');

select is(
  pg_temp.val($q$select string_agg(r || ' ' || has_function_privilege(r, 'ops.refresh_status()', 'execute'), ', ' order by r)
                   from (values ('anon'), ('authenticated'), ('service_role')) r (r)$q$),
  'anon false, authenticated false, service_role false',
  'anon, authenticated and service_role cannot execute ops.refresh_status()');

select is(
  pg_temp.val($q$select count(*)::text
                   from pg_proc p
                  cross join lateral aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
                  where p.oid = 'ops.refresh_status()'::regprocedure
                    and a.privilege_type = 'EXECUTE' and a.grantee = 0$q$),
  '0', 'ops.refresh_status() is not executable by PUBLIC (ACL)');

-- The schema check alone would refuse anon even if the function were missing,
-- so the real attempt runs only once the function exists.
select is(
  case when to_regprocedure('ops.refresh_status()') is null then 'missing'
       else pg_temp.attempt('anon', 'select ops.refresh_status()') end,
  '42501', 'a real call of ops.refresh_status() as anon is refused (42501)');

select is(
  case when to_regprocedure('ops.refresh_status()') is null then 'missing'
       else pg_temp.attempt('authenticated', 'select ops.refresh_status()') end,
  '42501', 'a real call of ops.refresh_status() as authenticated is refused (42501)');

-- ----------------------------------------------- snapshot contents and counts

-- Known state: cvelist ok 10 minutes ago, kev 3 hours ago, no epss row; two
-- failed jobs (one with error text), one pending, one done; three recent
-- function failures, one recent 200 and one failure older than 6 hours.
insert into public.ingest_state (source, last_ok_at) values
  ('cvelist', now() - interval '10 minutes'),
  ('kev',     now() - interval '3 hours')
on conflict (source) do update set last_ok_at = excluded.last_ok_at;
delete from public.ingest_state where source = 'epss';

create temp table base on commit drop as
select (select count(*)::int from public.jobs where status = 'failed') as failed_jobs,
       (select count(*)::int from ops.function_failures()) as function_failures;

insert into public.jobs (kind, payload, status, finished_at, last_error) values
  ('publish_vendor', '{}', 'failed',  now(), 'u18-error-text: do not copy me'),
  ('publish_vendor', '{}', 'failed',  now(), null),
  ('publish_vendor', '{}', 'pending', null,  null),
  ('publish_vendor', '{}', 'done',    now(), null);

insert into net._http_response (id, status_code, timed_out, error_msg, created) values
  (918000001, 500,  false, null,                       now() - interval '1 hour'),
  (918000002, null, true,  'u18-net-text: timed out',  now() - interval '2 hours'),
  (918000003, 404,  false, null,                       now() - interval '5 hours'),
  (918000004, 200,  false, null,                       now() - interval '1 hour'),
  (918000005, 500,  false, null,                       now() - interval '7 hours');

create temp table queue_before on commit drop as
select count(*)::int as n from net.http_request_queue;

select is(pg_temp.state('select ops.refresh_status()'), 'ok', 'ops.refresh_status() runs as postgres');

select is(pg_temp.val('select count(*)::text from public.ops_status'), '1',
  'after a refresh ops_status has exactly one row, id 1');

select ok(
  pg_temp.val($q$select (generated_at between now() and clock_timestamp())::text from public.ops_status$q$) = 'true',
  'generated_at is the time of the refresh');

select is(
  pg_temp.val($q$select format('%s|%s|%s',
                    cvelist_last_ok_at = (select last_ok_at from public.ingest_state where source = 'cvelist'),
                    kev_last_ok_at     = (select last_ok_at from public.ingest_state where source = 'kev'),
                    epss_last_ok_at is null)
                   from public.ops_status$q$),
  't|t|t',
  'the snapshot copies each source''s last_ok_at, and a source with no ingest_state row is null');

select is(pg_temp.val('select failed_jobs::text from public.ops_status'),
  ((select failed_jobs from base) + 2)::text,
  'failed_jobs counts the jobs with status failed (not pending or done)');

select is(pg_temp.val('select function_failures::text from public.ops_status'),
  ((select function_failures from base) + 3)::text,
  'function_failures counts ops.function_failures() over its default 6-hour window (not the 200, not the 7-hour-old 500)');

select is(
  pg_temp.val($q$select (position('u18-error-text' in to_jsonb(s)::text) + position('u18-net-text' in to_jsonb(s)::text))::text
                   from public.ops_status s$q$),
  '0', 'the snapshot holds no error text from jobs or pg_net responses');

select is(
  pg_temp.state('select ops.refresh_status()') || ' ' || (select count(*) from net.http_request_queue),
  'ok ' || (select n from queue_before),
  'a refresh queues no HTTP request');

-- --------------------------------------------------------------- idempotent

create temp table snap1 on commit drop as select pg_temp.snap() as v;

select is(pg_temp.state('select ops.refresh_status()'), 'ok', 'a second refresh runs');

select is(
  pg_temp.val('select count(*)::text from public.ops_status') || ' ' || pg_temp.snap(),
  '1 ' || (select v from snap1),
  'a second refresh with nothing changed leaves one row with the same counts and timestamps');

-- A change is picked up: the refresh updates the row, it does not keep the first.
insert into public.jobs (kind, payload, status, finished_at) values ('publish_vendor', '{}', 'failed', now());
-- Labelled: a bare 'ok' row would be read as a TAP line.
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select failed_jobs::text from public.ops_status'),
  ((select failed_jobs from base) + 3)::text,
  'a refresh after another job failed shows the new count');

-- ---------------------------------- ingestion stopped for 2 hours is visible

update public.ingest_state set last_ok_at = now() - interval '2 hours 5 minutes' where source = 'cvelist';
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(
  pg_temp.val($q$select (now() - cvelist_last_ok_at > interval '2 hours')::text from public.ops_status$q$),
  'true', 'cvelist stopped for over 2 hours shows in the snapshot as a last_ok_at more than 2 hours old');

-- ------------------------------------------------- D2 data lag (O4, O5)
-- cvelist_data_lag_seconds = stats->>'lag_seconds' of the newest ok cvelist
-- ingest_runs row whose stats has no 'backfill' (newest by finished_at, then id).
-- Failed, running, backfill and other-source runs are ignored; no such run = null.
delete from public.ingest_runs where source in ('cvelist', 'kev');
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select cvelist_data_lag_seconds::text from public.ops_status'), '(null)',
  'O4 with no ok live cvelist run the data lag is null (never measured)');

insert into public.ingest_runs (source, status, stats, started_at, finished_at) values
  ('cvelist', 'ok',      '{"lag_seconds": 100}',                   now() - interval '3 hours 1 minute', now() - interval '3 hours'),
  ('cvelist', 'ok',      '{"lag_seconds": 4321}',                  now() - interval '2 hours 1 minute', now() - interval '2 hours'),
  ('cvelist', 'failed',  '{"lag_seconds": 111}',                   now() - interval '1 hour 1 minute',  now() - interval '1 hour'),
  ('cvelist', 'ok',      '{"lag_seconds": 222, "backfill": true}', now() - interval '31 minutes',       now() - interval '30 minutes'),
  ('cvelist', 'running', '{"lag_seconds": 333}',                   now() - interval '10 minutes',       null),
  ('kev',     'ok',      '{"lag_seconds": 444}',                   now() - interval '5 minutes',        now() - interval '4 minutes');
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select cvelist_data_lag_seconds::text from public.ops_status'), '4321',
  'O4 refresh copies lag_seconds from the newest ok non-backfill cvelist run; newer failed, running, backfill and kev runs are ignored');

insert into public.ingest_runs (source, status, stats, started_at, finished_at)
values ('cvelist', 'ok', '{"lag_seconds": 0}', now() - interval '2 minutes', now() - interval '1 minute');
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select cvelist_data_lag_seconds::text from public.ops_status'), '0',
  'O4 a newer ok live run that caught up gives a data lag of 0');

insert into public.ingest_runs (source, status, stats, started_at, finished_at)
values ('cvelist', 'ok', '{}', now() - interval '1 minute', now());
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select cvelist_data_lag_seconds::text from public.ops_status'), '(null)',
  'O4 a newer ok live run with no lag_seconds gives null, never the older run''s value');

-- A stored value that is fractional, or unusable, must never make the refresh
-- raise (every other snapshot field would freeze). Each test shows the refresh
-- state and the stored lag together: 'ok <value>'. The ingest handler stores
-- (newest - cursor) / 1000 unrounded, so a fraction is a legal shape.
insert into public.ingest_runs (source, status, stats, started_at, finished_at)
values ('cvelist', 'ok', '{"lag_seconds": 4321.6}', now(), now());
select is(
  pg_temp.state('select ops.refresh_status()') || ' ' || pg_temp.val('select cvelist_data_lag_seconds::text from public.ops_status'),
  'ok 4322',
  'O4 a fractional lag_seconds is rounded to a whole second and the refresh does not raise');

insert into public.ingest_runs (source, status, stats, started_at, finished_at)
values ('cvelist', 'ok', '{"lag_seconds": "abc"}', now(), now());
select is(
  pg_temp.state('select ops.refresh_status()') || ' ' || pg_temp.val('select cvelist_data_lag_seconds::text from public.ops_status'),
  'ok (null)',
  'O4 a non-numeric lag_seconds gives null and the refresh does not raise');

insert into public.ingest_runs (source, status, stats, started_at, finished_at)
values ('cvelist', 'ok', '{"lag_seconds": -5}', now(), now());
select is(
  pg_temp.state('select ops.refresh_status()') || ' ' || pg_temp.val('select cvelist_data_lag_seconds::text from public.ops_status'),
  'ok (null)',
  'O4 a negative lag_seconds gives null and the refresh does not raise');

insert into public.ingest_runs (source, status, stats, started_at, finished_at)
values ('cvelist', 'ok', '{"lag_seconds": "123"}', now(), now());
select is(
  pg_temp.state('select ops.refresh_status()') || ' ' || pg_temp.val('select cvelist_data_lag_seconds::text from public.ops_status'),
  'ok (null)',
  'O4 a lag_seconds stored as a JSON string gives null (only a JSON number is a lag)');

select is(
  pg_temp.val($q$select string_agg(r || ' ' || has_column_privilege(r, 'public.ops_status', 'cvelist_data_lag_seconds', 'select'), ', ' order by r)
                   from (values ('anon'), ('authenticated')) r (r)$q$),
  'anon false, authenticated false',
  'O5 anon and authenticated have no select privilege on the new column');

select is(pg_temp.attempt('anon', 'select cvelist_data_lag_seconds from public.ops_status'), '42501',
  'O5 a real select of the new column as anon is refused (42501)');

select is(pg_temp.attempt('authenticated', 'select cvelist_data_lag_seconds from public.ops_status'), '42501',
  'O5 a real select of the new column as authenticated is refused (42501)');

select is(pg_temp.attempt('service_role', 'select cvelist_data_lag_seconds from public.ops_status'), 'ok',
  'O5 service_role can select the new column (the ops-status function''s read)');

-- ------------------------------------- ops-status 1.3 KEV records not pulled in (K1 to K7)
-- kev_not_pulled_in_over_24h = the distinct CVE ids, sorted, of open invalid_record issues whose raw_value starts
-- 'record names no catalog vendor in its CNA data; not pulled in' (ingest-kev's text) and that were first seen
-- over 24 hours ago. At most 400 ids. Never null: none is '{}'.
delete from public.ingest_issues
 where kind = 'invalid_record' and raw_value like 'record names no catalog vendor in its CNA data; not pulled in%';
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select kev_not_pulled_in_over_24h::text from public.ops_status'), '{}',
  'K1 with no such issue the list is empty, not null');

insert into public.ingest_issues (kind, cve_id, raw_value, first_seen_at, resolved_at) values
  ('invalid_record',   'CVE-2020-9999', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '25 hours', null),
  ('invalid_record',   'CVE-2010-0001', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '24 hours 1 minute', null),
  -- a second open row for the same CVE (a longer text) lists it once
  ('invalid_record',   'CVE-2010-0001', 'record names no catalog vendor in its CNA data; not pulled in (again)', now() - interval '30 hours', null),
  -- under 24 hours old
  ('invalid_record',   'CVE-2011-0002', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '23 hours 59 minutes', null),
  -- resolved
  ('invalid_record',   'CVE-2011-0003', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '48 hours', now()),
  -- another text, and the same text under another kind
  ('invalid_record',   'CVE-2011-0004', 'record is withdrawn upstream; not pulled in', now() - interval '48 hours', null),
  ('invalid_record',   'CVE-2011-0005', 'record fetch returned HTTP 404', now() - interval '48 hours', null),
  ('unmapped_product', 'CVE-2011-0006', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '48 hours', null);
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select kev_not_pulled_in_over_24h::text from public.ops_status'), '{CVE-2010-0001,CVE-2020-9999}',
  'K2 the list holds the distinct CVE ids of open invalid_record issues with the not-pulled-in text first seen over 24 hours ago, sorted; younger, resolved, other-text and other-kind rows are left out');

update public.ingest_issues set resolved_at = now() where cve_id = 'CVE-2020-9999' and kind = 'invalid_record';
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select kev_not_pulled_in_over_24h::text from public.ops_status'), '{CVE-2010-0001}',
  'K3 a refresh after an issue is resolved drops its CVE');

insert into public.ingest_issues (kind, cve_id, raw_value, first_seen_at)
select 'invalid_record', 'CVE-2099-' || lpad(g::text, 5, '0'),
       'record names no catalog vendor in its CNA data; not pulled in', now() - interval '2 days'
  from generate_series(1, 400) g;
select is(
  pg_temp.state('select ops.refresh_status()') || ' ' ||
  pg_temp.val($q$select format('%s %s %s', cardinality(kev_not_pulled_in_over_24h), kev_not_pulled_in_over_24h[1],
                                 kev_not_pulled_in_over_24h[400]) from public.ops_status$q$),
  'ok 400 CVE-2010-0001 CVE-2099-00399',
  'K4 with 401 CVEs the list keeps the first 400 in sort order and the refresh does not raise (the ops check fails a list at the cap)');

select is(pg_temp.state($q$update public.ops_status set kev_not_pulled_in_over_24h = '{"not a cve"}'$q$), '23514',
  'K5 the column refuses an item that is not a CVE id (check violation): the served field holds no free text');

select is(
  pg_temp.val($q$select string_agg(r || ' ' || has_column_privilege(r, 'public.ops_status', 'kev_not_pulled_in_over_24h', 'select'), ', ' order by r)
                   from (values ('anon'), ('authenticated')) r (r)$q$),
  'anon false, authenticated false',
  'K6 anon and authenticated have no select privilege on the new column');

select is(
  pg_temp.attempt('anon', 'select kev_not_pulled_in_over_24h from public.ops_status') || ' ' ||
  pg_temp.attempt('service_role', 'select kev_not_pulled_in_over_24h from public.ops_status'),
  '42501 ok',
  'K7 a real select of the new column is refused as anon (42501) and works as service_role (the ops-status function''s read)');

-- kev_not_pulled_in_bad_ids counts the open not-pulled-in issues over 24 hours whose cve_id is not a CVE id: the
-- list leaves them out, so the count makes them visible (rule 2). Never null.
delete from public.ingest_issues
 where kind = 'invalid_record' and raw_value like 'record names no catalog vendor in its CNA data; not pulled in%';
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
select is(pg_temp.val('select kev_not_pulled_in_bad_ids::text from public.ops_status'), '0',
  'K8 with no such issue the bad-id count is 0, not null');
insert into public.ingest_issues (kind, cve_id, raw_value, first_seen_at, resolved_at) values
  ('invalid_record', 'cve-2020-1234', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '25 hours', null),
  ('invalid_record', 'CVE-2020-12x', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '25 hours', null),
  ('invalid_record', 'not an id', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '1 hour', null),
  ('invalid_record', 'still not an id', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '25 hours', now()),
  ('invalid_record', 'CVE-2020-5555', 'record names no catalog vendor in its CNA data; not pulled in', now() - interval '25 hours', null);
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
select is(pg_temp.val($q$select kev_not_pulled_in_bad_ids || ' ' || kev_not_pulled_in_over_24h::text from public.ops_status$q$),
  '2 {CVE-2020-5555}',
  'K9 open rows over 24 hours whose cve_id is not a CVE id are counted, not listed; younger and resolved ones are not');

-- ----------------------------------------------------------------- schedule

select is(
  pg_temp.val($q$select format('%s|%s|%s', schedule, username, active) from cron.job where jobname = 'ops-status-refresh'$q$),
  '*/5 * * * *|postgres|f',
  'cron job ops-status-refresh is registered every 5 minutes as postgres, disabled until enabled after deploy');

select is(
  pg_temp.val($q$select format('%s|%s',
                    command ~ 'ops\.refresh_status\(\)',
                    command ~* '(call_function|\mnet\.|http_)')
                   from cron.job where jobname = 'ops-status-refresh'$q$),
  't|f',
  'the cron job is plain SQL calling ops.refresh_status(), never ops.call_function or net');

select * from finish();
rollback;
