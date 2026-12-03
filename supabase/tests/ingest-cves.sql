-- U1.4 ingest-cves database side (pgTAP, run by `supabase test db`). The RPCs
-- are called as service_role, as the Edge Function calls them. Payloads are
-- small hand-written batches in the parse.ts shapes; their own vendors
-- (slugs u14v, u14w) and CVE ids (CVE-2026-9000xx, CVE-2023-9000xx) keep them
-- apart from anything else. One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(47);

-- ------------------------------------------------------------------ helpers

-- Payloads by name, and run ids by name. Read by the helpers as postgres
-- before they switch to service_role (which cannot read these temp tables).
create temp table t_payload (k text primary key, v jsonb not null);
create temp table t_run (k text primary key, id bigint);

-- ingest_cvelist_start() as service_role; stores run_id under k. Returns 'ok',
-- 'null' (lock held), or the SQLSTATE.
create function pg_temp.start_run(k text) returns text
language plpgsql as $$
declare
  v  jsonb;
  st text := 'ok';
begin
  execute 'set local role service_role';
  begin
    v := public.ingest_cvelist_start();
  exception when others then
    st := sqlstate;
  end;
  execute 'reset role';
  if st = 'ok' and v is null then
    st := 'null';
  end if;
  if st = 'ok' then
    insert into t_run values (k, (v->>'run_id')::bigint);
  end if;
  return st;
end;
$$;

-- ingest_cvelist_apply for run k with payload b, as service_role.
create function pg_temp.apply(k text, p_from text, p_to text, b text) returns text
language plpgsql as $$
declare
  p  jsonb := (select v from t_payload where t_payload.k = b);
  r  bigint := (select id from t_run where t_run.k = apply.k);
  st text := 'ok';
begin
  execute 'set local role service_role';
  begin
    perform public.ingest_cvelist_apply(r, p_from, p_to, p->'records', p->'issues', p->'changes', p->'stats');
  exception when others then
    st := sqlstate;
  end;
  execute 'reset role';
  return st;
end;
$$;

create function pg_temp.fail(k text, err text) returns text
language plpgsql as $$
declare
  r  bigint := (select id from t_run where t_run.k = fail.k);
  st text := 'ok';
begin
  execute 'set local role service_role';
  begin
    perform public.ingest_cvelist_fail(r, err, '{"duration_ms": 5, "cpu_ms": null}'::jsonb);
  exception when others then
    st := sqlstate;
  end;
  execute 'reset role';
  return st;
end;
$$;

-- Every row this file's batches can touch, as one text, ids included (so a
-- rewrite of the same content shows as a change).
create function pg_temp.snap() returns text
language sql as $$
  select concat_ws(' | ',
    (select string_agg(row_to_json(r)::text, ',' order by r.cve_id) from public.cve_records r
      where r.cve_id like 'CVE-20__-9000%'),
    (select string_agg(row_to_json(e)::text, ',' order by e.id) from public.affected_entries e
      where e.cve_id like 'CVE-20__-9000%'),
    (select string_agg(row_to_json(j)::text, ',' order by j.id) from public.jobs j
      where j.dedup_key like 'vendor:u14%'),
    (select string_agg(row_to_json(l)::text, ',' order by l.id) from public.publish_log l
      where l.cve_id like 'CVE-20__-9000%'),
    (select string_agg(row_to_json(i)::text, ',' order by i.id) from public.ingest_issues i
      where i.cve_id like 'CVE-20__-9000%'),
    (select coalesce(s.cursor, '<null>') from public.ingest_state s where s.source = 'cvelist'));
$$;

-- One RecordRow (parse.ts). Fixed timestamps only, so a replay is byte-equal.
create function pg_temp.rec(cve text, state text, win text, title text, sha text, entries jsonb,
                            withdrawn_at text default null) returns jsonb
language sql as $$
  select jsonb_build_object(
    'cve_id', cve, 'state', state, 'window', win, 'withdrawn_at', withdrawn_at,
    'filed_by', 'u14cna', 'filed_by_org_id', '00000000-0000-4000-8000-000000000014',
    'title', title, 'description', 'U1.4 test record', 'published_at', '2026-11-01T00:00:00.000Z',
    'record_updated_at', '2026-11-20T05:42:53.599Z',
    'cvss_version', '3.1', 'cvss_score', 9.8, 'cvss_severity', 'CRITICAL',
    'cvss_vector', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'cvss_source', 'cna',
    'refs', '[{"url": "https://example.org/advisory"}]'::jsonb,
    'raw', jsonb_build_object('dataType', 'CVE_RECORD', 'cveMetadata', jsonb_build_object('cveId', cve)),
    'raw_sha256', sha,
    'entries', entries);
$$;

create function pg_temp.entry(container text, vendor_raw text, product_raw text, vendor_slug text, product_slug text)
returns jsonb
language sql as $$
  select jsonb_build_object(
    'container', container, 'vendor_raw', vendor_raw, 'product_raw', product_raw,
    'vendor_id', (select id from public.vendors where slug = vendor_slug),
    'product_id', (select p.id from public.products p join public.vendors v on v.id = p.vendor_id
                    where v.slug = vendor_slug and p.slug = product_slug),
    'default_status', 'unknown', 'platforms', '[]'::jsonb,
    'rules', '[{"kind": "exact", "status": "affected", "value": "1.0", "parser": "generic", "raw": {"version": "1.0"}}]'::jsonb,
    'has_unparsed', false, 'exact_only', true, 'normalizer_version', '1',
    'entry_sha256', repeat(left(md5(container || product_raw), 1), 64));
$$;

-- ------------------------------------------------------------------ fixtures

insert into public.vendors (slug, name) values ('u14v', 'U14 Vendor'), ('u14w', 'U14 Other');
insert into public.products (vendor_id, slug, name)
select id, 'u14p', 'U14 Product' from public.vendors where slug = 'u14v';
insert into public.products (vendor_id, slug, name)
select id, 'u14q', 'U14 Other Product' from public.vendors where slug = 'u14w';

-- Batch 1: one published record with a CNA entry (vendor u14v) and an ADP entry
-- that names the other catalog vendor (u14w), two issues, one change.
insert into t_payload values ('b1', jsonb_build_object(
  'records', jsonb_build_array(pg_temp.rec('CVE-2026-900001', 'published', 'since_2024', 'first title', repeat('1', 64),
    jsonb_build_array(
      pg_temp.entry('cna', 'U14 Vendor', 'U14 Product', 'u14v', 'u14p'),
      pg_temp.entry('siemens-SADP', 'U14 Other', 'U14 Other Product', 'u14w', 'u14q')))),
  'issues', jsonb_build_array(
    jsonb_build_object('kind', 'vendor_near_miss', 'cve_id', 'CVE-2026-900002', 'vendor_raw', 'U14 Vendr',
                       'product_raw', 'U14 Product', 'raw_value', 'u14 vendor'),
    jsonb_build_object('kind', 'invalid_record', 'cve_id', 'CVE-2026-900003', 'vendor_raw', '',
                       'product_raw', '', 'raw_value', 'record is not JSON')),
  'changes', jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-900001', 'upstream_at', '2026-11-20T05:42:53.599Z')),
  'stats', jsonb_build_object('duration_ms', 812, 'cpu_ms', null, 'entries', 1, 'items', 1, 'fetched', 1,
                              'stored', 1, 'out_of_scope', 0, 'invalid', 1, 'refs_dropped', 0)));

-- A stored KEV-window record from before 2024 (as ingest-kev would leave it).
insert into public.cve_records (cve_id, in_scope, title, raw, raw_sha256)
values ('CVE-2023-900011', 'kev', 'old title', '{}', repeat('0', 64));

-- ------------------------------------------------------------ S0 interface

select has_function('public', 'ingest_cvelist_start', array[]::text[], 'S0a ingest_cvelist_start() exists');
select has_function('public', 'ingest_cvelist_apply',
  array['bigint', 'text', 'text', 'jsonb', 'jsonb', 'jsonb', 'jsonb'], 'S0b ingest_cvelist_apply(...) exists');
select has_function('public', 'ingest_cvelist_fail', array['bigint', 'text', 'jsonb'], 'S0c ingest_cvelist_fail(...) exists');
select ok(has_function_privilege('service_role', 'public.ingest_cvelist_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb)', 'execute'),
  'S0d service_role can execute ingest_cvelist_apply');

-- ------------------------------------------------------- S1, S2 start/lock

select is(pg_temp.start_run('r1'), 'ok', 'S1a start returns a run as service_role');
select is((select format('%s %s', source, status) from public.ingest_runs where id = (select id from t_run where k = 'r1')),
  'cvelist running', 'S1b start inserts a running cvelist run');
select ok((select locked_until > now() from public.ingest_state where source = 'cvelist'), 'S1c start takes the lock');
select is(pg_temp.start_run('r1-again'), 'null', 'S2a a second start while locked returns null');
select is((select count(*)::int from public.ingest_runs where source = 'cvelist'), 1, 'S2b and inserts no run');

-- ------------------------------------------------------------- S3 apply

select is(pg_temp.apply('r1', null, '2026-11-20T05:46:00.000Z', 'b1'), 'ok', 'S3a apply of batch 1 succeeds');
select is((select format('%s %s %s', state, in_scope, title) from public.cve_records where cve_id = 'CVE-2026-900001'),
  'published since_2024 first title', 'S3b the record is stored');
select is((select cursor from public.ingest_state where source = 'cvelist'), '2026-11-20T05:46:00.000Z',
  'S3c the cursor moved in the same call');
select is((select format('%s %s', status, finished_at is not null) from public.ingest_runs where id = (select id from t_run where k = 'r1')),
  'ok true', 'S3d the run is ok and finished');
select is((select format('%s %s', locked_until is null or locked_until <= now(), last_ok_at is not null)
             from public.ingest_state where source = 'cvelist'),
  'true true', 'S3e the lock is cleared and last_ok_at set');
select is((select array_agg(upstream_at order by upstream_at) from public.publish_log where cve_id = 'CVE-2026-900001'),
  array['2026-11-20T05:42:53.599Z'::timestamptz], 'S3f one publish_log row at the item dateUpdated');
select is((select format('%s %s %s', kind, status, payload->>'vendor') from public.jobs where dedup_key = 'vendor:u14v'),
  'publish_vendor pending u14v', 'S3g a publish_vendor job is queued for the CNA vendor');

-- ----------------------------------------------------------- S5 CNA vs ADP

select results_eq($$
  select container, vendor_raw, entry_sha256 ~ '^[0-9a-f]{64}$' from public.affected_entries
   where cve_id = 'CVE-2026-900001' order by container $$,
  $$ values ('cna'::text, 'U14 Vendor'::text, true), ('siemens-SADP', 'U14 Other', true) $$,
  'S5a CNA and ADP entries are stored as separate rows');
select is((select count(*)::int from public.jobs where dedup_key = 'vendor:u14w'), 0,
  'S5b an ADP entry queues no publish job (only CNA data decides)');

-- ------------------------------------------------------- S9 issues, S14 stats

select results_eq($$
  select kind, cve_id from public.ingest_issues where cve_id like 'CVE-2026-9000%' order by kind $$,
  $$ values ('invalid_record'::text, 'CVE-2026-900003'::text), ('vendor_near_miss', 'CVE-2026-900002') $$,
  'S9 near-miss and invalid-record issues are logged');
select is((select format('%s %s', stats ? 'duration_ms', stats ? 'cpu_ms') from public.ingest_runs
            where id = (select id from t_run where k = 'r1')),
  'true true', 'S14 run stats record duration_ms and cpu_ms');

-- ------------------------------------------------------------- S4 replay

create temp table t_snap as select pg_temp.snap() as s;
select is(pg_temp.start_run('r2'), 'ok', 'S4a a second run starts after the first ended');
select is(pg_temp.apply('r2', null, '2026-11-20T05:46:00.000Z', 'b1'), 'ok',
  'S4b replaying batch 1 (cursor already at its end) is accepted');
select is(pg_temp.snap(), (select s from t_snap),
  'S4c replay leaves identical state (records, entries, jobs, publish_log, issues, cursor)');

-- ------------------------------------------------------ N12 stale, S13 fail

select is(pg_temp.start_run('r3'), 'ok', 'N12a run 3 starts');
select is(pg_temp.apply('r3', '2026-01-01T00:00:00.000Z', '2026-11-21T00:00:00.000Z', 'b1'), '40001',
  'N12b a cursor_from that is neither the stored cursor nor cursor_to is refused with 40001');
select is((select cursor from public.ingest_state where source = 'cvelist'), '2026-11-20T05:46:00.000Z',
  'N12c and the cursor did not move');

create temp table t_before_fail as
  select last_ok_at from public.ingest_state where source = 'cvelist';
select is(pg_temp.fail('r3', 'deltaLog error: [{"message":"synthetic upstream error"}] ' || repeat('x', 5000)), 'ok',
  'S13a fail succeeds as service_role');
select is((select format('%s %s %s', status, finished_at is not null, error like 'deltaLog error: %synthetic upstream error%')
             from public.ingest_runs where id = (select id from t_run where k = 'r3')),
  'failed true true', 'S13b the run is failed with the error text');
select cmp_ok((select length(error) from public.ingest_runs where id = (select id from t_run where k = 'r3')), '<=', 4000,
  'S13c the error text is clipped to 4000 characters');
select is((select format('%s %s %s', cursor, last_ok_at = (select last_ok_at from t_before_fail),
                         locked_until is null or locked_until <= now())
             from public.ingest_state where source = 'cvelist'),
  '2026-11-20T05:46:00.000Z true true', 'S13d fail leaves the cursor and last_ok_at, and clears the lock');

-- ----------------------------------------------------- N13 bad record rolls back

insert into t_payload values ('bad', jsonb_build_object(
  'records', jsonb_build_array(
    pg_temp.rec('CVE-2026-900020', 'published', 'since_2024', 'should not be stored', repeat('2', 64), '[]'),
    pg_temp.rec('not-a-cve', 'published', 'since_2024', 'bad', repeat('3', 64), '[]')),
  'issues', '[]'::jsonb, 'changes', '[]'::jsonb, 'stats', '{"duration_ms": 1, "cpu_ms": null}'::jsonb));

select is(pg_temp.start_run('r4'), 'ok', 'N13a run 4 starts');
select is(pg_temp.apply('r4', '2026-11-20T05:46:00.000Z', '2026-11-22T00:00:00.000Z', 'bad'), '22023',
  'N13b a record with a bad cve_id is refused with 22023');
select is((select format('%s %s', (select count(*) from public.cve_records where cve_id = 'CVE-2026-900020'), cursor))
             from public.ingest_state where source = 'cvelist'),
  '0 2026-11-20T05:46:00.000Z', 'N13c nothing from the batch is written, and the cursor did not move');
select is(pg_temp.fail('r4', 'apply refused'), 'ok', 'N13d the refused run is failed, which clears the lock');

-- ---------------------------------- S6 to S12: withdraw, window, publish_log

-- The first job ran, so a later change to the vendor needs a new one.
update public.jobs set status = 'done', finished_at = now() where dedup_key = 'vendor:u14v';

insert into t_payload values ('b2', jsonb_build_object(
  'records', jsonb_build_array(
    pg_temp.rec('CVE-2026-900001', 'withdrawn', 'since_2024', null, repeat('4', 64), '[]', '2026-11-25T10:00:00.000Z'),
    pg_temp.rec('CVE-2026-900009', 'withdrawn', 'since_2024', null, repeat('5', 64), '[]', '2026-11-25T10:00:00.000Z'),
    pg_temp.rec('CVE-2023-900010', 'published', 'before_2024', 'old, never stored', repeat('6', 64),
      jsonb_build_array(pg_temp.entry('cna', 'U14 Vendor', 'U14 Product', 'u14v', 'u14p'))),
    pg_temp.rec('CVE-2023-900011', 'published', 'before_2024', 'kev title updated', repeat('7', 64),
      jsonb_build_array(pg_temp.entry('cna', 'U14 Vendor', 'U14 Product', 'u14v', 'u14p')))),
  'issues', '[]'::jsonb,
  'changes', jsonb_build_array(
    jsonb_build_object('cve_id', 'CVE-2026-900001', 'upstream_at', '2026-11-21T01:02:03.456'),
    jsonb_build_object('cve_id', 'CVE-2026-900001', 'upstream_at', '2026-11-21T01:02:03.456Z'),
    jsonb_build_object('cve_id', 'CVE-2026-900009', 'upstream_at', '2026-11-25T10:00:00.000Z')),
  'stats', '{"duration_ms": 3, "cpu_ms": null}'::jsonb));

set local timezone = 'America/New_York';
select is(pg_temp.start_run('r5'), 'ok', 'S6a run 5 starts');
select is(pg_temp.apply('r5', '2026-11-20T05:46:00.000Z', '2026-11-26T00:00:00.000Z', 'b2'), 'ok', 'S6b apply of batch 2 succeeds');

select is((select format('%s %s', state, withdrawn_at = '2026-11-25T10:00:00.000Z'::timestamptz)
             from public.cve_records where cve_id = 'CVE-2026-900001'),
  'withdrawn true', 'S6c a REJECTED record is kept as withdrawn, not deleted');
select is((select count(*)::int from public.affected_entries where cve_id = 'CVE-2026-900001'), 2,
  'S6d its stored entries are kept (the vendor file still lists it as withdrawn)');
select is((select count(*)::int from public.jobs where dedup_key = 'vendor:u14v' and status = 'pending'), 1,
  'S6e a publish_vendor job is queued for the withdrawn record''s vendor');
select is((select count(*)::int from public.cve_records where cve_id = 'CVE-2026-900009'), 0,
  'S7 a withdrawn record that was never stored is skipped');
select is((select count(*)::int from public.cve_records where cve_id = 'CVE-2023-900010'), 0,
  'S8a a record published before 2024 and not stored as kev is skipped');
select is((select format('%s %s', in_scope, title) from public.cve_records where cve_id = 'CVE-2023-900011'),
  'kev kev title updated', 'S8b a stored kev-window record is updated and stays kev');
select is((select count(*)::int from public.publish_log
            where cve_id = 'CVE-2026-900001' and upstream_at = '2026-11-21T01:02:03.456Z'::timestamptz), 1,
  'S10 a zoneless upstream_at is stored as UTC (session timezone America/New_York)');
select is((select count(*)::int from public.publish_log where cve_id = 'CVE-2026-900001'), 2,
  'S11 publish_log is idempotent on (cve_id, upstream_at): the same change twice is one row');
select is((select count(*)::int from public.publish_log where cve_id = 'CVE-2026-900009'), 0,
  'S12 no publish_log row for a CVE that is not stored');
reset timezone;

-- ---------------------------------------------------------- S15 schedule

select is((select format('%s %s %s', active, schedule, command) from cron.job where jobname = 'ingest-cves'),
  'false */15 * * * * select ops.call_function(''ingest-cves'')',
  'S15a the ingest-cves schedule is registered disabled, every 15 minutes, through ops.call_function');
select is((select count(*)::int from cron.job
            where jobname = 'ingest-cves'
              and command !~* '(x-edge-secret|vault|decrypted_secret|http://|https://|bearer)'), 1,
  'S15b cron.job holds no secret, header, Vault read or URL for ingest-cves');

select * from finish();
rollback;
