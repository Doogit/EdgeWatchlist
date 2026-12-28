-- U1.4 ingest-cves database side (pgTAP, run by `supabase test db`). The RPCs
-- are called as service_role, as the Edge Function calls them. Payloads are
-- small hand-written batches in the parse.ts shapes; their own vendors
-- (slugs u14v, u14w) and CVE ids (CVE-2026-9000xx, CVE-2023-9000xx) keep them
-- apart from anything else. One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(96);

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

-- ingest_cvelist_apply for run k with payload b, as service_role. A payload
-- with a 'descoped' key passes it as p_descoped (R4); one without leaves the
-- parameter to its default, as a caller that predates R4 would.
create function pg_temp.apply(k text, p_from text, p_to text, b text) returns text
language plpgsql as $$
declare
  p  jsonb := (select v from t_payload where t_payload.k = b);
  r  bigint := (select id from t_run where t_run.k = apply.k);
  st text := 'ok';
begin
  execute 'set local role service_role';
  begin
    if p ? 'descoped' then
      perform public.ingest_cvelist_apply(r, p_from, p_to, p->'records', p->'issues', p->'changes', p->'stats',
                                          p_descoped => p->'descoped');
    else
      perform public.ingest_cvelist_apply(r, p_from, p_to, p->'records', p->'issues', p->'changes', p->'stats');
    end if;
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
-- a cna alias keeps the CNA entry mapped (U2.1 opens an unmapped_product issue otherwise)
insert into public.product_aliases (vendor_id, product_id, source, vendor_string, product_string)
select v.id, p.id, 'cna', 'U14 Vendor', 'U14 Product'
  from public.vendors v join public.products p on p.vendor_id = v.id and p.slug = 'u14p' where v.slug = 'u14v';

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
  array['bigint', 'text', 'text', 'jsonb', 'jsonb', 'jsonb', 'jsonb', 'jsonb'], 'S0b ingest_cvelist_apply(...) exists (R4: p_descoped last)');
select has_function('public', 'ingest_cvelist_fail', array['bigint', 'text', 'jsonb'], 'S0c ingest_cvelist_fail(...) exists');
select ok(coalesce(has_function_privilege('service_role',
             to_regprocedure('public.ingest_cvelist_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb)'), 'execute'), false),
  'S0d service_role can execute ingest_cvelist_apply');
select is((select count(*)::int from pg_proc where proname = 'ingest_cvelist_apply' and pronamespace = 'public'::regnamespace), 1,
  'R4j ingest_cvelist_apply has one signature (no 7-argument overload left beside the new one)');
select is((select pg_get_expr(proargdefaults, 0) from pg_proc
            where oid = to_regprocedure('public.ingest_cvelist_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb)')),
  '''[]''::jsonb', 'R4k p_descoped defaults to ''[]''');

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
select is((select format('%s %s', status, (finished_at is not null)::text) from public.ingest_runs where id = (select id from t_run where k = 'r1')),
  'ok true', 'S3d the run is ok and finished');
select is((select format('%s %s', (locked_until is null or locked_until <= now())::text, (last_ok_at is not null)::text)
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
select is((select format('%s %s', (stats ? 'duration_ms')::text, (stats ? 'cpu_ms')::text) from public.ingest_runs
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
select is((select format('%s %s %s', status, (finished_at is not null)::text,
                         (error like 'deltaLog error: %synthetic upstream error%')::text)
             from public.ingest_runs where id = (select id from t_run where k = 'r3')),
  'failed true true', 'S13b the run is failed with the error text');
select cmp_ok((select length(error) from public.ingest_runs where id = (select id from t_run where k = 'r3')), '<=', 4000,
  'S13c the error text is clipped to 4000 characters');
select is((select format('%s %s %s', cursor, (last_ok_at = (select last_ok_at from t_before_fail))::text,
                         (locked_until is null or locked_until <= now())::text)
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
select is((select format('%s %s', (select count(*) from public.cve_records where cve_id = 'CVE-2026-900020'), cursor)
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

select is((select format('%s %s', state, (withdrawn_at = '2026-11-25T10:00:00.000Z'::timestamptz)::text)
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

select is((select format('%s %s %s', active::text, schedule, command) from cron.job where jobname = 'ingest-cves'),
  'false */15 * * * * select ops.call_function(''ingest-cves'')',
  'S15a the ingest-cves schedule is registered disabled, every 15 minutes, through ops.call_function');
select is((select count(*)::int from cron.job
            where jobname = 'ingest-cves'
              and command !~* '(x-edge-secret|vault|decrypted_secret|http://|https://|bearer)'), 1,
  'S15b cron.job holds no secret, header, Vault read or URL for ingest-cves');

-- ------------------------------------------------- R4 descoped update
--
-- A stored CVE whose new version names no catalog vendor any more. The
-- function cannot know what is stored, so it sends every out-of-scope record of
-- the batch as {cve_id, date_updated, raw_sha256} in p_descoped. A stored one
-- loses its affected_entries, is marked out of scope (cve_records.in_scope =
-- 'none'; see the open question in the U1.4 test-stage return), gets a
-- publish_log row and queues the publish job of its previous vendor. One that
-- is not stored changes nothing.

update public.ingest_state set cursor = '2026-11-26T00:00:00.000Z', locked_until = null where source = 'cvelist';

insert into t_payload values ('b4', jsonb_build_object(
  'records', jsonb_build_array(pg_temp.rec('CVE-2026-900040', 'published', 'since_2024', 'in scope', repeat('a', 64),
    jsonb_build_array(
      pg_temp.entry('cna', 'U14 Vendor', 'U14 Product', 'u14v', 'u14p'),
      pg_temp.entry('siemens-SADP', 'U14 Other', 'U14 Other Product', 'u14w', 'u14q')))),
  'issues', '[]'::jsonb,
  'changes', jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-900040', 'upstream_at', '2026-11-26T12:00:00.000Z')),
  'stats', '{"duration_ms": 1, "cpu_ms": 0}'::jsonb));

insert into t_payload values ('b5', jsonb_build_object(
  'records', '[]'::jsonb,
  'issues', '[]'::jsonb,
  'changes', jsonb_build_array(
    jsonb_build_object('cve_id', 'CVE-2026-900040', 'upstream_at', '2026-11-27T12:00:00.000Z'),
    jsonb_build_object('cve_id', 'CVE-2026-900041', 'upstream_at', '2026-11-27T12:00:00.000Z')),
  'stats', '{"duration_ms": 1, "cpu_ms": 0}'::jsonb,
  'descoped', jsonb_build_array(
    jsonb_build_object('cve_id', 'CVE-2026-900040', 'date_updated', '2026-11-27T12:00:00.000Z', 'raw_sha256', repeat('b', 64)),
    jsonb_build_object('cve_id', 'CVE-2026-900041', 'date_updated', '2026-11-27T12:00:00.000Z', 'raw_sha256', repeat('c', 64)))));

select is(pg_temp.start_run('r40'), 'ok', 'R4 setup: run 40 starts');
select is(pg_temp.apply('r40', '2026-11-26T00:00:00.000Z', '2026-11-27T00:00:00.000Z', 'b4'), 'ok',
  'R4 setup: CVE-2026-900040 is stored with a CNA entry for u14v');
update public.jobs set status = 'done', finished_at = now() where dedup_key like 'vendor:u14%' and status = 'pending';

select is(pg_temp.start_run('r41'), 'ok', 'R4 setup: run 41 starts');
select is(pg_temp.apply('r41', '2026-11-27T00:00:00.000Z', '2026-11-28T00:00:00.000Z', 'b5'), 'ok',
  'R4a apply with p_descoped succeeds');
select is((select count(*)::int from public.affected_entries where cve_id = 'CVE-2026-900040'), 0,
  'R4b a stored descoped CVE keeps none of its old affected_entries');
select is((select format('%s %s', state, in_scope) from public.cve_records where cve_id = 'CVE-2026-900040'),
  'published none', 'R4c the stored record is kept and marked out of scope (in_scope = none)');
select is((select format('%s / %s / %s', raw->'cveMetadata'->>'cveId', raw_sha256 = repeat('b', 64),
                         record_updated_at = '2026-11-27T12:00:00.000Z'::timestamptz)
             from public.cve_records where cve_id = 'CVE-2026-900040'),
  'CVE-2026-900040 / t / t', 'R4c2 raw is kept; raw_sha256 and record_updated_at follow the descoping version');
select is((select count(*)::int from public.publish_log
            where cve_id = 'CVE-2026-900040' and upstream_at = '2026-11-27T12:00:00.000Z'::timestamptz), 1,
  'R4d the descope writes a publish_log row like any change');
select is((select format('%s %s', kind, payload->>'vendor') from public.jobs
            where dedup_key = 'vendor:u14v' and status = 'pending'),
  'publish_vendor u14v', 'R4e the previous CNA vendor gets a publish_vendor job');
select is((select count(*)::int from public.jobs where dedup_key = 'vendor:u14w' and status = 'pending'), 0,
  'R4f the ADP-only vendor gets no job');
select is((select format('%s %s', (select count(*) from public.cve_records where cve_id = 'CVE-2026-900041'),
                         (select count(*) from public.publish_log where cve_id = 'CVE-2026-900041'))),
  '0 0', 'R4g a descoped CVE that is not stored changes nothing');
select is((select cursor from public.ingest_state where source = 'cvelist'), '2026-11-28T00:00:00.000Z',
  'R4h the cursor moved with the descope batch');

-- Replay (cursor already at the batch end): no change at all.
create temp table t_snap_r4 as select pg_temp.snap() as s;
select is(pg_temp.start_run('r42'), 'ok', 'R4 setup: run 42 starts');
select is(pg_temp.apply('r42', '2026-11-27T00:00:00.000Z', '2026-11-28T00:00:00.000Z', 'b5'), 'ok',
  'R4i1 a replay of the descope batch is accepted');
select is(pg_temp.snap(), (select s from t_snap_r4), 'R4i2 the replay changes nothing');

-- The same descope again in a later batch (the job already ran): no new job,
-- no row change; only the cursor moves.
update public.jobs set status = 'done', finished_at = now() where dedup_key like 'vendor:u14%' and status = 'pending';
create temp table t_snap_r4b as select pg_temp.snap() as s;
select is(pg_temp.start_run('r43'), 'ok', 'R4 setup: run 43 starts');
select is(pg_temp.apply('r43', '2026-11-28T00:00:00.000Z', '2026-11-29T00:00:00.000Z', 'b5'), 'ok',
  'R4i3 the same descope in a later batch is accepted');
select is(pg_temp.snap(), replace((select s from t_snap_r4b), '2026-11-28T00:00:00.000Z', '2026-11-29T00:00:00.000Z'),
  'R4i4 an already-descoped CVE is not touched again: no new job, only the cursor moved');

-- Back in scope later: the mark is cleared and the entries come back.
insert into t_payload values ('b7', jsonb_build_object(
  'records', jsonb_build_array(pg_temp.rec('CVE-2026-900040', 'published', 'since_2024', 'in scope again', repeat('d', 64),
    jsonb_build_array(pg_temp.entry('cna', 'U14 Vendor', 'U14 Product', 'u14v', 'u14p')))),
  'issues', '[]'::jsonb,
  'changes', jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-900040', 'upstream_at', '2026-11-29T12:00:00.000Z')),
  'stats', '{"duration_ms": 1, "cpu_ms": 0}'::jsonb));
select is(pg_temp.start_run('r44'), 'ok', 'R4 setup: run 44 starts');
select is(pg_temp.apply('r44', '2026-11-29T00:00:00.000Z', '2026-11-30T00:00:00.000Z', 'b7'), 'ok',
  'R4l a descoped CVE that matches the catalog again is applied');
select is((select format('%s %s', in_scope, (select count(*) from public.affected_entries e where e.cve_id = r.cve_id))
             from public.cve_records r where r.cve_id = 'CVE-2026-900040'),
  'since_2024 1', 'R4m it is back in scope (since_2024) with its new entry');

-- A kev-window record (published before 2024, stored only because it is in
-- KEV) that is descoped and then matches again returns as 'kev': a record from
-- before 2024 is only ever stored as kev (S8a), so that is what it was.
update public.ingest_state set cursor = '2026-10-01T00:00:00.000Z', locked_until = null where source = 'cvelist';
insert into t_payload values ('bk1', jsonb_build_object(
  'records', '[]'::jsonb,
  'issues', '[]'::jsonb,
  'changes', jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2023-900011', 'upstream_at', '2026-10-01T12:00:00.000Z')),
  'stats', '{"duration_ms": 1, "cpu_ms": 0}'::jsonb,
  'descoped', jsonb_build_array(
    jsonb_build_object('cve_id', 'CVE-2023-900011', 'date_updated', '2026-10-01T12:00:00.000Z', 'raw_sha256', repeat('e', 64)))));
insert into t_payload values ('bk2', jsonb_build_object(
  'records', jsonb_build_array(pg_temp.rec('CVE-2023-900011', 'published', 'before_2024', 'kev again', repeat('f', 64),
    jsonb_build_array(pg_temp.entry('cna', 'U14 Vendor', 'U14 Product', 'u14v', 'u14p')))),
  'issues', '[]'::jsonb,
  'changes', jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2023-900011', 'upstream_at', '2026-10-02T12:00:00.000Z')),
  'stats', '{"duration_ms": 1, "cpu_ms": 0}'::jsonb));
select is(pg_temp.start_run('rk1'), 'ok', 'R4 setup: run k1 starts');
select is(pg_temp.apply('rk1', '2026-10-01T00:00:00.000Z', '2026-10-02T00:00:00.000Z', 'bk1'), 'ok',
  'R4n a stored kev-window record is descoped');
select is((select in_scope from public.cve_records where cve_id = 'CVE-2023-900011'), 'none',
  'R4o the kev-window record is marked none');
select is(pg_temp.start_run('rk2'), 'ok', 'R4 setup: run k2 starts');
select is(pg_temp.apply('rk2', '2026-10-02T00:00:00.000Z', '2026-10-03T00:00:00.000Z', 'bk2'), 'ok',
  'R4p the descoped kev-window record matches the catalog again');
select is((select in_scope || ' ' || title from public.cve_records where cve_id = 'CVE-2023-900011'), 'kev kev again',
  'R4q a pre-2024 record returns as kev, not since_2024');

-- ---------------------------------------- R8 unchanged record, new batch
--
-- The same record (same raw_sha256 and entries) in a later batch: the
-- affected_entries ids stay, no job is queued, only the cursor and the run change.

-- Set the cursor and free the lock as postgres, so this section does not
-- depend on the R4 section above.
update public.ingest_state set cursor = '2026-11-30T00:00:00.000Z', locked_until = null where source = 'cvelist';

insert into t_payload values ('b8', jsonb_build_object(
  'records', jsonb_build_array(pg_temp.rec('CVE-2026-900050', 'published', 'since_2024', 'unchanged', repeat('e', 64),
    jsonb_build_array(pg_temp.entry('cna', 'U14 Vendor', 'U14 Product', 'u14v', 'u14p')))),
  'issues', '[]'::jsonb,
  'changes', jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-900050', 'upstream_at', '2026-11-30T12:00:00.000Z')),
  'stats', '{"duration_ms": 1, "cpu_ms": 0}'::jsonb));
select is(pg_temp.start_run('r50'), 'ok', 'R8 setup: run 50 starts');
select is(pg_temp.apply('r50', '2026-11-30T00:00:00.000Z', '2026-12-01T00:00:00.000Z', 'b8'), 'ok',
  'R8 setup: CVE-2026-900050 is stored');
update public.jobs set status = 'done', finished_at = now() where dedup_key like 'vendor:u14%' and status = 'pending';
create temp table t_ids_r8 as
  select array_agg(id order by id) as ids from public.affected_entries where cve_id = 'CVE-2026-900050';
create temp table t_snap_r8 as select pg_temp.snap() as s;

select is(pg_temp.start_run('r51'), 'ok', 'R8 setup: run 51 starts');
select is(pg_temp.apply('r51', '2026-12-01T00:00:00.000Z', '2026-12-02T00:00:00.000Z', 'b8'), 'ok',
  'R8a the same record in a later batch is accepted');
select is((select array_agg(id order by id) from public.affected_entries where cve_id = 'CVE-2026-900050'),
  (select ids from t_ids_r8), 'R8b its affected_entries ids are unchanged');
select is((select count(*)::int from public.jobs where dedup_key like 'vendor:u14%' and status = 'pending'), 0,
  'R8c no new pending publish job');
select is(pg_temp.snap(), replace((select s from t_snap_r8), '2026-12-01T00:00:00.000Z', '2026-12-02T00:00:00.000Z'),
  'R8d records, entries, jobs, publish_log and issues are unchanged; only the cursor moved');
select is((select status from public.ingest_runs where id = (select id from t_run where k = 'r51')), 'ok',
  'R8e the run is ok');

-- An empty batch whose cursor does not move (ingest-cves holds at a stale copy).
insert into t_payload values ('b9', '{"records": [], "issues": [], "changes": [], "descoped": [], "stats": {"held_cve": "CVE-2026-900050"}}');
create temp table t_snap_r9 as select pg_temp.snap() as s;
select is(pg_temp.start_run('r52'), 'ok', 'R9 setup: run 52 starts');
select is(pg_temp.apply('r52', '2026-12-02T00:00:00.000Z', '2026-12-02T00:00:00.000Z', 'b9'), 'ok',
  'R9a an empty batch from the stored cursor to itself is accepted');
select is(pg_temp.snap(), (select s from t_snap_r9), 'R9b it changes nothing, the cursor included');
select is((select format('%s %s %s', r.status, r.stats->>'held_cve', (s.locked_until is null or s.locked_until <= now())::text)
             from public.ingest_runs r, public.ingest_state s
            where r.id = (select id from t_run where k = 'r52') and s.source = 'cvelist'),
  'ok CVE-2026-900050 true', 'R9c the run is ok, keeps its stats and frees the lock');

-- ------------------------------------------------ R6a expired lease takeover
--
-- A run killed mid-way leaves its row 'running' and the lock set. The next
-- start that takes over the expired lock closes every cvelist run still running.

-- Free the lock as postgres, so this section does not depend on the ones above.
update public.ingest_state set locked_until = null where source = 'cvelist';

select is(pg_temp.start_run('r60'), 'ok', 'R6 setup: run 60 starts (and is then killed)');
with k as (insert into public.ingest_runs (source, status) values ('kev', 'running') returning id)
insert into t_run select 'kev', id from k;
select is(pg_temp.start_run('r60-held'), 'null', 'R6a1 while the lease is live, a start returns null');
select is((select status from public.ingest_runs where id = (select id from t_run where k = 'r60')), 'running',
  'R6a2 and leaves the live run running');
update public.ingest_state set locked_until = now() - interval '1 second' where source = 'cvelist';
select is(pg_temp.start_run('r61'), 'ok', 'R6a3 a start after the lease expired takes over');
select is((select format('%s %s %s', status, error, (finished_at is not null)::text)
             from public.ingest_runs where id = (select id from t_run where k = 'r60')),
  'failed lease expired (function killed or timed out) true',
  'R6a4 the killed run is marked failed with the lease-expired error');
select is((select count(*)::int from public.ingest_runs
            where source = 'cvelist' and status = 'running'), 1,
  'R6a5 only the new run is still running');
select is((select status from public.ingest_runs where id = (select id from t_run where k = 'r61')), 'running',
  'R6a6 the new run is running');
select is((select status from public.ingest_runs where id = (select id from t_run where k = 'kev')), 'running',
  'R6a7 a running run of another source is not touched');

select * from finish();
rollback;
