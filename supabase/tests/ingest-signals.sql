-- U1.6 ingest-kev and ingest-epss database side (pgTAP, run by `supabase test db`).
-- Migration 0010 is the thing under test; this file is its spec (the RPC names,
-- argument names and result shapes are fixed here and in the unit's spec notes).
-- RPCs are called as service_role, as the Edge Functions call them. SSVC is
-- derived from cve_records.raw by a trigger (ops.cve_records_ssvc_trg, calling
-- ops.ssvc_refresh) and backfilled by ops.ssvc_refresh_all(); the tests insert
-- records as postgres and read cve_signals. Own ids: CVE-2022-9100x,
-- CVE-2026-9100x and CVE-2026-9110x; own vendor slug u16v. One transaction,
-- rolled back. "Nothing was written" is checked by ctid (an UPDATE always moves
-- a row version; now() is the same for the whole transaction, so updated_at
-- cannot show it).
--
-- Every call goes through pg_temp.sr (or a helper built on it), which returns
-- 'ok' or the SQLSTATE, so a missing function fails one test, not the file.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(244);

-- ------------------------------------------------------------------ helpers

create temp table t_res (k text primary key, v jsonb);
create temp table t_run (k text primary key, id bigint);

-- Runs q as service_role. k = '' runs it for effect (a void function); else q
-- must return one jsonb value, kept in t_res under k. Returns 'ok' or SQLSTATE.
create function pg_temp.sr(k text, q text) returns text
language plpgsql as $$
declare
  v  jsonb;
  st text := 'ok';
begin
  execute 'set local role service_role';
  begin
    if k = '' then
      execute q;
    else
      execute q into v;
    end if;
  exception when others then
    st := sqlstate;
  end;
  execute 'reset role';
  if st = 'ok' and k <> '' then
    insert into t_res values (k, v) on conflict on constraint t_res_pkey do update set v = excluded.v;
  end if;
  return st;
end;
$$;

-- The same as sr, but as postgres (ops is closed to service_role).
create function pg_temp.pg(k text, q text) returns text
language plpgsql as $$
declare
  v  jsonb;
  st text := 'ok';
begin
  begin
    execute q into v;
  exception when others then
    st := sqlstate;
  end;
  if st = 'ok' then
    insert into t_res values (k, v) on conflict on constraint t_res_pkey do update set v = excluded.v;
  end if;
  return st;
end;
$$;

create function pg_temp.res(k text) returns jsonb
language sql as $$ select v from t_res where t_res.k = res.k $$;

-- ingest_<src>_start() as service_role; stores the run id under k.
-- Returns 'ok', 'null' (lock held) or the SQLSTATE.
create function pg_temp.start(src text, k text) returns text
language plpgsql as $$
declare
  st text;
  v  jsonb;
begin
  st := pg_temp.sr('start', format('select public.ingest_%s_start()', src));
  v := pg_temp.res('start');
  if st = 'ok' and v is null then
    return 'null';
  end if;
  if st = 'ok' then
    insert into t_run values (k, (v->>'run_id')::bigint) on conflict on constraint t_run_pkey do update set id = excluded.id;
  end if;
  return st;
end;
$$;

create function pg_temp.run_id(k text) returns bigint
language sql as $$ select id from t_run where t_run.k = run_id.k $$;

create function pg_temp.kev_apply(k text, p_from text, p_to text, entries jsonb, pulled jsonb,
                                  issues jsonb default '[]', stats jsonb default '{"duration_ms": 5}',
                                  keep jsonb default '[]') returns text
language sql as $$
  select pg_temp.sr('a', format(
    'select public.ingest_kev_apply(%L, %L, %L, %L::jsonb, %L::jsonb, %L::jsonb, %L::jsonb, %L::jsonb)',
    pg_temp.run_id(k), p_from, p_to, entries, pulled, issues, stats, keep));
$$;

create function pg_temp.epss_apply(k text, p_from text, p_to text, scores jsonb,
                                   issues jsonb default '[]', stats jsonb default '{"duration_ms": 5}') returns text
language sql as $$
  select pg_temp.sr('a', format(
    'select public.ingest_epss_apply(%L, %L, %L, %L::jsonb, %L::jsonb, %L::jsonb)',
    pg_temp.run_id(k), p_from, p_to, scores, issues, stats));
$$;

-- One KEV entry as the handler sends it, and an EPSS score.
create function pg_temp.ent(cve text, added text, due text, ransom boolean) returns jsonb
language sql as $$
  select jsonb_build_object('cve_id', cve, 'date_added', added, 'due_date', due, 'ransomware', ransom);
$$;
create function pg_temp.sc(cve text, epss numeric, pct numeric, d text) returns jsonb
language sql as $$
  select jsonb_build_object('cve_id', cve, 'epss', epss, 'percentile', pct, 'date', d);
$$;

-- A CVE record's raw JSON with an ADP container of the given short name that
-- carries an SSVC block (the CISA-ADP shape seen in cvelistV5), or no ADP at all.
create function pg_temp.raw(cve text, options jsonb default null, adp text default 'CISA-ADP', metric_type text default 'ssvc')
returns jsonb
language sql as $$
  select case when options is null
    then jsonb_build_object('dataType', 'CVE_RECORD', 'cveMetadata', jsonb_build_object('cveId', cve),
                            'containers', jsonb_build_object('cna', jsonb_build_object('affected', '[]'::jsonb)))
    else jsonb_build_object('dataType', 'CVE_RECORD', 'cveMetadata', jsonb_build_object('cveId', cve),
           'containers', jsonb_build_object('cna', jsonb_build_object('affected', '[]'::jsonb),
             'adp', jsonb_build_array(jsonb_build_object(
               'providerMetadata', jsonb_build_object('shortName', adp, 'orgId', '134c704f-9b21-4f2e-91b3-4a467353bcc0'),
               'metrics', jsonb_build_array(jsonb_build_object('other', jsonb_build_object(
                 'type', metric_type,
                 'content', jsonb_build_object('id', cve, 'role', 'CISA Coordinator', 'version', '2.0.3',
                                               'timestamp', '2026-11-18T17:05:10.131713Z', 'options', options))))))))
    end;
$$;

create function pg_temp.opts(expl text, auto text, impact text) returns jsonb
language sql as $$
  select jsonb_build_array(jsonb_build_object('Exploitation', expl), jsonb_build_object('Automatable', auto),
                           jsonb_build_object('Technical Impact', impact));
$$;

-- One RecordRow (ingest-cves parse.ts) for a pull-in.
create function pg_temp.rec(cve text, win text, sha text, raw jsonb) returns jsonb
language sql as $$
  select jsonb_build_object(
    'cve_id', cve, 'state', 'published', 'window', win, 'withdrawn_at', null,
    'filed_by', 'u16cna', 'filed_by_org_id', '00000000-0000-4000-8000-000000000016',
    'title', 'U1.6 pulled record', 'description', 'U1.6 test record', 'published_at', '2022-10-18T00:00:00.000Z',
    'record_updated_at', '2026-11-20T05:42:53.599Z',
    'cvss_version', '3.1', 'cvss_score', 9.8, 'cvss_severity', 'CRITICAL',
    'cvss_vector', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'cvss_source', 'cna',
    'refs', '[{"url": "https://example.org/advisory"}]'::jsonb,
    'raw', raw, 'raw_sha256', sha,
    'entries', jsonb_build_array(jsonb_build_object(
      'container', 'cna', 'vendor_raw', 'U16 Vendor', 'product_raw', 'Widget',
      'vendor_id', (select id from public.vendors where slug = 'u16v'), 'product_id', null,
      'default_status', 'unknown', 'platforms', '[]'::jsonb,
      'rules', '[{"kind": "exact", "status": "affected", "value": "1.0", "parser": "generic", "raw": {"version": "1.0"}}]'::jsonb,
      'has_unparsed', false, 'exact_only', true, 'normalizer_version', '1',
      'entry_sha256', repeat('a', 64))));
$$;

-- ------------------------------------------------------------------ fixtures

insert into public.vendors (slug, name) values ('u16v', 'U16 Vendor');

-- A kev, B since_2024, C none (all stored); D is not stored.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256) values
  ('CVE-2022-91001', 'kev',        pg_temp.raw('CVE-2022-91001'), repeat('1', 64)),
  ('CVE-2026-91002', 'since_2024', pg_temp.raw('CVE-2026-91002'), repeat('2', 64)),
  ('CVE-2022-91003', 'none',       pg_temp.raw('CVE-2022-91003'), repeat('3', 64)),
  ('CVE-2026-91006', 'none',       pg_temp.raw('CVE-2026-91006'), repeat('6', 64)),
  ('CVE-2022-91000', 'none',       pg_temp.raw('CVE-2022-91000'), repeat('7', 64));

-- ======================================================== KEV: start, held

select is(pg_temp.start('kev', 'k1'), 'ok', 'K1 ingest_kev_start() takes the run');
select is((select count(*)::int from public.ingest_runs where id = pg_temp.run_id('k1') and source = 'kev' and status = 'running'), 1,
  'K2 start inserted one running ingest_runs row with source kev');
select is(pg_temp.res('start') - 'run_id', '{"cursor": null}'::jsonb, 'K3 the first start returns a null cursor');
select is(pg_temp.start('kev', 'k1b'), 'null', 'K4 a second start while the lock is held returns SQL null');
select is((select count(*)::int from public.ingest_runs where source = 'kev' and status = 'running'), 1,
  'K5 the refused start inserted no run row');

select is(pg_temp.sr('h', $q$select public.ingest_kev_held(array['CVE-2022-91001', 'CVE-2026-91002', 'CVE-2022-91003', 'CVE-2022-91004'])$q$), 'ok',
  'K6 ingest_kev_held answers');
select is(pg_temp.res('h'),
  '[{"cve_id": "CVE-2022-91001", "in_scope": "kev"}, {"cve_id": "CVE-2022-91003", "in_scope": "none"}, {"cve_id": "CVE-2026-91002", "in_scope": "since_2024"}]'::jsonb,
  'K7 held lists the stored ids with their in_scope, ordered by id, and omits the id that is not stored');
select is(pg_temp.sr('h2', $q$select public.ingest_kev_held('{}')$q$), 'ok', 'K8a held with no ids answers');
select is(pg_temp.res('h2'), '[]'::jsonb, 'K8b held with no ids is an empty array');
select is(pg_temp.sr('', $q$select public.ingest_kev_held(array['CVE-2022-91001', 'bogus'])$q$), '22023',
  'K9 held with an id that is not a CVE id is refused (22023)');

-- an id whose pull-in failed recently (an open invalid_record issue seen within 7 days) is reported "tried"
insert into public.ingest_issues (kind, cve_id, raw_value, last_seen_at) values
  ('invalid_record', 'CVE-2022-91004', 'record names no catalog vendor', now()),
  ('invalid_record', 'CVE-2022-91001', 'record fetch returned HTTP 404', now()),
  ('invalid_record', 'CVE-2022-91096', 'record fetch returned HTTP 404', now() - interval '8 days');
select is(pg_temp.sr('h3', $q$select public.ingest_kev_held(array['CVE-2022-91001', 'CVE-2022-91003', 'CVE-2022-91004', 'CVE-2022-91096'])$q$), 'ok',
  'K10 held answers for ids with recent pull-in failures');
select is(pg_temp.res('h3'),
  '[{"cve_id": "CVE-2022-91001", "in_scope": "kev", "tried": true}, {"cve_id": "CVE-2022-91003", "in_scope": "none"}, {"cve_id": "CVE-2022-91004", "in_scope": null, "tried": true}]'::jsonb,
  'K11 held marks a recent failure tried (stored or not), and an 8-day-old one is neither listed nor tried');

-- r3-correctness-2: a transient record-fetch failure is its own issue kind. It is not "tried"; held reports
-- when it was last seen ("flaky_at") so the handler can put the oldest first and rotate.
select lives_ok($q$insert into public.ingest_issues (kind, cve_id, raw_value, last_seen_at) values
  ('record_fetch_failed', 'CVE-2022-91201', 'record fetch failed (transient)', now() - interval '1 day'),
  ('record_fetch_failed', 'CVE-2022-91202', 'record fetch failed (transient)', now() - interval '8 days'),
  ('record_fetch_failed', 'CVE-2022-91004', 'record fetch failed (transient)', now())$q$,
  'K12 the issue kind record_fetch_failed is allowed');
select is(pg_temp.sr('h4', $q$select public.ingest_kev_held(array['CVE-2022-91004', 'CVE-2022-91201', 'CVE-2022-91202'])$q$), 'ok',
  'K13 held answers for ids with transient failures');
select is((select jsonb_agg(e - 'flaky_at' order by e->>'cve_id') from jsonb_array_elements(pg_temp.res('h4')) e),
  '[{"cve_id": "CVE-2022-91004", "in_scope": null, "tried": true}, {"cve_id": "CVE-2022-91201", "in_scope": null}]'::jsonb,
  'K14 a recent transient failure is listed but not tried, an 8-day-old one is not listed, and tried is unaffected');
select is((select count(*)::int from jsonb_array_elements(pg_temp.res('h4')) e where (e->>'flaky_at')::timestamptz > now() - interval '2 days'), 2,
  'K15 both recent transient failures carry flaky_at');

-- ======================================================== KEV: first apply

-- A, B, C, D listed; P (pre-2024) and Q (since 2024, held as none) pulled in.
select is(pg_temp.kev_apply('k1', null, 'v1|4|complete',
  jsonb_build_array(pg_temp.ent('CVE-2022-91001', '2022-10-11', '2022-11-01', true),
                    pg_temp.ent('CVE-2026-91002', '2026-11-30', '2026-12-14', false),
                    pg_temp.ent('CVE-2022-91003', '2022-08-22', '2022-09-12', false),
                    pg_temp.ent('CVE-2022-91004', '2023-01-01', '2023-01-22', true),
                    pg_temp.ent('CVE-2022-91005', '2023-10-16', '2023-10-20', false),
                    pg_temp.ent('CVE-2026-91006', '2026-12-01', '2026-12-15', true)),
  jsonb_build_array(pg_temp.rec('CVE-2022-91005', 'before_2024', repeat('5', 64),
                                pg_temp.raw('CVE-2022-91005', pg_temp.opts('active', 'yes', 'total'))),
                    pg_temp.rec('CVE-2026-91006', 'since_2024', repeat('6', 64), pg_temp.raw('CVE-2026-91006'))),
  '[{"kind": "vendor_near_miss", "cve_id": "CVE-2022-91099", "vendor_raw": "U16 Vendr", "product_raw": "Widget", "raw_value": "U16 Vendor"},
    {"kind": "invalid_signal", "cve_id": "CVE-2022-91098", "vendor_raw": "", "product_raw": "", "raw_value": "dateAdded is not a date"}]',
  '{"duration_ms": 5, "pulled": 2}'),
  'ok', 'KA1 ingest_kev_apply takes the first batch');
select is(pg_temp.res('a') ->> 'replay', 'false', 'KA2 the first apply is not a replay');

select is((select in_scope || ' ' || state from public.cve_records where cve_id = 'CVE-2022-91005'), 'kev published',
  'KA3 a pulled pre-2024 record that was not stored lands as in_scope kev');
select is((select count(*)::int from public.affected_entries where cve_id = 'CVE-2022-91005' and container = 'cna'
            and vendor_id = (select id from public.vendors where slug = 'u16v')), 1,
  'KA4 the pulled record has its affected_entries row, with the catalog vendor id');
select is((select in_scope from public.cve_records where cve_id = 'CVE-2026-91006'), 'since_2024',
  'KA5 a record held as none and pulled back with a since_2024 window returns as since_2024');
select is((select in_scope from public.cve_records where cve_id = 'CVE-2022-91003'), 'none',
  'KA6 a none record that is not pulled stays none');

select results_eq($$ select kev_added::text, kev_due::text, kev_ransomware from public.cve_signals where cve_id = 'CVE-2022-91001' $$,
  $$ values ('2022-10-11', '2022-11-01', true) $$, 'KA7 the held kev record gets kev_added, kev_due and kev_ransomware');
select results_eq($$ select kev_added::text, kev_due::text, kev_ransomware from public.cve_signals where cve_id = 'CVE-2026-91002' $$,
  $$ values ('2026-11-30', '2026-12-14', false) $$, 'KA8 the held since_2024 record gets its KEV fields too');
select results_eq($$ select kev_added::text, kev_ransomware from public.cve_signals where cve_id = 'CVE-2022-91003' $$,
  $$ values ('2022-08-22', false) $$, 'KA9 a held none record that is not pulled still gets its KEV fields');
select is((select count(*)::int from public.cve_signals where cve_id = 'CVE-2022-91004')
        + (select count(*)::int from public.cve_records where cve_id = 'CVE-2022-91004'), 0,
  'KA10 a KEV entry that is not held and not pulled creates no record and no signals row');
select results_eq($$ select kev_added::text, ssvc_exploitation, ssvc_automatable, ssvc_technical_impact from public.cve_signals where cve_id = 'CVE-2022-91005' $$,
  $$ values ('2023-10-16', 'active', 'yes', 'total') $$,
  'KA11 a pulled record has its KEV fields and its SSVC fields from the same transaction');

select is((select count(*)::int from public.jobs where kind = 'publish_vendor' and dedup_key = 'vendor:u16v' and status = 'pending'), 1,
  'KA12 the pull-ins queued one publish_vendor job for the record''s vendor (dedup)');
select is((select count(*)::int from public.jobs where kind = 'publish_signals' and dedup_key = 'signals' and status = 'pending'), 1,
  'KA13 the changes queued one publish_signals job (dedup_key signals)');
select is((select count(*)::int from public.ingest_issues where cve_id in ('CVE-2022-91099', 'CVE-2022-91098')), 2,
  'KA14 both issues are stored: vendor_near_miss and the new invalid_signal kind');
select is((select cursor from public.ingest_state where source = 'kev'), 'v1|4|complete', 'KA15 the cursor moved with the batch');
select is((select (locked_until is null)::text || ' ' || (last_ok_at is not null)::text from public.ingest_state where source = 'kev'), 'true true',
  'KA16 the lock is cleared and last_ok_at is set');
select is((select status || ' ' || (stats->>'pulled') from public.ingest_runs where id = pg_temp.run_id('k1')), 'ok 2',
  'KA17 the run is ok and keeps its stats');

-- ================================================ KEV: replay and no-change

update public.jobs set status = 'done' where dedup_key in ('signals', 'vendor:u16v');
create temp table snap1 on commit drop as
  select cve_id, ctid::text as ct from public.cve_signals where cve_id like 'CVE-20__-910%';
create temp table snap1r on commit drop as
  select cve_id, ctid::text as ct from public.cve_records where cve_id like 'CVE-20__-910%';

select is(pg_temp.start('kev', 'k2'), 'ok', 'KR1 the next start works once the lock is clear');
select is(pg_temp.res('start') ->> 'cursor', 'v1|4|complete', 'KR2 start returns the stored cursor');
select is(pg_temp.kev_apply('k2', null, 'v1|4|complete', '[]', '[]'), 'ok', 'KR3 a batch whose cursor_to is already stored is accepted as a replay');
select is(pg_temp.res('a') ->> 'replay', 'true', 'KR4 and it says replay');
select is((select count(*)::int from public.jobs where status = 'pending' and dedup_key in ('signals', 'vendor:u16v')), 0,
  'KR5 a replay queued no job (and its empty entry list cleared no KEV field)');
select is_empty($$ select s.cve_id from snap1 s join public.cve_signals c using (cve_id) where c.ctid::text <> s.ct $$,
  'KR6 a replay wrote no cve_signals row');
select is((select status from public.ingest_runs where id = pg_temp.run_id('k2')), 'ok', 'KR7 the replay run is closed ok');

-- The same feed again under a new cursor: equal values change nothing.
select is(pg_temp.start('kev', 'k3'), 'ok', 'KN1 start');
select is(pg_temp.kev_apply('k3', 'v1|4|complete', 'v2|4|complete',
  jsonb_build_array(pg_temp.ent('CVE-2022-91001', '2022-10-11', '2022-11-01', true),
                    pg_temp.ent('CVE-2026-91002', '2026-11-30', '2026-12-14', false),
                    pg_temp.ent('CVE-2022-91003', '2022-08-22', '2022-09-12', false),
                    pg_temp.ent('CVE-2022-91004', '2023-01-01', '2023-01-22', true),
                    pg_temp.ent('CVE-2022-91005', '2023-10-16', '2023-10-20', false),
                    pg_temp.ent('CVE-2026-91006', '2026-12-01', '2026-12-15', true)),
  jsonb_build_array(pg_temp.rec('CVE-2022-91005', 'before_2024', repeat('5', 64),
                                pg_temp.raw('CVE-2022-91005', pg_temp.opts('active', 'yes', 'total')))),
  '[]'), 'ok', 'KN2 the same entries and an unchanged pulled record are accepted');
select is(pg_temp.res('a') ->> 'replay', 'false', 'KN3 not a replay');
select is_empty($$ select s.cve_id from snap1 s join public.cve_signals c using (cve_id) where c.ctid::text <> s.ct $$,
  'KN4 equal values wrote no cve_signals row (no updated_at bump)');
select is_empty($$ select s.cve_id from snap1r s join public.cve_records c using (cve_id) where c.ctid::text <> s.ct $$,
  'KN5 an unchanged pulled record wrote no cve_records row');
select is((select count(*)::int from public.jobs where status = 'pending' and dedup_key in ('signals', 'vendor:u16v')), 0,
  'KN6 equal values queued no job');
select is((select cursor from public.ingest_state where source = 'kev'), 'v2|4|complete', 'KN7 the cursor still moved');

-- ================================================ KEV: removal

select is(pg_temp.start('kev', 'k4'), 'ok', 'KD1 start');
select is(pg_temp.kev_apply('k4', 'v2|4|complete', 'v3|3|pending',
  jsonb_build_array(pg_temp.ent('CVE-2026-91002', '2026-11-30', '2026-12-14', false),
                    pg_temp.ent('CVE-2022-91005', '2023-10-16', '2023-10-20', false)),
  '[]'), 'ok', 'KD2 a batch without CVE-2022-91001, CVE-2022-91003 and CVE-2026-91006');
select results_eq($$ select kev_added, kev_due, kev_ransomware from public.cve_signals where cve_id in ('CVE-2022-91001', 'CVE-2022-91003', 'CVE-2026-91006') $$,
  $$ values (null::date, null::date, null::boolean), (null, null, null), (null, null, null) $$,
  'KD3 held records that left KEV have kev_added, kev_due and kev_ransomware cleared');
select is((select kev_added::text from public.cve_signals where cve_id = 'CVE-2026-91002'), '2026-11-30', 'KD4 a record still listed keeps its fields');
select is((select ssvc_exploitation from public.cve_signals where cve_id = 'CVE-2022-91005'), 'active', 'KD5 removal clears KEV fields only, not SSVC');
select is((select count(*)::int from public.jobs where kind = 'publish_signals' and dedup_key = 'signals' and status = 'pending'), 1,
  'KD6 a removal queues publish_signals');
select is((select count(*)::int from public.cve_records where cve_id in ('CVE-2022-91001', 'CVE-2022-91003', 'CVE-2026-91006')), 3,
  'KD7 a record that left KEV is kept, never deleted (D-47)');
select is((select cursor from public.ingest_state where source = 'kev'), 'v3|3|pending', 'KD8 the cursor is stored as given (opaque text)');

-- ================================================ KEV: refusals

select is(pg_temp.start('kev', 'k5'), 'ok', 'KE1 start');
select is(pg_temp.kev_apply('k5', 'zzz', 'v9|9|complete', '[]', '[]'), '40001', 'KE2 a stale cursor_from is refused (40001)');
select is(pg_temp.kev_apply('k5', 'v3|3|pending', 'v9|9|complete',
  '[{"cve_id": "bogus", "date_added": "2022-10-11", "due_date": "2022-11-01", "ransomware": true}]', '[]'), '22023',
  'KE3 an entry with a bad cve_id is refused (22023)');
select is(pg_temp.kev_apply('k5', 'v3|3|pending', 'v9|9|complete',
  '[{"cve_id": "CVE-2022-91001", "date_added": "2022-13-45", "due_date": "2022-11-01", "ransomware": true}]', '[]'), '22023',
  'KE4 an entry with a bad date is refused (22023)');
select is(pg_temp.kev_apply('k5', 'v3|3|pending', 'v9|9|complete',
  '[{"cve_id": "CVE-2022-91001", "date_added": "2022-10-11", "due_date": "2022-11-01", "ransomware": "yes"}]', '[]'), '22023',
  'KE5 an entry whose ransomware is not a boolean is refused (22023)');
select is(pg_temp.kev_apply('k5', 'v3|3|pending', 'v9|9|complete', '[]',
  '[{"cve_id": "bogus", "state": "published", "window": "before_2024", "raw": {}, "raw_sha256": "x", "entries": []}]'), '22023',
  'KE6 a pulled record that fails the 0007 record checks is refused (22023)');
select is(pg_temp.kev_apply('k5', 'v3|3|pending', 'v9|9|complete', '{}', '[]'), '22023', 'KE7 entries that are not an array are refused (22023)');
select is((select cursor from public.ingest_state where source = 'kev'), 'v3|3|pending', 'KE8 no refused call moved the cursor');
select is((select kev_added::text from public.cve_signals where cve_id = 'CVE-2026-91002'), '2026-11-30', 'KE9 no refused call wrote anything');

-- skip: closes the run ok, cursor and signals untouched
select is(pg_temp.sr('', format($q$select public.ingest_signals_skip('kev', %L, '{"skipped": true}')$q$, pg_temp.run_id('k5'))), 'ok',
  'KS1 ingest_signals_skip closes the run');
select is((select status || ' ' || (stats->>'skipped') from public.ingest_runs where id = pg_temp.run_id('k5')), 'ok true', 'KS2 the run is ok with its stats');
select is((select cursor || ' ' || (locked_until is null)::text from public.ingest_state where source = 'kev'), 'v3|3|pending true',
  'KS3 skip leaves the cursor and clears the lock');

-- fail: clips the error, keeps the cursor
select is(pg_temp.start('kev', 'k6'), 'ok', 'KF1 start');
select is(pg_temp.sr('', format($q$select public.ingest_signals_fail('kev', %L, %L, '{"duration_ms": 9}')$q$, pg_temp.run_id('k6'), repeat('x', 5000))), 'ok',
  'KF2 ingest_signals_fail marks the run failed');
select is((select status || ' ' || length(error) from public.ingest_runs where id = pg_temp.run_id('k6')), 'failed 4000', 'KF3 the error is clipped to 4000 characters');
select is((select cursor || ' ' || (locked_until is null)::text from public.ingest_state where source = 'kev'), 'v3|3|pending true',
  'KF4 fail leaves the cursor and clears the lock');
select is(pg_temp.sr('', format($q$select public.ingest_signals_fail('kev', %L, 'again', '{}')$q$, pg_temp.run_id('k6'))), 'ok',
  'KF5 failing a run that is no longer running is a no-op');
select is((select error from public.ingest_runs where id = pg_temp.run_id('k6')) like 'xxx%', true, 'KF6 and it keeps the first error');

select is(pg_temp.sr('', format($q$select public.ingest_signals_skip('cvelist', %L, '{}')$q$, pg_temp.run_id('k6'))), '22023',
  'KS4 skip refuses a source other than kev or epss (22023)');
select is(pg_temp.sr('', format($q$select public.ingest_signals_fail('bogus', %L, 'x', '{}')$q$, pg_temp.run_id('k6'))), '22023',
  'KF7 fail refuses a source other than kev or epss (22023)');
select is((select count(*)::int from public.ingest_state where source = 'cvelist'), 0, 'KS5 the refused calls touched no cvelist state');

-- an applied or failed run cannot be applied again
select is(pg_temp.kev_apply('k6', 'v3|3|pending', 'v9|9|complete', '[]', '[]'), '22023', 'KE10 apply on a run that is not running is refused (22023)');

-- lease expiry: a killed function leaves a running run; the next start marks it failed
select is(pg_temp.start('kev', 'k7'), 'ok', 'KL1 start (this run is then "killed")');
update public.ingest_state set locked_until = now() - interval '1 second' where source = 'kev';
select is(pg_temp.start('kev', 'k8'), 'ok', 'KL2 a start after the lease expired takes the lock');
select is((select status from public.ingest_runs where id = pg_temp.run_id('k7')), 'failed', 'KL3 the killed run is marked failed');
select is((select error like 'lease expired%' from public.ingest_runs where id = pg_temp.run_id('k7')), true, 'KL4 with the lease-expired reason');
select is(pg_temp.sr('', format($q$select public.ingest_signals_skip('kev', %L, '{}')$q$, pg_temp.run_id('k8'))), 'ok', 'KL5 release the lock');

-- A none record from before 2024 that KEV lists again is pulled back as kev (0007: such a record was only ever stored as kev).
select is(pg_temp.start('kev', 'k9'), 'ok', 'KB1 start');
select is(pg_temp.kev_apply('k9', 'v3|3|pending', 'v4|1|complete',
  jsonb_build_array(pg_temp.ent('CVE-2022-91000', '2022-05-01', '2022-05-22', false)),
  jsonb_build_array(pg_temp.rec('CVE-2022-91000', 'before_2024', repeat('7', 64), pg_temp.raw('CVE-2022-91000'))),
  '[]', '{"duration_ms": 5}', '["CVE-2022-91005", "CVE-2022-91004"]'),
  'ok', 'KB2 a pull-back of a none record is accepted, with a keep list of ids whose KEV row was rejected');
select is((select kev_added::text from public.cve_signals where cve_id = 'CVE-2022-91005'), '2023-10-16',
  'KB4 a held record in the keep list keeps its KEV fields although the entries do not list it');
select is((select count(*)::int from public.cve_signals where cve_id = 'CVE-2022-91004')
        + (select count(*)::int from public.cve_records where cve_id = 'CVE-2022-91004'), 0,
  'KB5 a keep id that is not held creates no record and no signals row');
select is((select in_scope from public.cve_records where cve_id = 'CVE-2022-91000'), 'kev',
  'KB3 a none record pulled back with a before_2024 window returns as kev (not since_2024)');

-- a keep list that is not a list of CVE ids is refused before anything is written
select is(pg_temp.start('kev', 'k10'), 'ok', 'KB6 start');
select is(pg_temp.kev_apply('k10', 'v4|1|complete', 'v5|1|complete', '[]', '[]', '[]', '{}', '["bogus"]'), '22023',
  'KB7 a keep list with an id that is not a CVE id is refused (22023)');
select is(pg_temp.kev_apply('k10', 'v4|1|complete', 'v5|1|complete', '[]', '[]', '[]', '{}', '{"a": 1}'), '22023',
  'KB8 a keep value that is not an array is refused (22023)');
select is(pg_temp.sr('', format($q$select public.ingest_signals_skip('kev', %L, '{}')$q$, pg_temp.run_id('k10'))), 'ok', 'KB9 release the lock');

-- r3-security-1 / r3-correctness-1: the keep value "*" means "a rejected row could not be tied to a CVE id":
-- adds and updates apply, but no record's KEV fields are cleared.
select is(pg_temp.start('kev', 'k11'), 'ok', 'KB10 start');
select is(pg_temp.kev_apply('k11', 'v4|1|complete', 'v5|1|pending',
  jsonb_build_array(pg_temp.ent('CVE-2022-91000', '2022-05-01', '2022-05-22', false)), '[]', '[]', '{}', '["*"]'),
  'ok', 'KB11 a keep list with "*" is accepted');
select is((select kev_added::text from public.cve_signals where cve_id = 'CVE-2022-91005'), '2023-10-16',
  'KB12 with "*" no held record that the entries do not list loses its KEV fields');
select is(pg_temp.res('a') ->> 'cleared', '0', 'KB13 and the apply reports nothing cleared');
select is(pg_temp.kev_apply('k11', 'v5|1|pending', 'v6|1|complete', '[]', '[]', '[]', '{}', '["*", "bogus"]'), '22023',
  'KB14 "*" next to an id that is not a CVE id is still refused (22023)');
select is(pg_temp.sr('', format($q$select public.ingest_signals_skip('kev', %L, '{}')$q$, pg_temp.run_id('k11'))), 'ok', 'KB15 release the lock');

-- ============================================================ EPSS: held ids

-- Held with in_scope <> 'none': A (91001), P (91005), B (91002 of 2026), Q (91006 of 2026 now since_2024). C is none.
select is(pg_temp.sr('e1', $q$select public.ingest_epss_held_ids('', 100)$q$), 'ok', 'EH1 ingest_epss_held_ids answers');
select is(pg_temp.res('e1') @> '["CVE-2022-91001", "CVE-2022-91005", "CVE-2026-91002", "CVE-2026-91006"]'::jsonb
      and not pg_temp.res('e1') @> '["CVE-2022-91003"]'::jsonb, true,
  'EH2 held ids list every stored record that is not none, and no none record');
select is(pg_temp.sr('e2', $q$select public.ingest_epss_held_ids('CVE-2022-91001', 2)$q$), 'ok', 'EH3 a limited, keyset call answers');
select is(pg_temp.res('e2'), '["CVE-2022-91005", "CVE-2026-91002"]'::jsonb,
  'EH4 ids come in ascending order, strictly after p_after, at most p_limit');
select is(pg_temp.sr('e3', $q$select public.ingest_epss_held_ids('CVE-2026-91006', 100)$q$), 'ok', 'EH5 past the last id answers');
select is(pg_temp.res('e3') @> '["CVE-2026-91006"]'::jsonb, false, 'EH6 the id equal to p_after is excluded');
select is(pg_temp.sr('', $q$select public.ingest_epss_held_ids('x; drop table jobs', 10)$q$), '22023', 'EH7 a p_after that is not "" or a CVE id is refused (22023)');
select is(pg_temp.sr('', $q$select public.ingest_epss_held_ids('', 0)$q$), '22023', 'EH8 p_limit 0 is refused (22023)');
select is(pg_temp.sr('', $q$select public.ingest_epss_held_ids('', 100000)$q$), '22023', 'EH9 an unreasonable p_limit is refused (22023)');

-- ============================================================ EPSS: apply

update public.jobs set status = 'done' where dedup_key = 'signals';
select is(pg_temp.start('epss', 'e1'), 'ok', 'EA1 ingest_epss_start() takes the run');
select is(pg_temp.res('start') ->> 'cursor', null, 'EA2 the first start has a null cursor');
select is(pg_temp.start('epss', 'e1b'), 'null', 'EA3 a second start while the lock is held returns SQL null');
select is((select count(*)::int from public.ingest_runs where source = 'epss' and status = 'running'), 1, 'EA4 one running epss run');

select is(pg_temp.epss_apply('e1', null, '2026-12-03|CVE-2022-91005',
  jsonb_build_array(pg_temp.sc('CVE-2022-91001', 0.99984, 0.99982, '2026-12-03'),
                    pg_temp.sc('CVE-2022-91005', 0.00857, 0.59651, '2026-12-03'),
                    pg_temp.sc('CVE-2022-91003', 0.5, 0.5, '2026-12-03'),
                    pg_temp.sc('CVE-2022-91004', 0.5, 0.5, '2026-12-03')),
  '[{"kind": "invalid_signal", "cve_id": "CVE-2022-91097", "vendor_raw": "", "product_raw": "", "raw_value": "epss out of range"}]'),
  'ok', 'EA5 ingest_epss_apply takes a batch');
select is(pg_temp.res('a') ->> 'replay', 'false', 'EA6 not a replay');
select results_eq($$ select epss::text, epss_percentile::text, epss_date::text from public.cve_signals where cve_id = 'CVE-2022-91001' $$,
  $$ values ('0.99984', '0.99982', '2026-12-03') $$, 'EA7 a held record gets epss, epss_percentile and epss_date');
select is((select kev_added::text from public.cve_signals where cve_id = 'CVE-2022-91001'), null,
  'EA8 the EPSS update leaves KEV fields as they were (A left KEV above)');
select is((select kev_added::text from public.cve_signals where cve_id = 'CVE-2022-91005'), '2023-10-16',
  'EA9 and leaves the KEV and SSVC fields of a record that is still listed');
select is((select count(*)::int from public.cve_signals where cve_id = 'CVE-2022-91003' and epss is not null), 0,
  'EA10 a none record gets no EPSS');
select is((select count(*)::int from public.cve_signals where cve_id = 'CVE-2022-91004')
        + (select count(*)::int from public.cve_records where cve_id = 'CVE-2022-91004'), 0,
  'EA11 an id that is not held gets nothing and is not created');
select is((select count(*)::int from public.jobs where kind = 'publish_signals' and dedup_key = 'signals' and status = 'pending'), 1,
  'EA12 several changed rows queued publish_signals once for the run');
select is((select cursor from public.ingest_state where source = 'epss'), '2026-12-03|CVE-2022-91005', 'EA13 the cursor moved with the batch');
select is((select count(*)::int from public.ingest_issues where cve_id = 'CVE-2022-91097'), 1, 'EA14 the issue is stored');
select is((select status from public.ingest_runs where id = pg_temp.run_id('e1')), 'ok', 'EA15 the run is ok');

-- replay and equal values
update public.jobs set status = 'done' where dedup_key = 'signals';
drop table snap1;
create temp table snap1 on commit drop as
  select cve_id, ctid::text as ct from public.cve_signals where cve_id like 'CVE-20__-910%';

select is(pg_temp.start('epss', 'e2'), 'ok', 'EP1 start');
select is(pg_temp.epss_apply('e2', null, '2026-12-03|CVE-2022-91005', '[]'), 'ok', 'EP2 a replay of the stored cursor_to is accepted');
select is(pg_temp.res('a') ->> 'replay', 'true', 'EP3 and says replay');

select is(pg_temp.start('epss', 'e3'), 'ok', 'EP4 start');
select is(pg_temp.epss_apply('e3', '2026-12-03|CVE-2022-91005', '2026-12-03|done',
  jsonb_build_array(pg_temp.sc('CVE-2022-91001', 0.99984, 0.99982, '2026-12-03'),
                    pg_temp.sc('CVE-2022-91005', 0.00857, 0.59651, '2026-12-03'))),
  'ok', 'EP5 the same values under a new cursor are accepted');
select is_empty($$ select s.cve_id from snap1 s join public.cve_signals c using (cve_id) where c.ctid::text <> s.ct $$,
  'EP6 equal values wrote no row (no updated_at bump)');
select is((select count(*)::int from public.jobs where kind = 'publish_signals' and status = 'pending'), 0, 'EP7 equal values queued no job');
select is((select cursor from public.ingest_state where source = 'epss'), '2026-12-03|done', 'EP8 the cursor moved to done');

select is(pg_temp.start('epss', 'e4'), 'ok', 'EC1 start');
select is(pg_temp.epss_apply('e4', '2026-12-03|done', '2026-12-04|done',
  jsonb_build_array(pg_temp.sc('CVE-2022-91001', 0.5, 0.9, '2026-12-04'))), 'ok', 'EC2 a new day changes a value');
select is((select epss::text || ' ' || epss_date::text from public.cve_signals where cve_id = 'CVE-2022-91001'), '0.50000 2026-12-04', 'EC3 the new value is stored');
select is((select count(*)::int from public.jobs where kind = 'publish_signals' and status = 'pending'), 1, 'EC4 a changed value queues publish_signals');
select is((select c.ctid::text <> s.ct from snap1 s join public.cve_signals c using (cve_id) where cve_id = 'CVE-2022-91001'), true,
  'EC5 the changed row was written');
select is((select (c.ctid::text = s.ct)::text from snap1 s join public.cve_signals c using (cve_id) where cve_id = 'CVE-2022-91005'), 'true',
  'EC6 an unlisted row was not');

-- refusals
select is(pg_temp.start('epss', 'e5'), 'ok', 'EE1 start');
select is(pg_temp.epss_apply('e5', 'wrong', '2026-12-05|done', '[]'), '40001', 'EE2 a stale cursor_from is refused (40001)');
select is(pg_temp.epss_apply('e5', '2026-12-04|done', '2026-12-05|done', jsonb_build_array(pg_temp.sc('CVE-2022-91001', 1.5, 0.5, '2026-12-05'))), '22023',
  'EE3 epss above 1 is refused (22023)');
select is(pg_temp.epss_apply('e5', '2026-12-04|done', '2026-12-05|done', jsonb_build_array(pg_temp.sc('CVE-2022-91001', 0.5, -0.1, '2026-12-05'))), '22023',
  'EE4 a negative percentile is refused (22023)');
select is(pg_temp.epss_apply('e5', '2026-12-04|done', '2026-12-05|done', jsonb_build_array(pg_temp.sc('bogus', 0.5, 0.5, '2026-12-05'))), '22023',
  'EE5 a bad cve_id is refused (22023)');
select is(pg_temp.epss_apply('e5', '2026-12-04|done', '2026-12-05|done', jsonb_build_array(pg_temp.sc('CVE-2022-91001', 0.5, 0.5, '2026-02-30'))), '22023',
  'EE6 a bad date is refused (22023)');
select is(pg_temp.epss_apply('e5', '2026-12-04|done', '2026-12-05|done', '{}'), '22023', 'EE7 scores that are not an array are refused (22023)');
select is((select cursor from public.ingest_state where source = 'epss'), '2026-12-04|done', 'EE8 no refused call moved the cursor');
select is((select epss::text from public.cve_signals where cve_id = 'CVE-2022-91001'), '0.50000', 'EE9 no refused call wrote a value');
select is(pg_temp.sr('', format($q$select public.ingest_signals_skip('epss', %L, '{"skipped": true}')$q$, pg_temp.run_id('e5'))), 'ok', 'EE10 skip closes an epss run');
select is((select status from public.ingest_runs where id = pg_temp.run_id('e5')), 'ok', 'EE11 the run is ok');

-- a skip or fail for one source cannot close the other source's run
select is(pg_temp.start('epss', 'e6'), 'ok', 'EX1 start');
select is(pg_temp.sr('', format($q$select public.ingest_signals_fail('kev', %L, 'x', '{}')$q$, pg_temp.run_id('e6'))), 'ok',
  'EX2 a fail naming the wrong source is accepted as a no-op');
select is((select status from public.ingest_runs where id = pg_temp.run_id('e6')), 'running', 'EX3 and does not close the epss run');
select is(pg_temp.sr('', format($q$select public.ingest_signals_fail('epss', %L, 'boom', '{}')$q$, pg_temp.run_id('e6'))), 'ok', 'EX4 fail for the right source');
select is((select status from public.ingest_runs where id = pg_temp.run_id('e6')), 'failed', 'EX5 closes it');

-- ====================================================== SSVC from cve_records

update public.jobs set status = 'done' where dedup_key = 'signals';

insert into public.cve_records (cve_id, in_scope, raw, raw_sha256) values
  ('CVE-2026-91101', 'since_2024', pg_temp.raw('CVE-2026-91101', pg_temp.opts('Active', 'YES', 'Total')), repeat('a', 64)),
  ('CVE-2026-91102', 'since_2024', pg_temp.raw('CVE-2026-91102'), repeat('b', 64)),
  ('CVE-2026-91103', 'since_2024', pg_temp.raw('CVE-2026-91103', pg_temp.opts('maybe', 'no', 'partial')), repeat('c', 64)),
  ('CVE-2026-91104', 'since_2024', pg_temp.raw('CVE-2026-91104', pg_temp.opts('active', 'yes', 'total'), 'siemens-SADP'), repeat('d', 64)),
  ('CVE-2026-91105', 'since_2024', pg_temp.raw('CVE-2026-91105', pg_temp.opts('active', 'yes', 'total'), 'CISA-ADP', 'other'), repeat('e', 64)),
  ('CVE-2026-91106', 'since_2024',
     pg_temp.raw('CVE-2026-91106', '[{"Exploitation": "poc"}, {"Automatable": "yes"}, {"Surprise": "x"}]'::jsonb), repeat('f', 64)),
  ('CVE-2026-91107', 'since_2024',
     pg_temp.raw('CVE-2026-91107', '[{"Exploitation": 5}, {"Automatable": ["yes"]}, {"Technical Impact": "TOTAL"}]'::jsonb), repeat('0', 64));

select results_eq($$ select ssvc_exploitation, ssvc_automatable, ssvc_technical_impact from public.cve_signals where cve_id = 'CVE-2026-91101' $$,
  $$ values ('active', 'yes', 'total') $$, 'V1 an insert with a CISA-ADP SSVC block stores the three values, lower case, whatever the case in the record');
select is((select count(*)::int from public.cve_signals where cve_id = 'CVE-2026-91102'
            and (ssvc_exploitation is not null or ssvc_automatable is not null or ssvc_technical_impact is not null)), 0,
  'V2 a record without the CISA SSVC block has null SSVC fields');
select results_eq($$ select ssvc_exploitation, ssvc_automatable, ssvc_technical_impact from public.cve_signals where cve_id = 'CVE-2026-91103' $$,
  $$ values (null, 'no', 'partial') $$, 'V3 an unknown value is stored null, the other fields are kept');
select is((select count(*)::int from public.ingest_issues where kind = 'invalid_signal' and cve_id = 'CVE-2026-91103' and raw_value like '%maybe%'), 1,
  'V4 the unknown value is logged in ingest_issues (invalid_signal, naming the CVE and the value)');
select is((select count(*)::int from public.cve_signals where cve_id = 'CVE-2026-91104' and (ssvc_exploitation is not null or ssvc_automatable is not null or ssvc_technical_impact is not null)), 0,
  'V5 an SSVC block in an ADP container other than CISA-ADP is ignored');
select is((select count(*)::int from public.cve_signals where cve_id = 'CVE-2026-91105' and (ssvc_exploitation is not null or ssvc_automatable is not null or ssvc_technical_impact is not null)), 0,
  'V6 a CISA-ADP metric whose type is not ssvc is ignored');
select results_eq($$ select ssvc_exploitation, ssvc_automatable, ssvc_technical_impact from public.cve_signals where cve_id = 'CVE-2026-91106' $$,
  $$ values ('poc', 'yes', null) $$, 'V7 a missing option is null and an unknown option name is ignored');
select is((select count(*)::int from public.ingest_issues where cve_id = 'CVE-2026-91106'), 0, 'V8 a missing option or unknown option name is not an issue');
select results_eq($$ select ssvc_exploitation, ssvc_automatable, ssvc_technical_impact from public.cve_signals where cve_id = 'CVE-2026-91107' $$,
  $$ values (null, null, 'total') $$, 'V9 a value that is not a string is stored null');
select is((select count(*)::int from public.ingest_issues where kind = 'invalid_signal' and cve_id = 'CVE-2026-91107'), 2,
  'V10 each non-string value is logged');
select is((select count(*)::int from public.jobs where kind = 'publish_signals' and dedup_key = 'signals' and status = 'pending'), 1,
  'V11 the SSVC changes queued publish_signals once');

-- an update of raw
update public.jobs set status = 'done' where dedup_key = 'signals';
drop table snap1;
create temp table snap1 on commit drop as
  select cve_id, ctid::text as ct from public.cve_signals where cve_id like 'CVE-2026-911%';

update public.cve_records set raw = raw || '{"touched": true}'::jsonb where cve_id = 'CVE-2026-91101';
select is((select c.ctid::text = s.ct from snap1 s join public.cve_signals c using (cve_id) where cve_id = 'CVE-2026-91101'), true,
  'V12 a raw update that leaves the SSVC block as it was writes no signals row');
select is((select count(*)::int from public.jobs where kind = 'publish_signals' and status = 'pending'), 0, 'V13 and queues no job');

update public.cve_records set raw = pg_temp.raw('CVE-2026-91101', pg_temp.opts('none', 'no', 'partial')) where cve_id = 'CVE-2026-91101';
select results_eq($$ select ssvc_exploitation, ssvc_automatable, ssvc_technical_impact from public.cve_signals where cve_id = 'CVE-2026-91101' $$,
  $$ values ('none', 'no', 'partial') $$, 'V14 a raw update that changes the SSVC block changes the fields');
select is((select count(*)::int from public.jobs where kind = 'publish_signals' and status = 'pending'), 1, 'V15 and queues publish_signals');

update public.cve_records set raw = pg_temp.raw('CVE-2026-91101') where cve_id = 'CVE-2026-91101';
select results_eq($$ select ssvc_exploitation, ssvc_automatable, ssvc_technical_impact from public.cve_signals where cve_id = 'CVE-2026-91101' $$,
  $$ values (null::text, null::text, null::text) $$, 'V16 a raw update that drops the block nulls the fields');

-- a row's KEV fields survive an SSVC refresh
update public.cve_signals set kev_added = '2026-12-01', kev_due = '2026-12-15', kev_ransomware = false where cve_id = 'CVE-2026-91101';
update public.cve_records set raw = pg_temp.raw('CVE-2026-91101', pg_temp.opts('poc', 'no', 'total')) where cve_id = 'CVE-2026-91101';
select results_eq($$ select kev_added::text, ssvc_exploitation from public.cve_signals where cve_id = 'CVE-2026-91101' $$,
  $$ values ('2026-12-01', 'poc') $$, 'V17 an SSVC refresh keeps the KEV fields of the row');

-- backfill
delete from public.cve_signals where cve_id in ('CVE-2026-91106', 'CVE-2026-91103');
select is(pg_temp.pg('bf', $q$select to_jsonb(ops.ssvc_refresh_all())$q$), 'ok', 'V18 ops.ssvc_refresh_all() runs (as postgres: service_role has no usage on ops)');
select results_eq($$ select ssvc_exploitation, ssvc_automatable, ssvc_technical_impact from public.cve_signals where cve_id = 'CVE-2026-91106' $$,
  $$ values ('poc', 'yes', null) $$, 'V19 the backfill restores SSVC for stored records');
select is((select (pg_temp.res('bf'))::text::int >= 2), true, 'V20 and returns how many rows it changed (at least the two it restored)');
select is(pg_temp.pg('bf2', $q$select to_jsonb(ops.ssvc_refresh_all())$q$), 'ok', 'V21 a second backfill runs');
select is(pg_temp.res('bf2')::text::int, 0, 'V22 and changes nothing');

-- the helpers are not reachable from the Data API
select is((select count(*)::int from pg_proc p join pg_namespace n on n.oid = p.pronamespace
            where n.nspname = 'public' and p.proname like '%ssvc%'), 0, 'V23 no SSVC function lives in public (nothing new is exposed by PostgREST)');

-- ============================================ round 4 (spec K2 to K5, nits)
-- The result key for pulls skipped by K4 is "pull_skipped" (an integer next to
-- "pulled"). Own ids: CVE-2026-912xx. Cursor chain: w1 .. w4 (KEV), EPSS from
-- 2026-12-04|done.

update public.jobs set status = 'done' where dedup_key = 'signals';
update public.cve_signals set kev_added = null, kev_due = null, kev_ransomware = null where kev_added is not null;

insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select 'CVE-2026-' || n, 'since_2024', pg_temp.raw('CVE-2026-' || n), repeat('c', 64)
  from unnest(array['91210', '91211', '91212']) n;
insert into public.cve_signals (cve_id, kev_added, kev_due, kev_ransomware) values
  ('CVE-2026-91211', '2022-01-01', '2022-01-22', true),
  ('CVE-2026-91212', '2022-02-01', '2022-02-22', true);

-- K3: only cveID and dateAdded are required; an absent due_date or ransomware means "unknown":
-- a new row gets null, an existing row keeps its value.
select is(pg_temp.start('kev', 'r1'), 'ok', 'R3a start');
select is(pg_temp.kev_apply('r1', 'v5|1|pending', 'w1|3|complete',
  jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-91210', 'date_added', '2026-12-01'),
                    jsonb_build_object('cve_id', 'CVE-2026-91211', 'date_added', '2022-01-01'),
                    jsonb_build_object('cve_id', 'CVE-2026-91212', 'date_added', '2022-02-01', 'due_date', '2022-03-01')),
  '[]'), 'ok', 'K3a an entry without due_date or ransomware is accepted');
select results_eq($$ select kev_added::text, kev_due::text, kev_ransomware from public.cve_signals where cve_id = 'CVE-2026-91210' $$,
  $$ values ('2026-12-01', null, null::boolean) $$, 'K3b a new signals row gets kev_added and null kev_due and kev_ransomware');
select results_eq($$ select kev_added::text, kev_due::text, kev_ransomware from public.cve_signals where cve_id = 'CVE-2026-91211' $$,
  $$ values ('2022-01-01', '2022-01-22', true) $$, 'K3c an existing row keeps its stored kev_due and kev_ransomware when the keys are absent');
select results_eq($$ select kev_added::text, kev_due::text, kev_ransomware from public.cve_signals where cve_id = 'CVE-2026-91212' $$,
  $$ values ('2022-02-01', '2022-03-01', true) $$, 'K3d a present due_date is written, an absent ransomware keeps its stored value');
update public.ingest_state set locked_until = null where source in ('kev', 'epss'); -- sections stay independent when an earlier one fails
select is(pg_temp.start('kev', 'r1b'), 'ok', 'R3b start');
select is(pg_temp.kev_apply('r1b', (select cursor from public.ingest_state where source = 'kev'), 'w9|1|complete',
  '[{"cve_id": "CVE-2026-91211", "date_added": "2022-01-01", "due_date": "2022-13-45"}]', '[]'), '22023',
  'K3e a present due_date that is not a date is still refused (22023)');

-- K2: the RPC refuses to clear KEV fields on more than 10 held records in one call.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select 'CVE-2026-' || n, 'since_2024', pg_temp.raw('CVE-2026-' || n), repeat('d', 64)
  from generate_series(91220, 91230) n;
insert into public.cve_signals (cve_id, kev_added, kev_due, kev_ransomware)
select 'CVE-2026-' || n, '2022-01-01', '2022-01-22', false from generate_series(91220, 91230) n;

update public.ingest_state set locked_until = null where source in ('kev', 'epss');
select is(pg_temp.start('kev', 'r2'), 'ok', 'R2a start');
select is(pg_temp.kev_apply('r2', (select cursor from public.ingest_state where source = 'kev'), 'w2|1|complete',
  jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-91210', 'date_added', '2026-12-01'),
                    jsonb_build_object('cve_id', 'CVE-2026-91211', 'date_added', '2022-01-01'),
                    jsonb_build_object('cve_id', 'CVE-2026-91212', 'date_added', '2022-02-01')),
  '[]'), '22023',
  'K2a clearing KEV fields on exactly 11 held records in one call is refused (22023)');
select is((select count(*)::int from public.cve_signals where kev_added is not null), 14,
  'K2b and the refused call cleared nothing');
select is(pg_temp.kev_apply('r2', (select cursor from public.ingest_state where source = 'kev'), 'w2|4|complete',
  jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-91210', 'date_added', '2026-12-01'),
                    jsonb_build_object('cve_id', 'CVE-2026-91211', 'date_added', '2022-01-01'),
                    jsonb_build_object('cve_id', 'CVE-2026-91212', 'date_added', '2022-02-01'),
                    jsonb_build_object('cve_id', 'CVE-2026-91220', 'date_added', '2022-01-01')),
  '[]'), 'ok', 'K2c a call that clears exactly 10 is accepted');
select is(pg_temp.res('a') ->> 'cleared', '10', 'K2d and reports 10 cleared');

-- K4: a pull-in never overwrites a held or newer record.
insert into public.cve_records (cve_id, in_scope, state, withdrawn_at, record_updated_at, raw, raw_sha256) values
  ('CVE-2026-91240', 'since_2024', 'withdrawn', '2026-12-04', '2026-12-04', '{"v": "newer-withdrawn"}', repeat('4', 64)),
  ('CVE-2026-91241', 'none', 'published', null, '2026-12-04', '{"v": "newer-none"}', repeat('5', 64)),
  ('CVE-2026-91242', 'none', 'published', null, '2026-01-01', '{"v": "older-none"}', repeat('6', 64)),
  ('CVE-2026-91243', 'none', 'published', null, null, '{"v": "undated-none"}', repeat('7', 64));
insert into public.ingest_issues (kind, cve_id, raw_value) values
  ('record_fetch_failed', 'CVE-2026-91242', 'record fetch failed (transient)'),
  ('invalid_record', 'CVE-2026-91243', 'record fetch returned HTTP 404'),
  ('vendor_near_miss', 'CVE-2026-91242', 'U16 Vendor'),
  ('record_fetch_failed', 'CVE-2026-91244', 'record fetch failed (transient)');

update public.ingest_state set locked_until = null where source in ('kev', 'epss');
select is(pg_temp.start('kev', 'r3'), 'ok', 'R4a start');
select is(pg_temp.kev_apply('r3', (select cursor from public.ingest_state where source = 'kev'), 'w3|1|complete', '[]',
  jsonb_build_array(pg_temp.rec('CVE-2026-91240', 'since_2024', repeat('a', 64), pg_temp.raw('CVE-2026-91240')),
                    pg_temp.rec('CVE-2026-91241', 'since_2024', repeat('b', 64), pg_temp.raw('CVE-2026-91241')),
                    pg_temp.rec('CVE-2026-91242', 'since_2024', repeat('c', 64), pg_temp.raw('CVE-2026-91242')),
                    pg_temp.rec('CVE-2026-91243', 'since_2024', repeat('d', 64), pg_temp.raw('CVE-2026-91243'))),
  '[]', '{"duration_ms": 5}', '["*"]'), 'ok', 'K4a a batch of four pulled records is accepted');
select is((select state || ' ' || in_scope || ' ' || (raw->>'v') from public.cve_records where cve_id = 'CVE-2026-91240'), 'withdrawn since_2024 newer-withdrawn',
  'K4b a held (in scope) withdrawn record is untouched by an older published pull');
select is((select state || ' ' || in_scope || ' ' || (raw->>'v') from public.cve_records where cve_id = 'CVE-2026-91241'), 'published none newer-none',
  'K4c a none record with a newer record_updated_at is untouched');
select is((select state || ' ' || in_scope || ' ' || coalesce(raw->>'v', 'replaced') from public.cve_records where cve_id = 'CVE-2026-91242'), 'published since_2024 replaced',
  'K4d a none record with an older record_updated_at is updated');
select is((select in_scope || ' ' || coalesce(raw->>'v', 'replaced') from public.cve_records where cve_id = 'CVE-2026-91243'), 'since_2024 replaced',
  'K4e a none record with a null record_updated_at loses (null-safe) and is updated');
select is(pg_temp.res('a') ->> 'pull_skipped', '2', 'K4f the result counts the two skipped pulls');
select is(pg_temp.res('a') ->> 'pulled', '2', 'K4g and the two stored ones');
select is((select count(*)::int from public.affected_entries where cve_id in ('CVE-2026-91240', 'CVE-2026-91241')), 0,
  'K4h a skipped pull wrote no affected_entries');

-- c-11 / sd-8: a stored pull-in resolves its open record_fetch_failed and invalid_record issues.
select is((select (resolved_at is not null)::text from public.ingest_issues where kind = 'record_fetch_failed' and cve_id = 'CVE-2026-91242'), 'true',
  'N1 a pulled record''s open record_fetch_failed issue is resolved');
select is((select (resolved_at is not null)::text from public.ingest_issues where kind = 'invalid_record' and cve_id = 'CVE-2026-91243'), 'true',
  'N2 a pulled record''s open invalid_record issue is resolved');
select is((select (resolved_at is null)::text from public.ingest_issues where kind = 'vendor_near_miss' and cve_id = 'CVE-2026-91242'), 'true',
  'N3 other issue kinds of that record stay open');
select is((select (resolved_at is null)::text from public.ingest_issues where cve_id = 'CVE-2026-91244'), 'true',
  'N4 an issue of a record that was not pulled stays open');
select is((select stats->>'pull_skipped' || ' ' || (stats->>'pulled') from public.ingest_runs where id = pg_temp.run_id('r3')), '2 2',
  'K4i the run row''s stats hold the apply''s pulled and pull_skipped counts (r5-security-data-3)');

-- r5 SF-1: a pull-in failure resolved by c-11 that comes back is reopened (resolved_at null,
-- last_seen_at now; a record_fetch_failed one also restarts first_seen_at, so the 7-day rule
-- counts from the reopening), and ingest_kev_held sees it again. Other kinds stay as the
-- other issue writers leave them (a resolved one is not reopened).
update public.cve_records set in_scope = 'none' where cve_id = 'CVE-2026-91243'; -- descoped again (0007)
update public.ingest_issues set first_seen_at = now() - interval '10 days', last_seen_at = now() - interval '10 days'
 where cve_id in ('CVE-2026-91242', 'CVE-2026-91243') and kind in ('record_fetch_failed', 'invalid_record');
insert into public.ingest_issues (kind, cve_id, raw_value, resolved_at) values
  ('vendor_near_miss', 'CVE-2026-91245', 'U16 Vendor', now() - interval '1 day');
update public.ingest_state set locked_until = null where source in ('kev', 'epss');
select is(pg_temp.start('kev', 'r3b'), 'ok', 'R4b start');
select is(pg_temp.kev_apply('r3b', (select cursor from public.ingest_state where source = 'kev'), 'w3|2|complete', '[]', '[]',
  '[{"kind": "invalid_record", "cve_id": "CVE-2026-91243", "raw_value": "record fetch returned HTTP 404"},
    {"kind": "record_fetch_failed", "cve_id": "CVE-2026-91242", "raw_value": "record fetch failed (transient)"},
    {"kind": "vendor_near_miss", "cve_id": "CVE-2026-91245", "raw_value": "U16 Vendor"}]',
  '{"duration_ms": 5}', '["*"]'), 'ok', 'RO1 a batch that sends the resolved issues again is accepted');
select is((select (resolved_at is null and last_seen_at = now())::text from public.ingest_issues
            where kind = 'invalid_record' and cve_id = 'CVE-2026-91243'), 'true',
  'RO2 a resolved invalid_record that recurs is open again, last seen now');
select is((select (resolved_at is null and first_seen_at = now() and last_seen_at = now())::text from public.ingest_issues
            where kind = 'record_fetch_failed' and cve_id = 'CVE-2026-91242'), 'true',
  'RO3 a resolved record_fetch_failed that recurs is open again, first and last seen now');
select is((select (resolved_at is not null)::text from public.ingest_issues where kind = 'vendor_near_miss' and cve_id = 'CVE-2026-91245'), 'true',
  'RO4 a resolved issue of another kind is not reopened');
select is(pg_temp.sr('h5', $q$select public.ingest_kev_held(array['CVE-2026-91242', 'CVE-2026-91243'])$q$), 'ok', 'RO5 held answers');
select is((select e->>'tried' from jsonb_array_elements(pg_temp.res('h5')) e where e->>'cve_id' = 'CVE-2026-91243'), 'true',
  'RO6 the reopened invalid_record makes the CVE tried again (not re-fetched every hour)');
select is((select (e->>'tried' is distinct from 'true' and e ? 'flaky_at')::text from jsonb_array_elements(pg_temp.res('h5')) e
            where e->>'cve_id' = 'CVE-2026-91242'), 'true',
  'RO7 the reopened record_fetch_failed is flaky, not tried (its 7 days start again)');

-- r6 SF-1: c-11 resolves an invalid_record issue that ingest-cves wrote; when ingest-cves sends the
-- same issue again (0007's upsert only bumps last_seen_at) it must be open again, whichever writer
-- sights it. A resolved issue of another kind keeps 0007's rule (not reopened).
create function pg_temp.cv_apply(k text, to_c text, issues jsonb) returns text
language sql as $$
  select pg_temp.sr('a', format(
    'select public.ingest_cvelist_apply(%L, (select cursor from public.ingest_state where source = ''cvelist''), %L, ''[]''::jsonb, %L::jsonb, ''[]''::jsonb, ''{"duration_ms": 5}''::jsonb)',
    pg_temp.run_id(k), to_c, issues));
$$;
update public.ingest_state set locked_until = null where source in ('kev', 'epss', 'cvelist');
select is(pg_temp.start('cvelist', 'c6a'), 'ok', 'RC1 ingest-cves start');
select is(pg_temp.cv_apply('c6a', 'r6a', '[{"kind": "invalid_record", "cve_id": "CVE-2026-91270", "raw_value": "record has no CNA container"}]'),
  'ok', 'RC2 ingest-cves sends an invalid_record issue');
select is((select (resolved_at is null)::text from public.ingest_issues where kind = 'invalid_record' and cve_id = 'CVE-2026-91270'), 'true',
  'RC3 the issue is open');
select is(pg_temp.start('kev', 'k6a'), 'ok', 'RC4 ingest-kev start');
select is(pg_temp.kev_apply('k6a', (select cursor from public.ingest_state where source = 'kev'), 'w6|1|complete', '[]',
  jsonb_build_array(pg_temp.rec('CVE-2026-91270', 'since_2024', repeat('a', 64), pg_temp.raw('CVE-2026-91270'))),
  '[]', '{"duration_ms": 5}', '["*"]'), 'ok', 'RC5 the KEV pull stores the record');
select is((select (resolved_at is not null)::text from public.ingest_issues where kind = 'invalid_record' and cve_id = 'CVE-2026-91270'), 'true',
  'RC6 c-11 resolved ingest-cves''s issue');
-- Backdate last_seen_at: RC9 passes only because of this; do not remove it.
update public.ingest_issues set last_seen_at = now() - interval '1 day' where cve_id = 'CVE-2026-91270';
insert into public.ingest_issues (kind, cve_id, raw_value, resolved_at, last_seen_at) values
  ('vendor_near_miss', 'CVE-2026-91271', 'U16 Vendor', now() - interval '2 days', now() - interval '2 days');
update public.ingest_state set locked_until = null where source in ('kev', 'epss', 'cvelist');
select is(pg_temp.start('cvelist', 'c6b'), 'ok', 'RC7 ingest-cves start again');
select is(pg_temp.cv_apply('c6b', 'r6b', '[{"kind": "invalid_record", "cve_id": "CVE-2026-91270", "raw_value": "record has no CNA container"},
  {"kind": "vendor_near_miss", "cve_id": "CVE-2026-91271", "raw_value": "U16 Vendor"}]'),
  'ok', 'RC8 ingest-cves sends the same issue again');
select is((select (resolved_at is null and last_seen_at = now())::text from public.ingest_issues
            where kind = 'invalid_record' and cve_id = 'CVE-2026-91270'), 'true',
  'RC9 the resolved invalid_record is open again, whichever writer sighted it');
select is((select (resolved_at is not null and last_seen_at = now())::text from public.ingest_issues
            where kind = 'vendor_near_miss' and cve_id = 'CVE-2026-91271'), 'true',
  'RC10 a resolved issue of another kind sighted by ingest-cves stays resolved (last seen bumped)');

-- r5-security-data-1: K4 holds against a writer that stores the CVE between the guard and the
-- pull's insert. A BEFORE INSERT trigger on cve_records stands in for ingest-cves or the backfill
-- committing the row while the KEV apply waits on the unique index.
create function public.u16_race_rec() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if coalesce(pg_catalog.current_setting('u16.racing', true), '') = '1' then
    return new; -- the nested insert below
  end if;
  perform pg_catalog.set_config('u16.racing', '1', true);
  if new.cve_id = 'CVE-2026-91260' then
    insert into public.cve_records (cve_id, in_scope, state, withdrawn_at, record_updated_at, raw, raw_sha256)
    values (new.cve_id, 'since_2024', 'withdrawn', '2026-12-04', '2026-12-04', '{"v": "racing-withdrawn"}', repeat('8', 64));
  elsif new.cve_id = 'CVE-2026-91261' then
    insert into public.cve_records (cve_id, in_scope, record_updated_at, raw, raw_sha256)
    values (new.cve_id, 'none', '2026-12-04', '{"v": "racing-newer-none"}', repeat('9', 64));
  end if;
  perform pg_catalog.set_config('u16.racing', '', true);
  return new;
end;
$$;
create trigger u16_race_rec before insert on public.cve_records for each row execute function public.u16_race_rec();
insert into public.ingest_issues (kind, cve_id, raw_value) values
  ('invalid_record', 'CVE-2026-91260', 'record fetch returned HTTP 404');
update public.jobs set status = 'done' where dedup_key = 'vendor:u16v' and status = 'pending';
update public.ingest_state set locked_until = null where source in ('kev', 'epss');
select is(pg_temp.start('kev', 'r3c'), 'ok', 'R4c start');
select is(pg_temp.kev_apply('r3c', (select cursor from public.ingest_state where source = 'kev'), 'w3|3|complete', '[]',
  jsonb_build_array(pg_temp.rec('CVE-2026-91260', 'since_2024', repeat('a', 64), pg_temp.raw('CVE-2026-91260')),
                    pg_temp.rec('CVE-2026-91261', 'since_2024', repeat('b', 64), pg_temp.raw('CVE-2026-91261'))),
  '[]', '{"duration_ms": 5}', '["*"]'), 'ok', 'KR1 a pull that meets a row stored by another writer at insert time is accepted');
drop trigger u16_race_rec on public.cve_records;
drop function public.u16_race_rec();
select is((select state || ' ' || in_scope || ' ' || (raw->>'v') from public.cve_records where cve_id = 'CVE-2026-91260'),
  'withdrawn since_2024 racing-withdrawn', 'KR2 the in-scope withdrawn row the other writer stored is not overwritten');
select is((select in_scope || ' ' || (raw->>'v') || ' ' || record_updated_at::date::text from public.cve_records where cve_id = 'CVE-2026-91261'),
  'none racing-newer-none 2026-12-04', 'KR3 a none row with a newer record_updated_at stored by the other writer is not overwritten');
select is(pg_temp.res('a') ->> 'pull_skipped' || ' ' || (pg_temp.res('a') ->> 'pulled'), '2 0',
  'KR4 the result counts both as pull_skipped and none as pulled');
select is((select count(*)::int from public.affected_entries where cve_id in ('CVE-2026-91260', 'CVE-2026-91261')), 0,
  'KR5 the skipped pulls wrote no affected_entries');
select is((select count(*)::int from public.jobs where dedup_key = 'vendor:u16v' and status = 'pending'), 0,
  'KR6 and queued no publish_vendor job');
select is((select (resolved_at is null)::text from public.ingest_issues where kind = 'invalid_record' and cve_id = 'CVE-2026-91260'), 'true',
  'KR7 and resolved none of their issues');

-- sd-7: an older score date never replaces a newer one.
update public.ingest_state set locked_until = null where source in ('kev', 'epss');
select is(pg_temp.start('epss', 'r5'), 'ok', 'N5a start');
select is(pg_temp.epss_apply('r5', '2026-12-04|done', '2026-12-05|done',
  jsonb_build_array(pg_temp.sc('CVE-2022-91001', 0.1, 0.1, '2026-12-01'))), 'ok', 'N5 a batch with an older score date is accepted');
select is((select epss::text || ' ' || epss_date::text from public.cve_signals where cve_id = 'CVE-2022-91001'), '0.50000 2026-12-04',
  'N6 the stored newer score and date are kept');
select is(pg_temp.res('a') ->> 'changed', '0', 'N7 and nothing is counted as changed');

-- K5: the three writers upsert. A BEFORE INSERT trigger stands in for a concurrent writer that
-- inserts the same new cve_signals row between the writer's existence check and its insert.
create function public.u16_race() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if coalesce(pg_catalog.current_setting('u16.racing', true), '') = '1' then
    return new; -- the nested insert below
  end if;
  perform pg_catalog.set_config('u16.racing', '1', true);
  if new.cve_id in ('CVE-2026-91250', 'CVE-2026-91252') then
    insert into public.cve_signals (cve_id, epss, epss_percentile, epss_date) values (new.cve_id, 0.42, 0.7, '2026-12-01');
  elsif new.cve_id = 'CVE-2026-91251' then
    insert into public.cve_signals (cve_id, kev_added, kev_due, kev_ransomware) values (new.cve_id, '2026-11-01', '2026-11-22', true);
  end if;
  perform pg_catalog.set_config('u16.racing', '', true);
  return new;
end;
$$;
create trigger u16_race before insert on public.cve_signals for each row execute function public.u16_race();
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select 'CVE-2026-' || n, 'since_2024', pg_temp.raw('CVE-2026-' || n), repeat('e', 64)
  from unnest(array['91250', '91251', '91252']) n;

update public.ingest_state set locked_until = null where source in ('kev', 'epss');
select is(pg_temp.start('kev', 'r4'), 'ok', 'R5a start');
select is(pg_temp.kev_apply('r4', (select cursor from public.ingest_state where source = 'kev'), 'w4|1|complete',
  jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-91250', 'date_added', '2026-12-02', 'due_date', '2026-12-23', 'ransomware', false)),
  '[]', '[]', '{"duration_ms": 5}', '["*"]'), 'ok', 'K5a ingest_kev_apply merges into a row a concurrent writer inserted first (no 23505)');
select results_eq($$ select kev_added::text, kev_ransomware, epss::text from public.cve_signals where cve_id = 'CVE-2026-91250' $$,
  $$ values ('2026-12-02', false, '0.42000') $$, 'K5b the KEV columns are written and the other writer''s epss is kept');
update public.ingest_state set locked_until = null where source in ('kev', 'epss');
select is(pg_temp.start('epss', 'r6'), 'ok', 'R5b start');
select is(pg_temp.epss_apply('r6', '2026-12-05|done', '2026-12-06|done',
  jsonb_build_array(pg_temp.sc('CVE-2026-91251', 0.3, 0.6, '2026-12-05'))), 'ok',
  'K5c ingest_epss_apply merges into a row a concurrent writer inserted first (no 23505)');
select results_eq($$ select epss::text, kev_added::text, kev_ransomware from public.cve_signals where cve_id = 'CVE-2026-91251' $$,
  $$ values ('0.30000', '2026-11-01', true) $$, 'K5d the epss columns are written and the other writer''s KEV columns are kept');
select lives_ok($$ update public.cve_records set raw = pg_temp.raw('CVE-2026-91252', pg_temp.opts('active', 'yes', 'total')) where cve_id = 'CVE-2026-91252' $$,
  'K5e ops.ssvc_refresh merges into a row a concurrent writer inserted first (no 23505)');
select results_eq($$ select ssvc_exploitation, epss::text from public.cve_signals where cve_id = 'CVE-2026-91252' $$,
  $$ values ('active', '0.42000') $$, 'K5f the SSVC columns are written and the other writer''s epss is kept');
drop trigger u16_race on public.cve_signals;
drop function public.u16_race();

-- A permanently transient id counts as tried after 7 days of failures (first seen over 7 days ago, still
-- failing now); the record_fetch_failed issue stays open. A younger one is only flaky.
insert into public.ingest_issues (kind, cve_id, raw_value, first_seen_at, last_seen_at) values
  ('record_fetch_failed', 'CVE-2022-91301', 'record fetch failed (transient)', now() - interval '10 days', now()),
  ('record_fetch_failed', 'CVE-2022-91302', 'record fetch failed (transient)', now() - interval '3 days', now());
select is(pg_temp.sr('h7', $q$select public.ingest_kev_held(array['CVE-2022-91301', 'CVE-2022-91302'])$q$), 'ok', 'T7a held answers for long and short transient failures');
select is((select e->>'tried' from jsonb_array_elements(pg_temp.res('h7')) e where e->>'cve_id' = 'CVE-2022-91301'), 'true',
  'T7b a transient failure seen for over 7 days counts as tried');
select is((select (e->>'tried' is distinct from 'true' and e ? 'flaky_at')::text from jsonb_array_elements(pg_temp.res('h7')) e where e->>'cve_id' = 'CVE-2022-91302'), 'true',
  'T7c a transient failure under 7 days old is flaky, not tried');
select is((select (resolved_at is null)::text from public.ingest_issues where cve_id = 'CVE-2022-91301'), 'true',
  'T7d and its record_fetch_failed issue stays open');

-- ========================================================== schedules

select is((select format('%s %s %s', active::text, schedule, command) from cron.job where jobname = 'ingest-kev'),
  'false 7 * * * * select ops.call_function(''ingest-kev'')',
  'S1 the ingest-kev schedule is registered disabled, hourly at minute 7 UTC (off the */15 minutes of ingest-cves; D-11), through ops.call_function');
select is((select format('%s %s %s', active::text, schedule, command) from cron.job where jobname = 'ingest-epss'),
  'false 0 14-17 * * * select ops.call_function(''ingest-epss'')',
  'S2 the ingest-epss schedule is registered disabled, hourly 14:00-17:00 UTC (FIRST posts the day''s file about 13:30 UTC), through ops.call_function');

select * from finish();
rollback;
