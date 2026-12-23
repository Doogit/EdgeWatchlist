-- Override reach, drift and no-effect issue (pgTAP, run by `supabase test db`). Migration 0032 is the
-- thing under test (D-47 and rule 6, 2026-12-21): ops.override_drift_requeue(), which every seed and
-- every 15-minute alias sweep runs.
--   * A published, in-scope record is also marked and queued when its override-only entries are not the
--     ones a re-parse would build: a listed product with no CNA entry although the record has a real CNA
--     entry of the row's vendor, an override-only entry beside a real entry on the same product, or an
--     override-only entry with no real entry of the row's vendor left.
--   * A record with a stale-marked CNA entry (its job is pending, or ended failed) is left alone, and so
--     is one a re-parse cannot change, so nothing is queued again on each sweep.
--   * One open ingest_issues row of kind override_no_effect per override row with no effect: no
--     published in-scope record, or no CNA entry of the row's vendor. Resolved when the row takes effect
--     or is removed; never published or resolved as an unmapped product; counted by ops_status.
--   * Nothing new for anon or authenticated (rule 4).
-- Own vendors i32v and i32w, CVE ids CVE-2026-980xx. One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(41);

-- ------------------------------------------------------------------ helpers

create function pg_temp.attempt(r text, q text) returns text
language plpgsql as $$
declare st text := 'ok';
begin
  execute format('set local role %I', r);
  begin
    execute q;
  exception when others then
    st := sqlstate;
  end;
  execute 'reset role';
  return st;
end;
$$;
create function pg_temp.vid(slug text) returns bigint language sql as $$ select id from public.vendors where vendors.slug = vid.slug $$;
create function pg_temp.pid(slug text) returns bigint language sql as $$ select id from public.products where products.slug = pid.slug $$;
create function pg_temp.cve(n int) returns text language sql as $$ select 'CVE-2026-' || (98000 + n) $$;

create function pg_temp.rec(n int, scope text default 'since_2024') returns void
language sql as $$
  insert into public.cve_records (cve_id, in_scope, raw, raw_sha256) values (pg_temp.cve(n), scope, '{}'::jsonb, repeat('a', 64))
$$;
create function pg_temp.ovr(n int, slugs text[]) returns void
language sql as $$
  insert into public.unverified_overrides (cve_id, vendor_id, product_ids, reason, evidence, reviewed)
  select pg_temp.cve(n), pg_temp.vid('i32v'), array_agg(pg_temp.pid(s.slug) order by s.i), 'r', 'e', '2026-12-21'
    from unnest(slugs) with ordinality s (slug, i)
$$;
-- A CNA entry as a parse stores it: the alias trigger maps product_raw; ruled adds the override rule.
create function pg_temp.real(n int, product_raw text, ruled boolean default false, vendor text default 'i32v', vendor_raw text default 'I32')
returns void
language sql as $$
  insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
  values (pg_temp.cve(n), 'cna', vendor_raw, product_raw, pg_temp.vid(vendor),
          '[{"kind": "unspecified"}]'::jsonb || case when ruled
            then '[{"kind": "unparsed", "status": "unknown", "parser": "u2-16:override", "raw": {}}]'::jsonb else '[]'::jsonb end,
          '12', repeat('b', 64))
$$;
-- The override-only entry a parse builds for a listed product.
create function pg_temp.reach(n int, product text) returns void
language sql as $$
  insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id, rules, normalizer_version, entry_sha256)
  values (pg_temp.cve(n), 'cna', '', '', pg_temp.vid('i32v'), pg_temp.pid(product),
          '[{"kind": "unparsed", "status": "unknown", "parser": "u2-16:override", "raw": {}}]'::jsonb, '12', repeat('c', 64))
$$;
-- The record's entries as a finished job would leave them: none stale, no job.
create function pg_temp.reparsed(n int) returns void
language sql as $$
  update public.affected_entries set normalizer_version = '12' where cve_id = pg_temp.cve(n);
  delete from public.jobs where dedup_key = 'renormalize_cve:' || pg_temp.cve(n);
$$;
create function pg_temp.sweep() returns void language sql as $$ select ops.override_drift_requeue() $$;

-- Entry versions of a CVE and the statuses of its renormalize_cve jobs ('-' for none).
create function pg_temp.mq(n int) returns text
language sql as $$
  select coalesce((select string_agg(distinct normalizer_version, ',') from public.affected_entries where cve_id = pg_temp.cve(n)), '(none)')
      || ' ' || coalesce((select string_agg(status, ',' order by id) from public.jobs where dedup_key = 'renormalize_cve:' || pg_temp.cve(n)), '-')
$$;
-- Where the CVE's entries are stored: any update moves them.
create function pg_temp.at(n int) returns text
language sql as $$ select string_agg(ctid::text, ' ' order by id) from public.affected_entries where cve_id = pg_temp.cve(n) $$;
-- The CVE's open override_no_effect issues, as "vendor|product|raw_value".
create function pg_temp.open(n int) returns text
language sql as $$
  select coalesce(string_agg(vendor_raw || '|' || product_raw || '|' || raw_value, ' ; ' order by id), '(none)')
    from public.ingest_issues where kind = 'override_no_effect' and cve_id = pg_temp.cve(n) and resolved_at is null
$$;
create function pg_temp.total(n int) returns int
language sql as $$ select count(*)::int from public.ingest_issues where kind = 'override_no_effect' and cve_id = pg_temp.cve(n) $$;

-- ------------------------------------------------------------------ fixtures

insert into public.vendors (slug, name) values ('i32v', 'I32 Vendor'), ('i32w', 'I32 Other');
insert into public.products (vendor_id, slug, name) values
  (pg_temp.vid('i32v'), 'i32p1', 'I32 P1'), (pg_temp.vid('i32v'), 'i32p2', 'I32 P2'),
  (pg_temp.vid('i32v'), 'i32p3', 'I32 P3'), (pg_temp.vid('i32w'), 'i32q1', 'I32 Q1');
insert into public.product_aliases (vendor_id, product_id, source, vendor_string, product_string) values
  (pg_temp.vid('i32v'), pg_temp.pid('i32p1'), 'cna', 'I32', 'I32 P1'),
  (pg_temp.vid('i32v'), pg_temp.pid('i32p2'), 'cna', 'I32', 'I32 P2'),
  (pg_temp.vid('i32v'), pg_temp.pid('i32p2'), 'cna', 'I32', 'I32 Moved'),
  (pg_temp.vid('i32w'), pg_temp.pid('i32q1'), 'cna', 'I32W', 'I32 Q1');

-- ------------------------------------- the issue step does not wait for drift

-- 98003: a row for a CVE that was never stored, and nothing to requeue anywhere.
select pg_temp.ovr(3, '{i32p1,i32p2}');
select pg_temp.sweep();
select is(pg_temp.open(3), 'i32v||unverified override has no effect: no in-scope record: i32p1, i32p2',
  'I1 a row for a CVE never stored opens its issue in a run that finds no drift');
select is((select count(*)::int from pg_locks where locktype = 'advisory' and pid = pg_backend_pid()), 0,
  'I2 a run that finds no drift still takes no advisory lock');

-- 98004: out of scope. 98005: withdrawn. Both hold a real entry of the vendor, and i32p2 has none.
select pg_temp.rec(4, 'none'), pg_temp.ovr(4, '{i32p2}'), pg_temp.real(4, 'I32 P1');
select pg_temp.rec(5), pg_temp.ovr(5, '{i32p2}'), pg_temp.real(5, 'I32 P1');
update public.cve_records set state = 'withdrawn', withdrawn_at = now() where cve_id = pg_temp.cve(5);
select pg_temp.sweep();
select is((select count(*)::int from pg_locks where locktype = 'advisory' and pid = pg_backend_pid()), 0,
  'I17 an out-of-scope or withdrawn record is not drift, so it takes no advisory lock either');

-- ------------------------------------------------------------- what is requeued

-- 98001: lists i32p2, which has no entry; the record has a real entry of the vendor.
select pg_temp.rec(1), pg_temp.ovr(1, '{i32p2}'), pg_temp.real(1, 'I32 P1');
-- 98002: only another vendor's entry, whose vendor string is the row's vendor slug.
select pg_temp.rec(2), pg_temp.ovr(2, '{i32p1}'), pg_temp.real(2, 'I32 Q1', false, 'i32w', 'I32V');
-- 98006: healthy, one listed product on its real entry and one override-only.
select pg_temp.rec(6), pg_temp.ovr(6, '{i32p1,i32p2}'), pg_temp.real(6, 'I32 P1', true), pg_temp.reach(6, 'i32p2');
-- 98007: an override-only entry beside a real entry of the same product (an alias mapped it later).
select pg_temp.rec(7), pg_temp.ovr(7, '{i32p2}'), pg_temp.real(7, 'I32 P2', true), pg_temp.reach(7, 'i32p2');
-- 98008: an override-only entry with no real entry of the row's vendor left.
select pg_temp.rec(8), pg_temp.ovr(8, '{i32p2}'), pg_temp.real(8, 'I32 Q1', false, 'i32w'), pg_temp.reach(8, 'i32p2');
-- 98009: healthy until its alias moves to a product the row does not list.
select pg_temp.rec(9), pg_temp.ovr(9, '{i32p2}'), pg_temp.real(9, 'I32 Moved', true);
-- 98010: one of two listed products has its entry; the other has none.
select pg_temp.rec(10), pg_temp.ovr(10, '{i32p1,i32p2}'), pg_temp.real(10, 'I32 P1', true);
-- 98011: a real entry with no vendor or product string (own-filer gate) is not an override-only entry.
select pg_temp.rec(11), pg_temp.ovr(11, '{i32p2}'), pg_temp.real(11, '', false, 'i32v', '');
-- 98012: one stale entry beside a current one: its queued re-parse is left to run.
select pg_temp.rec(12), pg_temp.ovr(12, '{i32p2}'), pg_temp.real(12, 'I32 P1'), pg_temp.real(12, 'I32 P3');
update public.affected_entries set normalizer_version = 'kev_attribution' where cve_id = pg_temp.cve(12) and product_raw = 'I32 P3';

create temp table t_at as select n, pg_temp.at(n) as at from generate_series(1, 12) n;
select pg_temp.sweep();
select is(pg_temp.mq(1), 'unverified_override pending', 'R1 a listed product with no CNA entry marks and queues the record');
select is(pg_temp.mq(10), 'unverified_override pending', 'R2 so does one missing entry of two listed products');
select is(pg_temp.mq(11), 'unverified_override pending', 'R3 a real entry with no vendor or product string counts as the vendor''s entry');
select is(pg_temp.mq(7), 'unverified_override pending', 'R4 an override-only entry beside a real entry of its product marks and queues the record');
select is(pg_temp.mq(8), 'unverified_override pending', 'R5 so does one with no real entry of the row''s vendor left');
select is(pg_temp.at(6) || ' ' || pg_temp.mq(6), (select at from t_at where n = 6) || ' 12 -', 'R6 a healthy record is not touched');
select is(pg_temp.mq(2), '12 -', 'R7 a record with no CNA entry of the row''s vendor is not queued (a re-parse builds nothing)');
select is(pg_temp.mq(4) || ' / ' || pg_temp.mq(5), '12 - / 12 -', 'R8 an out-of-scope or withdrawn record is not queued');
select is(pg_temp.at(12) || ' ' || pg_temp.mq(12), (select at from t_at where n = 12) || ' 12,kev_attribution -',
  'R9 a record with a stale-marked entry is left to its re-parse');
select is(pg_temp.mq(9), '12 -', 'R10 a listed product on a real entry with the rule is not queued');
select is((select count(*)::int from pg_locks where locktype = 'advisory' and pid = pg_backend_pid() and granted
            and mode = 'ExclusiveLock' and classid = 0 and objid = 24001), 1,
  'R17 a run that marks holds the attribution lock (24001) exclusively');
select is(pg_temp.open(8), 'i32v||unverified override has no effect: no CNA entry of the vendor: i32p2',
  'I18 a stored override-only entry does not count as the vendor''s CNA entry');

-- The re-parse of 98001 is pending, then ends failed: neither is marked or queued again.
update t_at set at = pg_temp.at(1) where n = 1;
select pg_temp.sweep();
select is(pg_temp.at(1) || ' ' || pg_temp.mq(1), (select at from t_at where n = 1) || ' unverified_override pending',
  'R11 a second run with the job pending neither marks nor queues again');
update public.jobs set status = 'failed' where dedup_key = 'renormalize_cve:' || pg_temp.cve(1);
select pg_temp.sweep();
select is(pg_temp.at(1) || ' ' || pg_temp.mq(1), (select at from t_at where n = 1) || ' unverified_override failed',
  'R12 a run after the job ended failed neither marks nor queues again');
-- The re-parse built the entry; 98008's removed its override-only entry.
select pg_temp.reparsed(1), pg_temp.reach(1, 'i32p2');
delete from public.affected_entries where cve_id = pg_temp.cve(8) and product_raw = '';
select pg_temp.reparsed(8);
select pg_temp.sweep();
select is(pg_temp.mq(1) || ' / ' || pg_temp.mq(8), '12 - / 12 -', 'R13 a record as its re-parse leaves it is not queued again');

update public.product_aliases set product_id = pg_temp.pid('i32p3') where vendor_id = pg_temp.vid('i32v') and product_string = 'I32 Moved';
select is((select product_id from public.affected_entries where cve_id = pg_temp.cve(9)), pg_temp.pid('i32p3'),
  'R14 the alias edit moved 98009''s entry off the listed product');
select ok(ops.alias_reconcile() is not null, 'R15 the alias sweep runs');
select is(pg_temp.mq(9), 'unverified_override pending', 'R16 the sweep marks and queues a record whose alias moved off the listed product');

-- --------------------------------------------------------- the no-effect issue

select is(pg_temp.open(2), 'i32v||unverified override has no effect: no CNA entry of the vendor: i32p1',
  'I3 a record with no CNA entry of the row''s vendor opens its issue');
select is(pg_temp.open(4), 'i32v||unverified override has no effect: no in-scope record: i32p2', 'I4 an out-of-scope record opens its issue');
select is(pg_temp.open(5), 'i32v||unverified override has no effect: no in-scope record: i32p2', 'I5 a withdrawn record opens its issue');
select is(pg_temp.open(8), 'i32v||unverified override has no effect: no CNA entry of the vendor: i32p2',
  'I6 a record left with another vendor''s entries opens its issue');
select is(pg_temp.open(1) || pg_temp.open(6) || pg_temp.open(9) || pg_temp.open(11), '(none)(none)(none)(none)',
  'I7 a row whose record has a CNA entry of its vendor opens none');
select is(pg_temp.total(2) || ' ' || pg_temp.total(3) || ' ' || pg_temp.total(4) || ' ' || pg_temp.total(5), '1 1 1 1',
  'I8 repeated runs keep one issue per row');

-- Not an unmapped product: the sweep above left them open, and no vendor file lists them.
select is((select count(*)::int from ops.publish_unmapped(pg_temp.vid('i32w')) u where u.cve_id = pg_temp.cve(2)), 0,
  'I9 the issue is not published as an unmapped product, even when an entry has the same vendor string');
select ops.refresh_status();
create temp table t_other as select other_issues_over_24h as n from public.ops_status;
update public.ingest_issues set first_seen_at = now() - interval '25 hours' where kind = 'override_no_effect' and cve_id = pg_temp.cve(2);
select ops.refresh_status();
select is((select other_issues_over_24h from public.ops_status) - (select n from t_other), 1,
  'I10 ops_status counts an issue older than 24 hours in other_issues_over_24h');
select pg_temp.sweep();
select is((select first_seen_at from public.ingest_issues where kind = 'override_no_effect' and cve_id = pg_temp.cve(2)),
  now() - interval '25 hours', 'I11 a later run does not restart an open issue''s age');

-- 98002 and 98003 take effect: a CNA entry of the vendor on the listed product.
select pg_temp.real(2, 'I32 P1', true);
select pg_temp.rec(3), pg_temp.real(3, 'I32 P1', true), pg_temp.reach(3, 'i32p2');
-- 98004 comes into scope, but with another vendor's entry only: the reason changes.
delete from public.affected_entries where cve_id = pg_temp.cve(4);
update public.cve_records set in_scope = 'since_2024' where cve_id = pg_temp.cve(4);
select pg_temp.real(4, 'I32 Q1', false, 'i32w');
-- 98005's row is removed.
delete from public.unverified_overrides where cve_id = pg_temp.cve(5);
select pg_temp.sweep();
select is(pg_temp.open(2) || pg_temp.open(3), '(none)(none)', 'I12 the issue is resolved once the row takes effect');
select is(pg_temp.open(4), 'i32v||unverified override has no effect: no CNA entry of the vendor: i32p2',
  'I13 when the reason changes, only the issue with the new reason is open');
select is(pg_temp.open(5), '(none)', 'I14 the issue is resolved once the row is removed');

select pg_temp.ovr(5, '{i32p2}');
update public.ingest_issues set first_seen_at = now() - interval '9 days', last_seen_at = now() - interval '9 days', alerted_at = now()
 where kind = 'override_no_effect' and cve_id = pg_temp.cve(5);
select pg_temp.sweep();
select is(pg_temp.open(5) || ' ' || pg_temp.total(5), 'i32v||unverified override has no effect: no in-scope record: i32p2 1',
  'I15 a row that comes back opens the same issue again');
select is((select (first_seen_at = now() and last_seen_at = now() and alerted_at is null)::text from public.ingest_issues
            where kind = 'override_no_effect' and cve_id = pg_temp.cve(5)), 'true', 'I16 and its age starts again');

-- The product and 98005's row move to the other vendor's file: the issue text stays the same, only the vendor differs.
update public.products set vendor_id = pg_temp.vid('i32w') where slug = 'i32p2';
update public.unverified_overrides set vendor_id = pg_temp.vid('i32w') where cve_id = pg_temp.cve(5);
select pg_temp.sweep();
select is(pg_temp.open(5), 'i32w||unverified override has no effect: no in-scope record: i32p2',
  'I19 when the row moves to another vendor, the old vendor''s issue is resolved');

-- ------------------------------------------------------- deny by default (rule 4)

select throws_ok($$ insert into public.ingest_issues (kind, cve_id) values ('i32_unknown', 'CVE-2026-98099') $$, '23514', null,
  'D1 ingest_issues still refuses an unknown kind');
select is_empty($$
  select r.r || ' ' || p.proname
    from pg_proc p
   cross join (values ('anon'), ('authenticated'), ('service_role')) r (r)
   where p.pronamespace = 'ops'::regnamespace and p.proname in ('override_drift_requeue', 'entry_override_only')
     and has_function_privilege(r.r, p.oid, 'execute')
$$, 'D2 no API role can execute the drift check or its helper');
select is(pg_temp.attempt('anon', 'select ops.override_drift_requeue()') || ' ' || pg_temp.attempt('authenticated', 'select ops.override_drift_requeue()'),
  '42501 42501', 'D3 anon and authenticated calling the drift check fail with 42501');
select is(pg_temp.attempt('anon', 'select 1 from public.ingest_issues') || ' ' || pg_temp.attempt('authenticated', 'select 1 from public.ingest_issues'),
  '42501 42501', 'D4 anon and authenticated still cannot read ingest_issues');
select ok((select prosecdef and proconfig = array['search_path=""'] from pg_proc where oid = to_regprocedure('ops.override_drift_requeue(bigint)')),
  'D5 the drift check is security definer with an empty search_path');

select * from finish();
rollback;
