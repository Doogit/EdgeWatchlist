-- U7.4 monitoring columns of the ops-status snapshot (pgTAP, run by `supabase test db`). D-44, D-11 dated lines
-- 2026-12-16. Spec for 0027_ops_monitoring.sql, which adds to public.ops_status (ops-status 1.4):
--   oldest_unpublished_at         min(publish_log.ingested_at) of unstamped rows whose record is in scope and has a
--                                 CNA entry of a catalog vendor with no publish_vendor job held over 24 hours out,
--                                 and that has changed since its newest stamped row was logged (review r1)
--   index_last_at                 max(ops.publish_indexes.at)
--   <kind>_over_24h               open issues of that kind first seen over 24 hours ago (unparsed_version,
--                                 vendor_near_miss, invalid_record without the KEV not-pulled-in text,
--                                 invalid_signal, record_fetch_failed)
--   other_issues_over_24h         the same for any other kind (a kind added later is seen, not dropped)
-- Rolled back. Each section clears the rows it counts first, so data already in the database does not move a result.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(27);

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

-- Refreshes the snapshot and returns one of its columns as text.
create function pg_temp.col(c text) returns text
language plpgsql as $$
begin
  perform ops.refresh_status();
  return pg_temp.val(format('select %I::text from public.ops_status', c));
exception when others then
  return 'ERR ' || sqlstate || ' ' || sqlerrm;
end;
$$;

-- True when oldest_unpublished_at (after a refresh) equals the oldest ingested_at of p_cve's unstamped rows.
create function pg_temp.oldest_is(p_cve text) returns text
language plpgsql as $$
begin
  perform ops.refresh_status();
  return pg_temp.val(format($q$select (s.oldest_unpublished_at = (select min(l.ingested_at) from public.publish_log l
                                                                   where l.cve_id = %L and l.published_at is null))::text
                                 from public.ops_status s$q$, p_cve));
exception when others then
  return 'ERR ' || sqlstate || ' ' || sqlerrm;
end;
$$;

-- --------------------------------------------------------------- the columns

select is(
  pg_temp.val($q$select string_agg(column_name || ' ' || data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '-'), ', ' order by column_name)
                   from information_schema.columns
                  where table_schema = 'public' and table_name = 'ops_status'
                    and column_name in ('oldest_unpublished_at', 'index_last_at', 'unparsed_version_over_24h',
                                        'vendor_near_miss_over_24h', 'invalid_record_over_24h', 'invalid_signal_over_24h',
                                        'record_fetch_failed_over_24h', 'other_issues_over_24h')$q$),
  'index_last_at timestamp with time zone YES -, '
  'invalid_record_over_24h integer NO 0, invalid_signal_over_24h integer NO 0, '
  'oldest_unpublished_at timestamp with time zone YES -, '
  'other_issues_over_24h integer NO 0, record_fetch_failed_over_24h integer NO 0, '
  'unparsed_version_over_24h integer NO 0, vendor_near_miss_over_24h integer NO 0',
  'M-C1 0027 adds two nullable timestamps and six counts, not null default 0');

select is(
  pg_temp.attempt('anon', 'select oldest_unpublished_at, index_last_at, other_issues_over_24h from public.ops_status') || ' ' ||
  pg_temp.attempt('authenticated', 'select unparsed_version_over_24h from public.ops_status') || ' ' ||
  pg_temp.attempt('service_role', 'select oldest_unpublished_at, index_last_at, unparsed_version_over_24h, vendor_near_miss_over_24h, '
                                  'invalid_record_over_24h, invalid_signal_over_24h, record_fetch_failed_over_24h, '
                                  'other_issues_over_24h from public.ops_status'),
  '42501 42501 ok',
  'M-C2 the new columns are refused to anon and authenticated (42501) and readable by service_role (the ops-status read)');

-- ------------------------------------------------------ oldest_unpublished_at

delete from public.publish_log where published_at is null;

select is(pg_temp.col('oldest_unpublished_at'), '(null)', 'M-P1 with no unstamped change oldest_unpublished_at is null');

insert into public.vendors (slug, name) values ('u74a', 'U74 A'), ('u74b', 'U74 B');
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256) values
  ('CVE-2026-97401', 'since_2024', '{}'::jsonb, repeat('a', 64)),  -- CNA entry of u74a
  ('CVE-2026-97402', 'none',       '{}'::jsonb, repeat('a', 64)),  -- descoped, CNA entry of u74a
  ('CVE-2026-97403', 'kev',        '{}'::jsonb, repeat('a', 64)),  -- CNA entry of u74b only
  ('CVE-2026-97404', 'since_2024', '{}'::jsonb, repeat('a', 64)),  -- CNA entry of no catalog vendor
  ('CVE-2026-97405', 'since_2024', '{}'::jsonb, repeat('a', 64));  -- only an ADP entry of u74a
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
select x.cve_id, x.container, coalesce(x.slug, 'nobody'), 'u74p', v.id, '[]'::jsonb, 'u74', repeat('b', 64)
  from (values ('CVE-2026-97401', 'cna', 'u74a'), ('CVE-2026-97402', 'cna', 'u74a'), ('CVE-2026-97403', 'cna', 'u74b'),
               ('CVE-2026-97404', 'cna', null), ('CVE-2026-97405', 'CISA-ADP', 'u74a')) x (cve_id, container, slug)
  left join public.vendors v on v.slug = x.slug;

insert into public.publish_log (cve_id, upstream_at, ingested_at, published_at) values
  ('CVE-2026-97401', now() - interval '3 hours', now() - interval '3 hours', null),
  -- stamped long ago: not lag
  ('CVE-2026-97401', now() - interval '9 hours', now() - interval '9 hours', now() - interval '8 hours');

select is(pg_temp.oldest_is('CVE-2026-97401'), 'true',
  'M-P2 an unstamped change of an in-scope record with a CNA entry of a catalog vendor sets oldest_unpublished_at; a stamped row is not counted');

insert into public.publish_log (cve_id, upstream_at, ingested_at) values
  ('CVE-2026-97402', now() - interval '5 hours', now() - interval '5 hours'),
  ('CVE-2026-97404', now() - interval '6 hours', now() - interval '6 hours'),
  ('CVE-2026-97405', now() - interval '6 hours 30 minutes', now() - interval '6 hours 30 minutes'),
  ('CVE-2026-99999', now() - interval '7 hours', now() - interval '7 hours');  -- no stored record

select is(pg_temp.oldest_is('CVE-2026-97401'), 'true',
  'M-P3 older unstamped rows of a descoped record, a record with no catalog-vendor CNA entry, a record with only an ADP entry and an unstored record are not counted');

-- u74b's vendor publish is held a month out (as U3.12 holds Cisco): its records are deferred, queue-stale reports it.
insert into public.publish_log (cve_id, upstream_at, ingested_at) values
  ('CVE-2026-97403', now() - interval '4 hours', now() - interval '4 hours');
insert into public.jobs (kind, payload, dedup_key, run_after)
values ('publish_vendor', '{"vendor": "u74b"}', 'vendor:u74b', now() + interval '30 days');

select is(pg_temp.oldest_is('CVE-2026-97401'), 'true',
  'M-P4 a change whose only catalog vendor has a pending publish_vendor job held 30 days out is not counted');

update public.jobs set run_after = now() + interval '1 hour' where dedup_key = 'vendor:u74b' and status = 'pending';

select is(pg_temp.oldest_is('CVE-2026-97403'), 'true',
  'M-P5 a pending publish_vendor job only 1 hour out (a retry backoff) does not exclude the change');

update public.jobs set run_after = now() + interval '30 days', status = 'done' where dedup_key = 'vendor:u74b' and status = 'pending';

select is(pg_temp.oldest_is('CVE-2026-97403'), 'true',
  'M-P6 a held job that is not pending (done) does not exclude the change');

-- A record with entries of two vendors, one held: still in u74a's file, so it counts.
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
select 'CVE-2026-97403', 'cna', 'u74a', 'u74p', v.id, '[]'::jsonb, 'u74', repeat('b', 64) from public.vendors v where v.slug = 'u74a';
insert into public.jobs (kind, payload, dedup_key, run_after)
values ('publish_vendor', '{"vendor": "u74b"}', 'vendor:u74b', now() + interval '30 days');

select is(pg_temp.oldest_is('CVE-2026-97403'), 'true',
  'M-P7 a change with a CNA entry of a held vendor and of a vendor that is not held is counted');

-- Review r1 (DB-S2): ingest logs a change whose fetched record is unchanged (0007 v_same) and queues no publish
-- job, so that row stays unstamped. The record has not changed since a row of it that a vendor publish stamped was
-- logged, so the vendor file already holds its content: not lag. Ingest logs the change of a written record in the
-- same transaction as last_changed_at, so that row's ingested_at equals it.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256, last_changed_at) values
  ('CVE-2026-97406', 'since_2024', '{}'::jsonb, repeat('a', 64), now() - interval '10 hours');
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
select 'CVE-2026-97406', 'cna', 'u74a', 'u74p', v.id, '[]'::jsonb, 'u74', repeat('b', 64) from public.vendors v where v.slug = 'u74a';
insert into public.publish_log (cve_id, upstream_at, ingested_at, published_at) values
  ('CVE-2026-97406', now() - interval '10 hours', now() - interval '10 hours', now() - interval '9 hours 50 minutes'),
  ('CVE-2026-97406', now() - interval '6 hours', now() - interval '6 hours', null);

select is(pg_temp.oldest_is('CVE-2026-97403'), 'true',
  'M-P8 an unstamped row of a record unchanged since a stamped row of it was logged is not counted');

-- The record changed 7 hours ago, after that stamped row was logged (its stamp, 5 hours ago, is later still: a
-- publish that read the record before the change and uploaded after it). The file may not hold the change: counted.
update public.cve_records set last_changed_at = now() - interval '7 hours' where cve_id = 'CVE-2026-97406';
update public.publish_log set published_at = now() - interval '5 hours'
 where cve_id = 'CVE-2026-97406' and published_at is not null;

select is(pg_temp.oldest_is('CVE-2026-97406'), 'true',
  'M-P9 an unstamped row of a record that changed after its stamped row was logged is counted, even when the stamp is later than the change');

-- Review r1 (DB-N4): only a publish_vendor job for the record's own vendor holds it.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256) values
  ('CVE-2026-97407', 'since_2024', '{}'::jsonb, repeat('a', 64));
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
select 'CVE-2026-97407', 'cna', 'u74a', 'u74p', v.id, '[]'::jsonb, 'u74', repeat('b', 64) from public.vendors v where v.slug = 'u74a';
insert into public.publish_log (cve_id, upstream_at, ingested_at) values
  ('CVE-2026-97407', now() - interval '8 hours', now() - interval '8 hours');
insert into public.jobs (kind, payload, dedup_key, run_after) values
  ('publish_safe_versions', '{"vendor": "u74a"}', 'u74-safe-versions-held', now() + interval '30 days'),
  ('publish_vendor', '{"vendor": "u74z"}', 'vendor:u74z', now() + interval '30 days');

select is(pg_temp.oldest_is('CVE-2026-97407'), 'true',
  'M-P10 a held job of another kind naming the vendor, and a held publish_vendor job for another slug, leave the change counted');

-- --------------------------------------------------------------- index_last_at

delete from ops.publish_indexes;

select is(pg_temp.col('index_last_at'), '(null)', 'M-I1 with no index recorded index_last_at is null');

insert into ops.publish_indexes (seq, at, paths) values
  (9740001, now() - interval '3 hours', '{}'),
  (9740002, now() - interval '1 hour', '{}'),
  (9740000, now() - interval '30 minutes', '{}');

select is(
  pg_temp.col('index_last_at') = (now() - interval '30 minutes')::text,
  true,
  'M-I2 index_last_at is the newest ops.publish_indexes.at (by time, not by seq)');

-- ----------------------------------------------------------- issue counts

delete from public.ingest_issues;
-- A kind that 0027 does not know: the check constraint allows none today, so the test drops it (rolled back) to
-- stand for a kind added by a later migration.
alter table public.ingest_issues drop constraint ingest_issues_kind_check;

insert into public.ingest_issues (kind, cve_id, vendor_raw, product_raw, raw_value, first_seen_at, resolved_at)
select k.kind, k.cve_id, '', '', k.raw, now() - k.age, k.resolved
  from (values
    -- one open issue of each kind first seen 25 hours ago: counted
    ('unparsed_version',    'CVE-2026-97501', 'v1',  interval '25 hours', null::timestamptz),
    ('vendor_near_miss',    'CVE-2026-97502', 'n1',  interval '25 hours', null),
    ('invalid_record',      'CVE-2026-97503', 'record fetch returned HTTP 404', interval '25 hours', null),
    ('invalid_signal',      'CVE-2026-97504', 's1',  interval '25 hours', null),
    ('record_fetch_failed', 'CVE-2026-97505', 'f1',  interval '25 hours', null),
    ('u74_new_kind',        'CVE-2026-97506', 'x1',  interval '25 hours', null),
    -- 23 hours old: not counted
    ('unparsed_version',    'CVE-2026-97511', 'v2',  interval '23 hours', null),
    ('vendor_near_miss',    'CVE-2026-97512', 'n2',  interval '23 hours', null),
    ('invalid_record',      'CVE-2026-97513', 'r2',  interval '23 hours', null),
    ('invalid_signal',      'CVE-2026-97514', 's2',  interval '23 hours', null),
    ('record_fetch_failed', 'CVE-2026-97515', 'f2',  interval '23 hours', null),
    ('u74_new_kind',        'CVE-2026-97516', 'x2',  interval '23 hours', null),
    -- resolved: not counted
    ('unparsed_version',    'CVE-2026-97521', 'v3',  interval '48 hours', now()),
    ('vendor_near_miss',    'CVE-2026-97522', 'n3',  interval '48 hours', now()),
    ('invalid_record',      'CVE-2026-97523', 'r3',  interval '48 hours', now()),
    ('invalid_signal',      'CVE-2026-97524', 's3',  interval '48 hours', now()),
    ('record_fetch_failed', 'CVE-2026-97525', 'f3',  interval '48 hours', now()),
    ('u74_new_kind',        'CVE-2026-97526', 'x3',  interval '48 hours', now()),
    -- the KEV not-pulled-in text: kev-not-pulled-in reports it, so invalid_record_over_24h does not
    ('invalid_record',      'CVE-2026-97531', 'record names no catalog vendor in its CNA data; not pulled in', interval '25 hours', null),
    -- unmapped_product has its own column: not in other_issues_over_24h
    ('unmapped_product',    'CVE-2026-97532', '',    interval '25 hours', null)
  ) k (kind, cve_id, raw, age, resolved);

select is(pg_temp.col('unparsed_version_over_24h'), '1',
  'M-Q1 unparsed_version_over_24h counts the open issue first seen 25 hours ago, not the 23-hour-old or resolved one');
select is(pg_temp.col('vendor_near_miss_over_24h'), '1', 'M-Q2 vendor_near_miss_over_24h, the same');
select is(pg_temp.col('invalid_record_over_24h'), '1',
  'M-Q3 invalid_record_over_24h, the same, and the KEV not-pulled-in issue is not counted');
select is(pg_temp.col('invalid_signal_over_24h'), '1', 'M-Q4 invalid_signal_over_24h, the same');
select is(pg_temp.col('record_fetch_failed_over_24h'), '1', 'M-Q5 record_fetch_failed_over_24h, the same');
select is(pg_temp.col('other_issues_over_24h'), '1',
  'M-Q6 other_issues_over_24h counts an open issue of a kind 0027 does not name, not unmapped_product, not the young or resolved one');
select is(pg_temp.col('unmapped_over_24h'), '1', 'M-Q7 unmapped_over_24h is unchanged by 0027');
select is(pg_temp.col('kev_not_pulled_in_over_24h'), '{CVE-2026-97531}', 'M-Q8 kev_not_pulled_in_over_24h is unchanged by 0027');

update public.ingest_issues set resolved_at = now() where cve_id in ('CVE-2026-97501', 'CVE-2026-97506');

select is(pg_temp.col('unparsed_version_over_24h') || ' ' || pg_temp.col('other_issues_over_24h'), '0 0',
  'M-Q9 a refresh after the issues are resolved counts 0, not null');

-- -------------------------------------------------------------- unchanged

select is(pg_temp.state('select ops.refresh_status()') || ' ' || pg_temp.val('select count(*)::text from public.ops_status'), 'ok 1',
  'M-U1 the refresh still runs and keeps one row');

select is(
  pg_temp.val($q$select string_agg(r || ' ' || has_function_privilege(r, 'ops.refresh_status()', 'execute'), ', ' order by r)
                   from (values ('anon'), ('authenticated'), ('service_role')) r (r)$q$),
  'anon false, authenticated false, service_role false',
  'M-U2 0027 keeps ops.refresh_status() closed to anon, authenticated and service_role');

select is(
  pg_temp.val($q$select (prosecdef and proconfig @> array['search_path=""'])::text
                   from pg_proc where oid = 'ops.refresh_status()'::regprocedure$q$),
  'true',
  'M-U3 ops.refresh_status() stays security definer with an empty search_path');

-- Review r1 (DB-S1): a refresh_status() rebuilt from an older text loses a kind that a later migration allowed and
-- handled. Every kind jobs_kind_check allows is named in refresh_status() (its handled-kind lists).
select is(
  pg_temp.val($q$select (count(*) > 0)::text || ' missing:' || coalesce(string_agg(' ' || k.kind, '' order by k.kind)
                          filter (where pg_catalog.strpos(pg_get_functiondef('ops.refresh_status()'::regprocedure),
                                                          quote_literal(k.kind)) = 0), '')
                   from (select distinct m[1] as kind
                           from pg_constraint c,
                                regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_]+)''', 'g') m
                          where c.conrelid = 'public.jobs'::regclass and c.conname = 'jobs_kind_check') k$q$),
  'true missing:',
  'M-U4 every job kind jobs_kind_check allows is named in ops.refresh_status()');

select * from finish();
rollback;
