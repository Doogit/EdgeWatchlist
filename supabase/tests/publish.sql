-- U3.5 publish jobs (pgTAP, run by `supabase test db`). Checks migration 0019, written after it (the
-- handlers' expected behaviour is pinned in supabase/functions/worker/publish_test.ts).
--   B1 jobs.kind accepts publish_catalog, still refuses an unknown kind.
--   B2 claim_jobs with the worker's p_kinds (renormalize_cve and every publish kind) releases held publish
--      jobs: each is claimed once, none is claimed again while its lease holds.
--   B3 the 14 publish RPCs are SECURITY DEFINER with an empty search_path, executable by service_role only.
--   B4 the ops publisher tables: RLS on, no policy, no privilege for anon, authenticated or service_role.
--   B5 publish_next_seq only increases.
--   B6 publish_queue refuses a non-publish kind and a blank key, and keeps one pending row per key.
--   B7 publish_stamp stamps only the unstamped publish_log rows it names by id (review r1: never a change ingested
--      after the vendor source was read).
--   B8 publish_indexes: live is the highest seq; since unions the paths of indexes at or after the cutoff.
--   B9 publish_vendor_source: null for an unknown vendor; a withdrawn record stays (D-47).
--   B10 publish_file_set refuses a path outside the CLI allowlist.
--   B11 the publish-index and collect-old-files schedules exist, disabled, and only queue their job.
--   B12 publish_catalog_source: retired products left out; version_hint only when set; aliases and out-of-scope.
--   B13 publish_signals_source: only CVEs some vendor file holds (in scope, a CNA entry with a vendor id).
--   B14 publish_safe_versions_source: the product's CNA entries per in-scope CVE, the vendor's open unmapped
--       count (withdrawn records left out), as_of from the records; null for an unknown product.
--   B15 publish_safe_versions_save and _rows: a retired product's rows are not published; bad input refused.
--   B16 publish_ingest_status: refuses before any cvelist ingest; lag from the newest successful live run.
--   B17 publish_vendor_source: records with a CNA entry of the vendor, in scope; products with a retired flag;
--       raw cut to the CNA and CISA-ADP metrics; open unmapped issues of published records; the unstamped
--       publish_log ids of its records (review r1).
--   B18 publish_file_set is a compare-and-set on the sha the job read: a file made current since is not replaced
--       (40001, the job retries), the same bytes count as written (review r3).
-- Rolled back. Calls go through pg_temp helpers, so a failing call fails one test, not the file.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(118);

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
  -- U3.12 (0025): publish_vendor_source and publish_file_set take the part arguments; the old forms are dropped.
  ('public.publish_vendor_source(text,integer,integer)'), ('public.publish_signals_source()'), ('public.publish_catalog_source()'),
  ('public.publish_safe_versions_source(text)'), ('public.publish_safe_versions_save(text,jsonb)'),
  ('public.publish_safe_versions_rows()'), ('public.publish_files()'),
  ('public.publish_file_set(text,text,text,text,integer,text,integer)'), ('public.publish_next_seq()'),
  ('public.publish_index_record(bigint,timestamp with time zone,text[])'), ('public.publish_indexes(timestamp with time zone)'),
  ('public.publish_ingest_status()'), ('public.publish_stamp(bigint[],timestamp with time zone)'),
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
  ('CVE-2099-0701', '2026-12-03T00:00:00Z', now(), null),
  ('CVE-2099-0702', '2026-12-01T00:00:00Z', now(), null);
-- Names the 0701 rows before 12-03 (as a vendor source read them); the 12-03 row came later.
select is(pg_temp.val($q$select public.publish_stamp(
            array(select id from public.publish_log where cve_id = 'CVE-2099-0701' and upstream_at < '2026-12-03T00:00:00Z'),
            '2026-12-11T00:00:00Z')::text$q$), '1',
  'B7 publish_stamp returns the one unstamped row among the ids it names');
select is((select string_agg(cve_id || '@' || coalesce(to_char(published_at at time zone 'UTC', 'MM-DD"T"HH24'), 'null'), ',' order by cve_id, upstream_at)
             from public.publish_log where cve_id like 'CVE-2099-07%'),
  'CVE-2099-0701@12-11T00,CVE-2099-0701@12-02T01,CVE-2099-0701@null,CVE-2099-0702@null',
  'B7 an already stamped row, a row it was not given and another CVE''s row are unchanged');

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

select is(left(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/../x.json', repeat('a', 64), 1, null)::text$q$), 9),
  'ERR 23514', 'B10 a path outside the CLI allowlist is refused');
select is(left(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/catalog.0123456789abcdef.json', repeat('a', 64), 1, null)::text$q$), 9),
  'ERR 23514', 'B10 a path whose hash part is not the sha256''s first 16 characters is refused (review r5)');
select is(left(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/signals.aaaaaaaaaaaaaaaa.json', repeat('a', 64), 1, null)::text$q$), 9),
  'ERR 23514', 'B10 a path whose stem is not the kind is refused (review r5)');
select is(left(pg_temp.val($q$select public.publish_file_set('vendor', 'u35a', 'v1/vendors/u35b.aaaaaaaaaaaaaaaa.json', repeat('a', 64), 1, null)::text$q$), 9),
  'ERR 23514', 'B10 a vendor path that names another vendor is refused (review r5)');
select is(left(pg_temp.val($q$select public.publish_file_set('catalog', 'other', 'v1/catalog.aaaaaaaaaaaaaaaa.json', repeat('a', 64), 1, null)::text$q$), 9),
  'ERR 23514', 'B10 a single kind under another name is refused (review r5)');
select is(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/catalog.aaaaaaaaaaaaaaaa.json', repeat('a', 64), 1, null)::text$q$),
  '', 'B10 an allowlisted path that matches its kind, name and sha256 is stored');

-- ------------------------------------------------------------- B11 schedules

select is((select count(*)::int from cron.job where jobname in ('publish-index', 'collect-old-files') and not active), 2,
  'B11 the publish-index and collect-old-files schedules exist and are disabled (U3.7 enables them)');
select is((select command from cron.job where jobname = 'publish-index'),
  $c$select public.publish_queue('publish_index', '{}'::jsonb, 'index')$c$,
  'B11 publish-index only queues a publish_index job, keyed as the handlers queue it');
select is((select command from cron.job where jobname = 'collect-old-files'),
  $c$select public.publish_queue('collect_old_files', '{}'::jsonb, 'collect_old_files')$c$,
  'B11 collect-old-files only queues a collect_old_files job');

-- ------------------------------------------------------- fixtures for B12 to B17
-- Vendor u35a: p1 (with a version_hint), p2, and old (retired). CNA entries get their product from the alias
-- (affected_entries_resolve, 0011); a CNA entry with no alias opens an unmapped_product issue.
--   1001 in scope: CNA P1, plus a CISA-ADP entry naming p1 (not a CNA entry)
--   1002 in scope: CNA P1, CNA "Unknown thing" (open issue)
--   1003 descoped (in_scope none): CNA P1, CNA "Descoped thing" (open issue)
--   1004 withdrawn: CNA P1, CNA "Withdrawn thing" (open issue)
--   1005 in scope, ADP entries only
insert into public.vendors (slug, name) values ('u35a', 'U35 A');
insert into public.products (vendor_id, slug, name, version_hint, retired_at)
select v.id, x.slug, x.name, x.hint, x.retired
  from public.vendors v,
       (values ('u35a-p1', 'P1', 'Help > About', null::timestamptz),
               ('u35a-p2', 'P2', null, null),
               ('u35a-old', 'Old', null, now())) x (slug, name, hint, retired)
 where v.slug = 'u35a';
insert into public.product_aliases (vendor_id, product_id, out_of_scope_reason, source, vendor_string, product_string)
select v.id, p.id, null, 'cna', 'U35 A', p.name
  from public.vendors v join public.products p on p.vendor_id = v.id
 where v.slug = 'u35a' and p.slug in ('u35a-p1', 'u35a-p2');
insert into public.product_aliases (vendor_id, product_id, out_of_scope_reason, source, vendor_string, product_string)
select v.id, null, 'not edge', 'cna', 'U35 A', 'Webex' from public.vendors v where v.slug = 'u35a';

insert into public.cve_records (cve_id, in_scope, state, withdrawn_at, raw, raw_sha256, last_changed_at) values
  ('CVE-2099-1001', 'since_2024', 'published', null,
   '{"containers": {"cna": {"descriptions": [{"lang": "en", "value": "x"}], "metrics": [{"cvssV3_1": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}}]},
                    "adp": [{"providerMetadata": {"shortName": "CISA-ADP", "orgId": "o"}, "title": "t", "metrics": [{"cvssV3_1": {"baseScore": 5.0}}]},
                            {"providerMetadata": {"shortName": "Other-ADP"}, "metrics": [{"cvssV3_1": {"baseScore": 9.9}}]}]}}',
   repeat('1', 64), '2026-11-01T00:00:00Z'),
  ('CVE-2099-1002', 'since_2024', 'published', null, '{}', repeat('2', 64), '2026-11-05T00:00:00Z'),
  ('CVE-2099-1003', 'none', 'published', null, '{}', repeat('3', 64), '2026-11-09T00:00:00Z'),
  ('CVE-2099-1004', 'since_2024', 'withdrawn', '2026-11-07T00:00:00Z', '{}', repeat('4', 64), '2026-11-07T00:00:00Z'),
  ('CVE-2099-1005', 'since_2024', 'published', null, '{}', repeat('5', 64), '2026-11-08T00:00:00Z');
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id, rules, normalizer_version, entry_sha256)
select x.cve, x.container, 'U35 A', x.product, v.id,
       case when x.container = 'cna' then null else (select p.id from public.products p where p.slug = x.adp_product) end,
       '[]', '6', repeat('c', 64)
  from public.vendors v,
       (values ('CVE-2099-1001', 'cna', 'P1', null), ('CVE-2099-1001', 'CISA-ADP', 'P1', 'u35a-p1'),
               ('CVE-2099-1002', 'cna', 'P1', null), ('CVE-2099-1002', 'cna', 'Unknown thing', null),
               ('CVE-2099-1003', 'cna', 'P1', null), ('CVE-2099-1003', 'cna', 'Descoped thing', null),
               ('CVE-2099-1004', 'cna', 'P1', null), ('CVE-2099-1004', 'cna', 'Withdrawn thing', null),
               ('CVE-2099-1005', 'CISA-ADP', 'P2', 'u35a-p2')) x (cve, container, product, adp_product)
 where v.slug = 'u35a'
 order by x.cve, x.container desc, x.product;
-- A resolved issue, and an open one whose vendor string is no u35a entry of that record.
insert into public.ingest_issues (kind, cve_id, vendor_raw, product_raw, resolved_at) values
  ('unmapped_product', 'CVE-2099-1002', 'U35 A', 'Resolved thing', now()),
  ('unmapped_product', 'CVE-2099-1002', 'Someone Else', 'X', null);
insert into public.cve_signals (cve_id, epss, epss_percentile, epss_date) values
  ('CVE-2099-1001', 0.1, 0.5, '2026-12-10'), ('CVE-2099-1003', 0.2, 0.6, '2026-12-10'), ('CVE-2099-1005', 0.3, 0.7, '2026-12-10')
on conflict (cve_id) do nothing;
insert into public.publish_log (cve_id, upstream_at, ingested_at, published_at) values
  ('CVE-2099-1001', '2026-11-01T00:00:00Z', now(), '2026-11-01T00:30:00Z'),
  ('CVE-2099-1001', '2026-11-02T00:00:00Z', now(), null),
  ('CVE-2099-1002', '2026-11-03T00:00:00Z', now(), null),
  ('CVE-2099-1003', '2026-11-04T00:00:00Z', now(), null),
  ('CVE-2099-1999', '2026-11-05T00:00:00Z', now(), null);

create temp table t_u35a_cat as
select v from jsonb_array_elements(public.publish_catalog_source() -> 'vendors') v where v ->> 'slug' = 'u35a';

-- ------------------------------------------------------ B12 publish_catalog_source

select is((select string_agg(p ->> 'slug', ',' order by p ->> 'slug') from t_u35a_cat, jsonb_array_elements(v -> 'products') p),
  'u35a-p1,u35a-p2', 'B12 the catalog lists the vendor''s products that are not retired');
select is((select string_agg((p ->> 'slug') || ':' || coalesce(p ->> 'version_hint', '<no key>') || ':' || (p ? 'version_hint')::text, ','
                             order by p ->> 'slug')
             from t_u35a_cat, jsonb_array_elements(v -> 'products') p),
  'u35a-p1:Help > About:true,u35a-p2:<no key>:false', 'B12 version_hint only when the product has one');
select is((select p -> 'aliases' from t_u35a_cat, jsonb_array_elements(v -> 'products') p where p ->> 'slug' = 'u35a-p1'),
  '[{"source": "cna", "vendor": "U35 A", "product": "P1"}]'::jsonb, 'B12 a product carries its aliases');
select is((select v -> 'out_of_scope' from t_u35a_cat),
  '[{"source": "cna", "vendor": "U35 A", "product": "Webex", "reason": "not edge"}]'::jsonb,
  'B12 out-of-scope strings are listed with their reason');

-- ------------------------------------------------------ B13 publish_signals_source

select is((select string_agg(s ->> 'cve_id', ',' order by s ->> 'cve_id')
             from jsonb_array_elements(public.publish_signals_source()) s where s ->> 'cve_id' like 'CVE-2099-10%'),
  'CVE-2099-1001', 'B13 signals only for CVEs a vendor file holds: not descoped (1003), not ADP-only (1005)');

-- ------------------------------------------------ B14 publish_safe_versions_source

select is((select string_agg((c ->> 'cve_id') || ':' || (c ->> 'state') || ':' || (
                               select string_agg(e ->> 'container', '+' order by e ->> 'id') from jsonb_array_elements(c -> 'entries') e),
                             ',' order by c ->> 'cve_id')
             from jsonb_array_elements(public.publish_safe_versions_source('u35a-p1') -> 'cves') c),
  'CVE-2099-1001:published:cna,CVE-2099-1002:published:cna,CVE-2099-1004:withdrawn:cna',
  'B14 the product''s CNA entries per in-scope CVE (withdrawn kept for the handler to drop; ADP and descoped left out)');
select is(pg_temp.val($q$select public.publish_safe_versions_source('u35a-p1') ->> 'unmapped_count'$q$), '1',
  'B14 unmapped_count: open issues of in-scope published records only (not 1003 descoped, not 1004 withdrawn, not resolved)');
select is(pg_temp.val($q$select public.publish_safe_versions_source('u35a-p1') ->> 'as_of'$q$), '2026-11-07T00:00:00.000Z',
  'B14 as_of is the newest change to one of the product''s records');
select is((public.publish_safe_versions_source('u35a-p1') -> 'product'),
  '{"slug": "u35a-p1", "vendor": "u35a", "version_pattern": null}'::jsonb, 'B14 product slug, vendor slug and pattern');
select is(pg_temp.val($q$select public.publish_safe_versions_source('u35a-no-such')::text$q$), '(null)',
  'B14 an unknown product gives null (the handler fails the job)');

-- ---------------------------------------------- B15 publish_safe_versions_save and _rows

select public.publish_safe_versions_save('u35a-p1', '[{"product": "u35a-p1", "train": "1"}]');
select public.publish_safe_versions_save('u35a-old', '[{"product": "u35a-old", "train": "1"}]');
select is((select string_agg(r ->> 'product', ',' order by r ->> 'product')
             from jsonb_array_elements(public.publish_safe_versions_rows()) r where r ->> 'product' like 'u35a%'),
  'u35a-p1', 'B15 a retired product''s stored rows are not published');
select is(left(pg_temp.val($q$select public.publish_safe_versions_save('u35a-p1', '{}')::text$q$), 9), 'ERR 22023',
  'B15 rows that are not a json array are refused');
select is(left(pg_temp.val($q$select public.publish_safe_versions_save('u35a-no-such', '[]')::text$q$), 9), 'ERR 22023',
  'B15 an unknown product slug is refused');

-- ------------------------------------------------------ B16 publish_ingest_status

delete from public.ingest_state where source = 'cvelist';
select is(left(pg_temp.val($q$select public.publish_ingest_status()::text$q$), 9), 'ERR 55000',
  'B16 no successful cvelist ingest yet is refused (index.json is never written without a status)');
insert into public.ingest_state (source, last_ok_at) values ('cvelist', '2026-12-01T00:10:00Z');
insert into public.ingest_runs (source, status, stats, finished_at) values
  ('cvelist', 'ok', '{"lag_seconds": 180}', '2999-01-01T00:00:00Z'),
  ('cvelist', 'ok', '{"backfill": true, "lag_seconds": 99999}', '2999-01-02T00:00:00Z'),
  ('cvelist', 'failed', '{"lag_seconds": 50000}', '2999-01-03T00:00:00Z');
select is(public.publish_ingest_status(), '{"last_ingest_at": "2026-12-01T00:10:00.000Z", "ingest_lag_minutes": 3}'::jsonb,
  'B16 last_ingest_at from ingest_state; the lag from the newest successful live run (not a backfill, not a failure)');

-- ------------------------------------------------------ B17 publish_vendor_source

select is((select string_agg(r ->> 'cve_id', ',' order by r ->> 'cve_id')
             from jsonb_array_elements(public.publish_vendor_source('u35a') -> 'records') r),
  'CVE-2099-1001,CVE-2099-1002,CVE-2099-1004',
  'B17 records with a CNA entry of the vendor, in scope, withdrawn kept (not 1003 descoped, not 1005 ADP-only)');
select is((select string_agg((p ->> 'slug') || ':' || coalesce(p ->> 'retired', '<no key>'), ',' order by p ->> 'slug')
             from jsonb_array_elements(public.publish_vendor_source('u35a') -> 'products') p),
  'u35a-old:true,u35a-p1:false,u35a-p2:false', 'B17 every product, with a retired flag (no safe-versions job for a retired one)');
select is((select r -> 'raw' from jsonb_array_elements(public.publish_vendor_source('u35a') -> 'records') r where r ->> 'cve_id' = 'CVE-2099-1001'),
  '{"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}}]},
                   "adp": [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"cvssV3_1": {"baseScore": 5.0}}]}]}}'::jsonb,
  'B17 raw carries only the CNA metrics and the CISA-ADP container''s metrics (D-54)');
select is((select string_agg((u ->> 'product_raw') || '@' || (u ->> 'cve_id'), ',' order by u ->> 'cve_id', u ->> 'product_raw')
             from jsonb_array_elements(public.publish_vendor_source('u35a') -> 'unmapped') u),
  'Unknown thing@CVE-2099-1002',
  'B17 unmapped: open issues of the vendor''s in-scope published records (not descoped, withdrawn, resolved or another vendor''s string)');
select is((select string_agg(l.cve_id || '@' || to_char(l.upstream_at at time zone 'UTC', 'MM-DD'), ',' order by l.cve_id, l.upstream_at)
             from public.publish_log l
            where l.id in (select x::bigint from jsonb_array_elements_text(public.publish_vendor_source('u35a') -> 'log_ids') x)),
  'CVE-2099-1001@11-02,CVE-2099-1002@11-03',
  'B17 log_ids: the unstamped publish_log rows of the source''s records, read with them (review r1)');

-- ------------------------------------------------------- B18 publish_file_set compare-and-set
-- B10 stored catalog with sha 'a'x64. Another job's stale write (it read 'b'x64, or nothing) must not replace it.

select is(left(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/catalog.cccccccccccccccc.json', repeat('c', 64), 1, repeat('b', 64))::text$q$), 9),
  'ERR 40001', 'B18 a file made current since the job read another sha is not replaced (review r3)');
select is(left(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/catalog.cccccccccccccccc.json', repeat('c', 64), 1, null)::text$q$), 9),
  'ERR 40001', 'B18 a job that read no current file does not replace one made current since');
select is(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/catalog.aaaaaaaaaaaaaaaa.json', repeat('a', 64), 1, repeat('b', 64))::text$q$),
  '', 'B18 the same bytes already current count as written');
-- The read-back is its own statement: a subquery in the same statement sees the snapshot from before the write.
select is(pg_temp.val($q$select public.publish_file_set('catalog', 'catalog', 'v1/catalog.dddddddddddddddd.json', repeat('d', 64), 1, repeat('a', 64))::text$q$),
  '', 'B18 the write over the sha the job read succeeds');
select is((select sha256 from ops.publish_files where kind = 'catalog' and name = 'catalog'),
  repeat('d', 64), 'B18 the sha the job read is replaced');

-- ============================================================ U3.12 vendor parts (0025)
-- Spec tests 14-18, 20, 21 (docs/plans/2026-12-16-u3-12-spec.md section 3). Written before 0025 (tests first).
--   P14 ops.vendor_part pinned values, including a CVE number past bigint.
--   P15 publish_vendor_source(p_vendor, p_part, p_parts) refuses a bad part or part count (22023).
--   P16 the parts' id sets are disjoint, their union is the default source's, each holds only its key.
--   P17 a part's entries: own mapped CNA full, own unmapped CNA with rules [], every non-CNA entry, no other
--       vendor's CNA entry, none from other parts; withdrawn kept, descoped not.
--   P18 unmapped and log_ids of a part hold only its CVEs; stamped rows left out.
--   P20 jobs and publish_queue take publish_vendor_part; refresh_status does not count it as held.
--   P21 ops.publish_files holds a vendor-part row only with a well-formed name, path and parts.

-- --------------------------------------------------------------- P14 ops.vendor_part
-- 1 + (number mod parts): 20399 % 8 = 7, 20188 % 8 = 4, 20198 % 8 = 6, 1 % 8 = 1, 10000 % 8 = 0, (10^20 - 1) % 8 = 7.
select is(pg_temp.val($q$select ops.vendor_part('CVE-2024-20399', 8)::text$q$), '8', 'P14 CVE-2024-20399 of 8 is part 8');
select is(pg_temp.val($q$select ops.vendor_part('CVE-2025-20188', 8)::text$q$), '5', 'P14 CVE-2025-20188 of 8 is part 5');
select is(pg_temp.val($q$select ops.vendor_part('CVE-2023-20198', 8)::text$q$), '7', 'P14 CVE-2023-20198 of 8 is part 7');
select is(pg_temp.val($q$select ops.vendor_part('CVE-2024-0001', 8)::text$q$), '2', 'P14 CVE-2024-0001 of 8 is part 2');
select is(pg_temp.val($q$select ops.vendor_part('CVE-2024-10000', 8)::text$q$), '1', 'P14 CVE-2024-10000 of 8 is part 1');
select is(pg_temp.val($q$select ops.vendor_part('CVE-2024-' || repeat('9', 20), 8)::text$q$), '8',
  'P14 a CVE number of 20 nines (past bigint) is part 8, with no error');
select is(pg_temp.val($q$select string_agg(distinct ops.vendor_part(x, 1)::text, ',')
                         from unnest(array['CVE-2024-20399', 'CVE-2024-0001', 'CVE-2024-' || repeat('9', 20)]) x$q$), '1',
  'P14 with parts 1 every id is part 1');

-- ------------------------------------------------------- fixtures for P15 to P18
-- Vendor u312 (alias "U312 V"/"P1") and another vendor u312o ("U312 O"/"Q1"). Parts of 4 (key = 1 + number % 4):
--   3001 key 2, in scope: CNA own P1, CNA own "Unknown U" (unmapped, rules not empty), CNA u312o Q1,
--        ADP naming "U312 V", ADP naming "U312 O"
--   3002 key 3, in scope: CNA own P1, CNA own "Other U" (unmapped)
--   3003 key 4, withdrawn: CNA own P1
--   3004 key 1, descoped (in_scope none): CNA own P1
--   3005 key 2, in scope: CNA own P1
--   3006 key 3, in scope: CNA u312o Q1 only
insert into public.vendors (slug, name) values ('u312', 'U312 V'), ('u312o', 'U312 O');
insert into public.products (vendor_id, slug, name)
select v.id, x.slug, x.name from public.vendors v join (values ('u312', 'u312-p1', 'P1'), ('u312o', 'u312o-q1', 'Q1')) x (v, slug, name) on x.v = v.slug;
insert into public.product_aliases (vendor_id, product_id, out_of_scope_reason, source, vendor_string, product_string)
select v.id, p.id, null, 'cna', v.name, p.name from public.vendors v join public.products p on p.vendor_id = v.id
 where v.slug in ('u312', 'u312o');
insert into public.cve_records (cve_id, in_scope, state, withdrawn_at, raw, raw_sha256, last_changed_at) values
  ('CVE-2099-3001', 'since_2024', 'published', null, '{}', repeat('1', 64), '2026-11-01T00:00:00Z'),
  ('CVE-2099-3002', 'since_2024', 'published', null, '{}', repeat('2', 64), '2026-11-01T00:00:00Z'),
  ('CVE-2099-3003', 'since_2024', 'withdrawn', '2026-11-07T00:00:00Z', '{}', repeat('3', 64), '2026-11-07T00:00:00Z'),
  ('CVE-2099-3004', 'none', 'published', null, '{}', repeat('4', 64), '2026-11-01T00:00:00Z'),
  ('CVE-2099-3005', 'since_2024', 'published', null, '{}', repeat('5', 64), '2026-11-01T00:00:00Z'),
  ('CVE-2099-3006', 'since_2024', 'published', null, '{}', repeat('6', 64), '2026-11-01T00:00:00Z');
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id, rules, normalizer_version, entry_sha256)
select x.cve, x.container, x.vraw, x.product,
       case when x.container = 'cna' then (select id from public.vendors where slug = x.vslug) end,
       null, x.rules::jsonb, '6', repeat('c', 64)
  from (values ('CVE-2099-3001', 'cna', 'u312', 'U312 V', 'P1', '[{"k": 1}]'),
               ('CVE-2099-3001', 'cna', 'u312', 'U312 V', 'Unknown U', '[{"k": 2}]'),
               ('CVE-2099-3001', 'cna', 'u312o', 'U312 O', 'Q1', '[{"k": 3}]'),
               ('CVE-2099-3001', 'CISA-ADP', null, 'U312 V', 'P1', '[{"k": 4}]'),
               ('CVE-2099-3001', 'CISA-ADP', null, 'U312 O', 'Q1', '[{"k": 5}]'),
               ('CVE-2099-3002', 'cna', 'u312', 'U312 V', 'P1', '[]'),
               ('CVE-2099-3002', 'cna', 'u312', 'U312 V', 'Other U', '[]'),
               ('CVE-2099-3003', 'cna', 'u312', 'U312 V', 'P1', '[]'),
               ('CVE-2099-3004', 'cna', 'u312', 'U312 V', 'P1', '[]'),
               ('CVE-2099-3005', 'cna', 'u312', 'U312 V', 'P1', '[]'),
               ('CVE-2099-3006', 'cna', 'u312o', 'U312 O', 'Q1', '[]')) x (cve, container, vslug, vraw, product, rules)
 order by x.cve, x.container desc, x.product;
insert into public.publish_log (cve_id, upstream_at, ingested_at, published_at) values
  ('CVE-2099-3001', '2026-11-01T00:00:00Z', now(), '2026-11-01T00:30:00Z'),
  ('CVE-2099-3001', '2026-11-02T00:00:00Z', now(), null),
  ('CVE-2099-3002', '2026-11-03T00:00:00Z', now(), null),
  ('CVE-2099-3005', '2026-11-04T00:00:00Z', now(), null);

-- The ids of part n of 4 (or the default source when n is null), sorted, or '-'.
create function pg_temp.part_ids(n int) returns text
language plpgsql as $$
declare
  s jsonb;
  r text;
begin
  s := case when n is null then public.publish_vendor_source('u312') else public.publish_vendor_source('u312', n, 4) end;
  select coalesce(string_agg(x ->> 'cve_id', ',' order by x ->> 'cve_id'), '-') into r from jsonb_array_elements(s -> 'records') x;
  return r;
exception when others then
  return 'ERR ' || sqlstate || ' ' || sqlerrm;
end;
$$;

-- --------------------------------------------------------------- P15 refusals
select is(left(pg_temp.val($q$select public.publish_vendor_source('u312', 0, 4)::text$q$), 9), 'ERR 22023', 'P15 p_part 0 is refused');
select is(left(pg_temp.val($q$select public.publish_vendor_source('u312', 5, 4)::text$q$), 9), 'ERR 22023', 'P15 p_part over p_parts is refused');
select is(left(pg_temp.val($q$select public.publish_vendor_source('u312', 1, 0)::text$q$), 9), 'ERR 22023', 'P15 p_parts 0 is refused');
select is(left(pg_temp.val($q$select public.publish_vendor_source('u312', 1, 65)::text$q$), 9), 'ERR 22023', 'P15 p_parts 65 is refused');
select is(left(pg_temp.val($q$select public.publish_vendor_source('u312', 1, null)::text$q$), 9), 'ERR 22023', 'P15 p_parts null is refused');
select is(pg_temp.val($q$select public.publish_vendor_source('u312-no-such', 1, 4)::text$q$), '(null)', 'P15 an unknown vendor gives null');

-- --------------------------------------------------------------- P16 id sets
select is(pg_temp.part_ids(1) || '|' || pg_temp.part_ids(2) || '|' || pg_temp.part_ids(3) || '|' || pg_temp.part_ids(4),
  '-|CVE-2099-3001,CVE-2099-3005|CVE-2099-3002|CVE-2099-3003',
  'P16 each part holds the in-scope ids with its key (3004 descoped is in none; 3006 has no u312 CNA entry)');
select is((select string_agg(x, ',' order by x) from unnest(string_to_array(
             pg_temp.part_ids(2) || ',' || pg_temp.part_ids(3) || ',' || pg_temp.part_ids(4), ',')) x),
  pg_temp.part_ids(null), 'P16 the parts are disjoint and their union is the default source''s ids');
select is(pg_temp.val($q$select count(*)::text
                         from generate_series(1, 4) n, jsonb_array_elements(public.publish_vendor_source('u312', n, 4) -> 'records') r
                        where ops.vendor_part(r ->> 'cve_id', 4) <> n$q$), '0',
  'P16 no part holds an id whose key is another part''s');

-- --------------------------------------------------------------- P17 entries
select is(pg_temp.val($q$select string_agg(concat_ws(':', e ->> 'cve_id', e ->> 'container', e ->> 'vendor_raw', e ->> 'product_raw',
                                                     (e ->> 'product_id' is not null)::text, e ->> 'rules'), ' ; ' order by (e ->> 'id')::bigint)
                         from jsonb_array_elements(public.publish_vendor_source('u312', 2, 4) -> 'entries') e$q$),
  'CVE-2099-3001:cna:U312 V:P1:true:[{"k": 1}] ; CVE-2099-3001:cna:U312 V:Unknown U:false:[] ; '
  'CVE-2099-3001:CISA-ADP:U312 V:P1:false:[{"k": 4}] ; CVE-2099-3001:CISA-ADP:U312 O:Q1:false:[{"k": 5}] ; '
  'CVE-2099-3005:cna:U312 V:P1:true:[]',
  'P17 part 2: own mapped CNA entries full, own unmapped with rules [], every ADP entry; no u312o CNA entry, no 3002 entry');
select is(pg_temp.val($q$select string_agg(r ->> 'cve_id' || ':' || (r ->> 'state'), ',')
                         from jsonb_array_elements(public.publish_vendor_source('u312', 4, 4) -> 'records') r$q$),
  'CVE-2099-3003:withdrawn', 'P17 a withdrawn record stays in its part (D-47)');
select is(pg_temp.val($q$select count(*)::text from generate_series(1, 4) n,
                         jsonb_array_elements(public.publish_vendor_source('u312', n, 4) -> 'entries') e where e ->> 'cve_id' = 'CVE-2099-3004'$q$),
  '0', 'P17 a descoped record''s entries are in no part');

-- --------------------------------------------------------------- P18 unmapped and log_ids
select is(pg_temp.val($q$select string_agg((u ->> 'product_raw') || '@' || (u ->> 'cve_id'), ',' order by u ->> 'cve_id', u ->> 'product_raw')
                         from jsonb_array_elements(public.publish_vendor_source('u312', 2, 4) -> 'unmapped') u$q$),
  'Unknown U@CVE-2099-3001', 'P18 part 2''s unmapped holds only its CVEs'' issues');
select is(pg_temp.val($q$select string_agg((u ->> 'product_raw') || '@' || (u ->> 'cve_id'), ',' order by u ->> 'cve_id', u ->> 'product_raw')
                         from jsonb_array_elements(public.publish_vendor_source('u312', 3, 4) -> 'unmapped') u$q$),
  'Other U@CVE-2099-3002', 'P18 part 3''s unmapped holds only its CVEs'' issues');
select is(pg_temp.val($q$select string_agg(l.cve_id || '@' || to_char(l.upstream_at at time zone 'UTC', 'MM-DD'), ',' order by l.cve_id, l.upstream_at)
                         from public.publish_log l
                        where l.id in (select x::bigint from jsonb_array_elements_text(public.publish_vendor_source('u312', 2, 4) -> 'log_ids') x)$q$),
  'CVE-2099-3001@11-02,CVE-2099-3005@11-04', 'P18 part 2''s log_ids: its CVEs'' unstamped rows only');

-- --------------------------------------------------------------- P20 jobs, queue, status
delete from public.jobs;
select is(pg_temp.val($q$insert into public.jobs (kind, payload, dedup_key) values ('publish_vendor_part', '{"vendor": "u312", "part": 1}', 'p20-a') returning 'ok'$q$),
  'ok', 'P20 jobs accepts a publish_vendor_part job');
delete from public.jobs;
select pg_temp.val($q$select public.publish_queue('publish_vendor_part', '{"vendor": "u312", "part": 2}', 'vendor:u312:p2')::text$q$);
select is((select count(*)::int from public.jobs where kind = 'publish_vendor_part' and dedup_key = 'vendor:u312:p2' and status = 'pending'), 1,
  'P20 publish_queue queues a publish_vendor_part job');
-- The refresh must run (an error would leave the row the migrations wrote, with held_jobs 0).
select is(pg_temp.val($q$select 'ran' from (select ops.refresh_status()) s$q$), 'ran', 'P20 refresh_status runs without an error');
select is(pg_temp.val('select held_jobs::text from public.ops_status'), '0',
  'P20 refresh_status does not count a pending publish_vendor_part job as held');

-- --------------------------------------------------------------- P21 ops.publish_files part rows
select is(pg_temp.val($q$select public.publish_file_set('vendor-part', 'u312.p2', 'v1/vendor-parts/u312.p2.eeeeeeeeeeeeeeee.json', repeat('e', 64), 10, null, 4)::text$q$),
  '', 'P21 a well-formed vendor-part row is stored');
select is(pg_temp.val($q$select f ->> 'parts' from jsonb_array_elements(public.publish_files()) f where f ->> 'kind' = 'vendor-part' and f ->> 'name' = 'u312.p2'$q$),
  '4', 'P21 publish_files() returns parts');
select is(left(pg_temp.val($q$select public.publish_file_set('vendor-part', 'u312.p1', 'v1/vendor-parts/u312.p1.eeeeeeeeeeeeeeee.json', repeat('e', 64), 10, null, null)::text$q$), 9),
  'ERR 23514', 'P21 parts null on a vendor-part row is refused');
select is(left(pg_temp.val($q$select public.publish_file_set('signals', 'signals', 'v1/signals.eeeeeeeeeeeeeeee.json', repeat('e', 64), 10, null, 4)::text$q$), 9),
  'ERR 23514', 'P21 parts on another kind is refused');
select is(left(pg_temp.val($q$select public.publish_file_set('vendor-part', 'u312.p5', 'v1/vendor-parts/u312.p5.eeeeeeeeeeeeeeee.json', repeat('e', 64), 10, null, 4)::text$q$), 9),
  'ERR 23514', 'P21 a part number over parts is refused');
select is(left(pg_temp.val($q$select public.publish_file_set('vendor-part', 'u312.p1', 'v1/vendor-parts/u312.p1.eeeeeeeeeeeeeeee.json', repeat('e', 64), 10, null, 1)::text$q$), 9),
  'ERR 23514', 'P21 parts 1 is refused');
select is(left(pg_temp.val($q$select public.publish_file_set('vendor-part', 'u312.p1', 'v1/vendor-parts/u312.p1.eeeeeeeeeeeeeeee.json', repeat('e', 64), 10, null, 65)::text$q$), 9),
  'ERR 23514', 'P21 parts 65 is refused');
select is(left(pg_temp.val($q$select public.publish_file_set('vendor-part', 'u312', 'v1/vendor-parts/u312.eeeeeeeeeeeeeeee.json', repeat('e', 64), 10, null, 4)::text$q$), 9),
  'ERR 23514', 'P21 a name without .p<n> is refused');
select is(left(pg_temp.val($q$select public.publish_file_set('vendor-part', 'u312.p3', 'v1/vendor-parts/u312.p4.eeeeeeeeeeeeeeee.json', repeat('e', 64), 10, null, 4)::text$q$), 9),
  'ERR 23514', 'P21 a path that disagrees with the name is refused');

-- ============================================================ U6.11 texts (0029)
-- Spec tests 8-13 (docs/plans/2026-12-20-u6-11-spec.md section 3). Written before 0029 (tests first).
--   T1 jobs and publish_queue accept publish_texts (dedup pending); refresh_status does not count it as held.
--   T2 ops.publish_files accepts kind = 'texts', name = 'texts', parts null; refuses parts = 2, wrong name, bad hash.
--   T3 publish_texts_source projects {cve_id, cna: {descriptions, solutions, workarounds, configurations}}, strips
--      supportingMedia and malformed items without error, and caps oversized value transfer.
--   T4 publish_texts_source excludes withdrawn, descoped (in_scope = 'none') and ADP-only records.
--   T5 ops.publish_bootstrap() queues publish_texts with dedup key 'texts'.
--   T6 grants and SECURITY DEFINER / search_path = '' on publish_texts_source, ops.publish_cna_texts, publish_bootstrap.

-- --------------------------------------------------------------- T1 jobs, queue, status
delete from public.jobs;
select is(pg_temp.val($q$insert into public.jobs (kind, payload, dedup_key) values ('publish_texts', '{}', 't1-a') returning 'ok'$q$),
  'ok', 'T1 jobs accepts a publish_texts job');
delete from public.jobs;
select pg_temp.val($q$select public.publish_queue('publish_texts', '{}', 'texts')::text$q$) from generate_series(1, 3);
select is((select count(*)::int from public.jobs where kind = 'publish_texts' and dedup_key = 'texts' and status = 'pending'), 1,
  'T1 publish_queue deduplicates pending publish_texts jobs');
select is(pg_temp.val($q$select 'ran' from (select ops.refresh_status()) s$q$), 'ran', 'T1 refresh_status runs without an error');
select is(pg_temp.val('select held_jobs::text from public.ops_status'), '0',
  'T1 refresh_status does not count a pending publish_texts job as held');

-- --------------------------------------------------------------- T2 ops.publish_files texts row
select is(pg_temp.val($q$select public.publish_file_set('texts', 'texts', 'v1/texts.ffffffffffffffff.json', repeat('f', 64), 42, null, null)::text$q$),
  '', 'T2 a well-formed texts row is stored');
select is(pg_temp.val($q$select (f ->> 'path') || ':' || coalesce(f ->> 'parts', 'null')
                         from jsonb_array_elements(public.publish_files()) f where f ->> 'kind' = 'texts' and f ->> 'name' = 'texts'$q$),
  'v1/texts.ffffffffffffffff.json:null', 'T2 publish_files() returns the texts row with parts null');
select is(left(pg_temp.val($q$select public.publish_file_set('texts', 'texts', 'v1/texts.ffffffffffffffff.json', repeat('f', 64), 42, repeat('f', 64), 2)::text$q$), 9),
  'ERR 23514', 'T2 parts = 2 on a texts row is refused');
select is(left(pg_temp.val($q$select public.publish_file_set('texts', 'other', 'v1/texts.ffffffffffffffff.json', repeat('f', 64), 42, null, null)::text$q$), 9),
  'ERR 23514', 'T2 a texts row with wrong name is refused');
select is(left(pg_temp.val($q$select public.publish_file_set('texts', 'texts', 'v1/texts.0123456789abcdef.json', repeat('f', 64), 42, repeat('f', 64), null)::text$q$), 9),
  'ERR 23514', 'T2 a texts row whose path disagrees with sha256 is refused');

-- --------------------------------------------------------------- fixtures for T3 and T4
insert into public.vendors (slug, name) values ('u611', 'U611 V');
insert into public.products (vendor_id, slug, name)
select id, 'u611-p1', 'P1' from public.vendors where slug = 'u611';
insert into public.cve_records (cve_id, in_scope, state, withdrawn_at, raw, raw_sha256, last_changed_at) values
  ('CVE-2099-4001', 'since_2024', 'published', null,
   '{"containers": {"cna": {"title": "ignored",
                            "descriptions": [{"lang": "en", "value": "desc 1", "supportingMedia": [{"type": "text/html", "value": "<b>x</b>"}]}],
                            "solutions": [{"lang": "en", "value": "sol 1", "supportingMedia": [{"type": "text/html", "value": "<i>y</i>"}]}, null, 42, {"lang": "en", "value": 99}],
                            "workarounds": "not-an-array",
                            "configurations": [{"lang": "en", "value": "cfg 1", "extra": true}]},
                    "adp": [{"descriptions": [{"lang": "en", "value": "adp desc"}]}]}}'::jsonb,
   repeat('1', 64), '2026-12-01T00:00:00Z'),
  ('CVE-2099-4002', 'kev', 'published', null,
   jsonb_build_object('containers', jsonb_build_object('cna', jsonb_build_object(
     'descriptions', jsonb_build_array(jsonb_build_object('lang', 'en', 'value', repeat('x', 12000))),
     'solutions', jsonb_build_array(jsonb_build_object('lang', 'en', 'value', repeat('y', 6000)))))),
   repeat('2', 64), '2026-12-01T00:00:00Z'),
  ('CVE-2099-4003', 'since_2024', 'withdrawn', '2026-12-02T00:00:00Z',
   '{"containers": {"cna": {"descriptions": [{"lang": "en", "value": "withdrawn"}]}}}'::jsonb,
   repeat('3', 64), '2026-12-02T00:00:00Z'),
  ('CVE-2099-4004', 'none', 'published', null,
   '{"containers": {"cna": {"descriptions": [{"lang": "en", "value": "descoped"}]}}}'::jsonb,
   repeat('4', 64), '2026-12-01T00:00:00Z'),
  ('CVE-2099-4005', 'since_2024', 'published', null,
   '{"containers": {"cna": {"descriptions": [{"lang": "en", "value": "adp only"}]}}}'::jsonb,
   repeat('5', 64), '2026-12-01T00:00:00Z');
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id, rules, normalizer_version, entry_sha256)
select x.cve, x.container, 'U611 V', 'P1',
       case when x.container = 'cna' then (select id from public.vendors where slug = 'u611') end,
       null, '[]'::jsonb, '6', repeat('d', 64)
  from (values ('CVE-2099-4001', 'cna'),
               ('CVE-2099-4002', 'cna'),
               ('CVE-2099-4003', 'cna'),
               ('CVE-2099-4004', 'cna'),
               ('CVE-2099-4005', 'CISA-ADP')) x (cve, container);

-- --------------------------------------------------------------- T3 publish_texts_source projection & caps
select is(pg_temp.val($q$
  select (
    r -> 'cna' -> 'descriptions' = '[{"lang": "en", "value": "desc 1"}]'::jsonb
    and r -> 'cna' -> 'solutions' = '[{"lang": "en", "value": "sol 1"}, null, null, null]'::jsonb
    and r -> 'cna' -> 'configurations' = '[{"lang": "en", "value": "cfg 1"}]'::jsonb
    and position('supportingMedia' in r::text) = 0
  )::text
    from jsonb_array_elements(public.publish_texts_source()) r
   where r ->> 'cve_id' = 'CVE-2099-4001'
$q$), 'true',
  'T3 publish_texts_source projects descriptions, solutions, configurations with supportingMedia stripped and null placeholders for malformed items');
select is(pg_temp.val($q$
  select (
    not (r -> 'cna' ? 'title')
    and not (r ? 'adp')
    and r -> 'cna' -> 'workarounds' is distinct from '"not-an-array"'::jsonb
    and (r -> 'cna' -> 'workarounds' is null or r -> 'cna' -> 'workarounds' = '[]'::jsonb)
  )::text
    from jsonb_array_elements(public.publish_texts_source()) r
   where r ->> 'cve_id' = 'CVE-2099-4001'
$q$), 'true',
  'T3 publish_texts_source strips non-text CNA keys and handles non-array workarounds without error');
select is(pg_temp.val($q$
  select (
    length(r -> 'cna' -> 'descriptions' -> 0 ->> 'value') between 10001 and 10002
    and length(r -> 'cna' -> 'solutions' -> 0 ->> 'value') between 4097 and 4098
  )::text
    from jsonb_array_elements(public.publish_texts_source()) r
   where r ->> 'cve_id' = 'CVE-2099-4002'
$q$), 'true',
  'T3 publish_texts_source caps oversized description (10001..10002) and solution (4097..4098) transfer');
-- T3 edge cases: >1000 elements with leading null keeps length 1001; whitespace-padded lang trims before left(); whitespace-led over-cap value stays non-blank and >4096.
select is(pg_temp.val($q$
  select jsonb_array_length(ops.publish_cna_text_list(
    '["x"]'::jsonb || (select jsonb_agg(jsonb_build_object('lang', 'fr', 'value', 'a')) from generate_series(1, 1005)),
    4096))::text
$q$), '1001',
  'T3 ops.publish_cna_text_list preserves 1001-element overflow count with malformed leading items');
select is(pg_temp.val($q$
  select (
    ops.publish_cna_text_list(jsonb_build_array(jsonb_build_object('lang', repeat(' ', 64) || 'fr', 'value', 'Bonjour')), 4096) -> 0 ->> 'lang' = 'fr'
    and btrim(ops.publish_cna_text_list(jsonb_build_array(jsonb_build_object('lang', 'en', 'value', repeat(' ', 4098) || 'x')), 4096) -> 0 ->> 'value') <> ''
    and length(ops.publish_cna_text_list(jsonb_build_array(jsonb_build_object('lang', 'en', 'value', repeat(' ', 4098) || 'x')), 4096) -> 0 ->> 'value') > 4096
  )::text
$q$), 'true',
  'T3 ops.publish_cna_text_list trims lang before slicing and keeps whitespace-led over-cap value non-blank and > cap');
select is(pg_temp.val($q$
  select string_agg(r ->> 'cve_id', ',' order by r ->> 'cve_id')
    from jsonb_array_elements(public.publish_texts_source('CVE-2099-4001', 1)) r
$q$), 'CVE-2099-4002',
  'T3 publish_texts_source supports keyset pagination (p_after, p_limit)');
select is(left(pg_temp.val($q$select public.publish_texts_source(null, 0)::text$q$), 9),
  'ERR 22023', 'T3 publish_texts_source refuses p_limit = 0');
select is(left(pg_temp.val($q$select public.publish_texts_source(null, 5001)::text$q$), 9),
  'ERR 22023', 'T3 publish_texts_source refuses p_limit = 5001');

-- --------------------------------------------------------------- T4 publish_texts_source exclusions
select is(pg_temp.val($q$
  select string_agg(r ->> 'cve_id', ',' order by r ->> 'cve_id')
    from jsonb_array_elements(public.publish_texts_source()) r
   where r ->> 'cve_id' like 'CVE-2099-40%'
$q$), 'CVE-2099-4001,CVE-2099-4002',
  'T4 publish_texts_source excludes withdrawn (4003), descoped (4004) and ADP-only (4005) records');

-- --------------------------------------------------------------- T5 publish_bootstrap
delete from public.jobs;
select is(pg_temp.val($q$select 'ran' from (select ops.publish_bootstrap()) s$q$), 'ran',
  'T5 ops.publish_bootstrap() runs without error');
select is((select count(*)::int from public.jobs where kind = 'publish_texts' and dedup_key = 'texts' and status = 'pending'), 1,
  'T5 ops.publish_bootstrap() queues publish_texts with dedup key ''texts''');

-- --------------------------------------------------------------- T6 security and grants
select isnt(to_regprocedure('public.publish_texts_source(text,integer)')::text, null,
  'T6 public.publish_texts_source(text,integer) exists');
select is(pg_temp.val($q$
  select (p.prosecdef and p.proconfig is not null and 'search_path=""' = any (p.proconfig))::text
    from pg_proc p where p.oid = to_regprocedure('public.publish_texts_source(text,integer)')
$q$), 'true',
  'T6 publish_texts_source(text,integer) is SECURITY DEFINER with an empty search_path');
select is(pg_temp.val($q$
  select (
    has_function_privilege('service_role', to_regprocedure('public.publish_texts_source(text,integer)'), 'execute')
    and not has_function_privilege('anon', to_regprocedure('public.publish_texts_source(text,integer)'), 'execute')
    and not has_function_privilege('authenticated', to_regprocedure('public.publish_texts_source(text,integer)'), 'execute')
  )::text
$q$), 'true',
  'T6 publish_texts_source(text,integer) is executable by service_role only (not anon or authenticated)');
select isnt(to_regprocedure('ops.publish_cna_texts(jsonb)')::text, null,
  'T6 ops.publish_cna_texts(jsonb) exists');
select is_empty($$
  select f.sig || ' ' || case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from (values ('ops.publish_cna_texts(jsonb)'), ('ops.publish_cna_text_list(jsonb,integer)'), ('ops.publish_bootstrap()')) f (sig)
    join pg_proc p on p.oid = to_regprocedure(f.sig)
   cross join lateral aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
   where a.privilege_type = 'EXECUTE'
     and (a.grantee = 0 or a.grantee::regrole::text in ('anon', 'authenticated', 'service_role'))
$$, 'T6 ops.publish_cna_texts, ops.publish_cna_text_list and ops.publish_bootstrap are revoked from public, anon, authenticated and service_role');

select * from finish();
rollback;
