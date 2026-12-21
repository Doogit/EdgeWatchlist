-- Override reach, database side (pgTAP, run by `supabase test db`). Migration 0031 is the
-- thing under test (D-47 and rule 6, 2026-12-21). An unverified_overrides row may give each
-- listed product that has no CNA entry on its CVE one override-only entry: container 'cna',
-- product_raw '' (no CNA product string), the row's vendor, the listed product, and only the
-- unreadable override rule. Ingest does not build such entries yet; this file pins what the
-- database must do with one:
--   * public.catalog_kev() also returns each override row's vendor_id (ingest needs it to
--     know the vendor), and "rev" moves when a row's vendor changes.
--   * ops.entry_attributed() is true for an override-only entry, so the resolve-at-write
--     trigger and the alias sweep (ops.alias_reconcile steps 1 and 3) keep its product and
--     open no unmapped_product issue for it. An entry with product_raw '' that no row lists
--     (another CVE, product or vendor), and a listed entry with a real product string and
--     no alias, behave as before: product null and an open issue.
--   * product_aliases refuses a product_string whose alias key is '' (blank after
--     ops.alias_key trims spaces, tabs, line breaks and the other characters it strips),
--     so no alias can ever match key ''.
--   * Nothing new for anon or authenticated (rule 4).
-- Own vendors i15v and i15w, products i15p1, i15p2 and i15q1, CVE ids CVE-2026-970xx.
-- One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(29);

-- ------------------------------------------------------------------ helpers

-- Runs one statement as role r and returns its SQLSTATE, or 'ok' if it ran.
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

create function pg_temp.state(q text) returns text
language plpgsql as $$
begin
  execute q;
  return 'ok';
exception when others then
  return sqlstate;
end;
$$;

create function pg_temp.vid(slug text) returns bigint language sql as $$ select id from public.vendors where vendors.slug = vid.slug $$;
create function pg_temp.pid(slug text) returns bigint language sql as $$ select id from public.products where products.slug = pid.slug $$;

-- The product of the CVE's one entry.
create function pg_temp.prod(cve text) returns bigint
language sql as $$ select product_id from public.affected_entries where cve_id = cve $$;
-- Open unmapped_product issues on a CVE.
create function pg_temp.issues(cve text) returns int
language sql as $$
  select count(*)::int from public.ingest_issues
   where kind = 'unmapped_product' and cve_id = cve and resolved_at is null
$$;

-- An override-only entry: no vendor or product string, the listed product, the override rule only.
create function pg_temp.entry(cve text, vendor text, product_raw text, product text) returns void
language sql as $$
  insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                       default_status, rules, normalizer_version, entry_sha256)
  values (cve, 'cna', '', product_raw, pg_temp.vid(vendor), pg_temp.pid(product), 'unknown',
          '[{"kind": "unparsed", "status": "unknown", "parser": "u2-16:override", "raw": {}}]'::jsonb,
          '12', repeat('c', 64))
$$;

-- ------------------------------------------------------------------ fixtures

insert into public.vendors (slug, name) values ('i15v', 'I15 Vendor'), ('i15w', 'I15 Other');
insert into public.products (vendor_id, slug, name) values
  (pg_temp.vid('i15v'), 'i15p1', 'I15 P1'),
  (pg_temp.vid('i15v'), 'i15p2', 'I15 P2'),
  (pg_temp.vid('i15w'), 'i15q1', 'I15 Q1');

-- 97001 to 97008: published, in-scope records. Every one but 97002 and 97007 has a row listing i15p1.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select 'CVE-2026-9700' || n, 'since_2024', '{}'::jsonb, repeat('a', 64) from generate_series(1, 8) n;
insert into public.unverified_overrides (cve_id, vendor_id, product_ids, reason, evidence, reviewed)
select 'CVE-2026-9700' || n, pg_temp.vid('i15v'), array[pg_temp.pid('i15p1')],
       'the description names the product; the CNA data has no entry for it', 'description: "I15 P1"', '2026-12-21'
  from (values (1), (3), (4), (5), (6), (8)) x (n);

-- ------------------------------------------------------------------ catalog_kev

select ok(public.catalog_kev()->'overrides' @> jsonb_build_array(jsonb_build_object(
    'cve_id', 'CVE-2026-97001', 'vendor_id', pg_temp.vid('i15v'), 'product_ids', jsonb_build_array(pg_temp.pid('i15p1')))),
  'K1 catalog_kev returns each override row with its vendor_id');
select is((select string_agg(k, ',' order by k)
             from jsonb_object_keys((select o from jsonb_array_elements(public.catalog_kev()->'overrides') o
                                      where o->>'cve_id' = 'CVE-2026-97001')) k),
  'cve_id,product_ids,vendor_id', 'K2 an override row carries cve_id, vendor_id and product_ids only (no free text)');

create temp table t_rev (k text primary key, rev text);
insert into t_rev values ('before', public.catalog_kev()->>'rev');
update public.unverified_overrides set vendor_id = pg_temp.vid('i15w') where cve_id = 'CVE-2026-97008';
select isnt(public.catalog_kev()->>'rev', (select rev from t_rev where k = 'before'),
  'K3 rev changes when only an override row''s vendor changes');
update public.unverified_overrides set vendor_id = pg_temp.vid('i15v') where cve_id = 'CVE-2026-97008';
select is(public.catalog_kev()->>'rev', (select rev from t_rev where k = 'before'), 'K4 rev is the same for the same rows');

-- -------------------------------------------- resolve-at-write trigger (insert)

-- 97001: the row lists i15p1, which has no CNA entry, so it gets an override-only entry.
select pg_temp.entry('CVE-2026-97001', 'i15v', '', 'i15p1');
select is(pg_temp.prod('CVE-2026-97001'), pg_temp.pid('i15p1'), 'T1 an override-only entry keeps its listed product');
select is(pg_temp.issues('CVE-2026-97001'), 0, 'T2 an override-only entry opens no unmapped_product issue');

-- Negative cases: the same shape that no row covers is unmapped as before.
select pg_temp.entry('CVE-2026-97002', 'i15v', '', 'i15p1');
select is(pg_temp.prod('CVE-2026-97002'), null::bigint, 'T3 an entry with product_raw '''' on a CVE with no row loses its product');
select is(pg_temp.issues('CVE-2026-97002'), 1, 'T4 an entry with product_raw '''' on a CVE with no row opens its issue');
select pg_temp.entry('CVE-2026-97003', 'i15v', '', 'i15p2');
select is(pg_temp.prod('CVE-2026-97003'), null::bigint, 'T5 an entry with product_raw '''' on a product the row does not list loses it');
select is(pg_temp.issues('CVE-2026-97003'), 1, 'T6 an entry with product_raw '''' on an unlisted product opens its issue');
select pg_temp.entry('CVE-2026-97004', 'i15w', '', 'i15p1');
select is(pg_temp.prod('CVE-2026-97004'), null::bigint, 'T7 an entry with product_raw '''' under another vendor than the row''s loses its product');
select pg_temp.entry('CVE-2026-97005', 'i15v', 'I15 No Alias', 'i15p1');
select is(pg_temp.prod('CVE-2026-97005'), null::bigint,
  'T8 a listed entry with a real product string and no alias still loses its product (the reach is only for product_raw '''')');
select is(pg_temp.issues('CVE-2026-97005'), 1, 'T9 a listed entry with a real product string and no alias still opens its issue');

-- ---------------------------------------------- the alias sweep (steps 1 and 3)

-- Stored past the trigger (as an entry the trigger never saw): 97006 listed, 97007 not.
set local session_replication_role = replica;
select pg_temp.entry('CVE-2026-97006', 'i15v', '', 'i15p1');
select pg_temp.entry('CVE-2026-97007', 'i15v', '', 'i15p1');
set local session_replication_role = origin;

select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'S1 the alias sweep runs');
select is(pg_temp.prod('CVE-2026-97006'), pg_temp.pid('i15p1'), 'S2 step 1 leaves an override-only entry on its listed product');
select is(pg_temp.issues('CVE-2026-97006'), 0, 'S3 step 3 opens no issue for an override-only entry');
select is(pg_temp.prod('CVE-2026-97001'), pg_temp.pid('i15p1'), 'S4 the entry the trigger kept is still on its product after the sweep');
select is(pg_temp.issues('CVE-2026-97001'), 0, 'S5 the entry the trigger kept still has no issue after the sweep');
select is(pg_temp.prod('CVE-2026-97007'), null::bigint, 'S6 step 1 still clears an entry with product_raw '''' that no row lists');
select is(pg_temp.issues('CVE-2026-97007'), 1, 'S7 step 3 still opens the issue of an entry with product_raw '''' that no row lists');
select is((select normalizer_version from public.affected_entries where cve_id = 'CVE-2026-97006')
          || ' ' || (select count(*)::text from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-97006'),
  '12 0', 'S8 the drift check neither marks nor queues an override-only entry (listed product, rule present)');

-- ------------------------------------------- product_aliases: no blank product (R1)

create function pg_temp.alias(product text) returns text
language sql as $$
  select pg_temp.state(format(
    'insert into public.product_aliases (vendor_id, product_id, source, vendor_string, product_string) values (%s, %s, ''cna'', ''I15'', %L)',
    pg_temp.vid('i15v'), pg_temp.pid('i15p2'), product))
$$;
select is(pg_temp.alias(''), '23514', 'A1 an alias with an empty product string is refused');
select is(pg_temp.alias('   '), '23514', 'A2 an alias whose product string is only spaces is refused');
select is(pg_temp.alias(E'\t'), '23514', 'A4 an alias whose product string is only a tab (alias key '''') is refused');
select is(pg_temp.alias(E' \t\r\n'), '23514', 'A5 an alias whose product string is only spaces, tabs and line breaks is refused');
select is(pg_temp.alias('I15 P2'), 'ok', 'A3 an alias with a product string is still accepted');

-- ------------------------------------------------------- deny by default (rule 4)

select is_empty($$
  select r.r || ' ' || f.f
    from (values ('anon'), ('authenticated'), ('service_role')) r (r)
   cross join (values ('ops.entry_attributed(text, bigint, text, text, bigint)')) f (f)
   where has_function_privilege(r.r, f.f, 'execute')
$$, 'D1 no API role can execute ops.entry_attributed');
select results_eq($$
  select distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure('public.catalog_kev()')),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure('public.catalog_kev()'))))) a
   where a.privilege_type = 'EXECUTE'
   order by 1
$$, $$ values ('postgres'), ('service_role') $$,
  'D2 catalog_kev is still executable by its owner and service_role only');
select is((select (not prosecdef) and proconfig = array['search_path=""']
             from pg_proc where oid = to_regprocedure('public.catalog_kev()')), true,
  'D3 catalog_kev still runs as its caller with an empty search_path');

select * from finish();
rollback;
