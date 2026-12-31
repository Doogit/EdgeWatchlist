-- Multi-product aliases, database side (pgTAP, run by `supabase test db`). Migration 0033 is
-- the thing under test (D-13, D-47, D-48; 2026-12-21 panel conditions 5, 6, 8, 9, 10; 2026-12-29
-- panel issue-dedup invariant).
--
-- Pins:
--   * public.multi_product_aliases: RLS on, nothing for anon or authenticated, cardinality >= 2,
--     blank cna_vendor/cna_product/evidence refused, unique per (vendor_id, alias_key(cna_product)).
--   * public.catalog_kev(): returns multi_product_aliases (vendor_id, cna_vendor, cna_product,
--     product_ids only — no free text) and folds them into rev (Condition 6).
--   * public.seed_catalog(): atomic write of multi_product_aliases alongside vendor/product/alias
--     writes; refuses malformed rows, unknown keys, <2 or duplicate or foreign slugs, and any
--     collision with a plain or out_of_scope CNA alias (Condition 8), rolling back the whole call;
--     marks matching published in-scope CVEs stale and queues renormalize_cve on add/change/remove.
--   * ops.entry_attributed() & resolve trigger: matches on vendor_id + alias_key(product_raw)
--     (Condition 5); keeps listed product copies and resolves open unmapped_product issues on
--     mapped CVEs (Condition 9); leaves gate-failing unmapped entries (product_id null) unmapped
--     with a single open unmapped_product issue (no '' + 'multi-product alias%' duplicate).
--   * ops.alias_reconcile(): leaves valid multi-product copies alone; when a row is narrowed,
--     nulls the removed product's copy and opens an unmapped_product issue (Condition 10).
--
-- Own vendors mpav, mpaw; products mpap1, mpap2, mpap3, mpaq1; CVEs CVE-2026-98001..98008.
-- One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(52);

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

create function pg_temp.issues(cve text) returns int
language sql as $$
  select count(*)::int from public.ingest_issues
   where kind = 'unmapped_product' and cve_id = cve and resolved_at is null
$$;

-- Builds a minimal valid catalog payload for vendors mpav and mpaw (+ optional multi_product_aliases / extra aliases on mpap1 / out_of_scope on mpav).
create function pg_temp.cat(
  p_multi jsonb default '[]'::jsonb,
  p_extra_aliases jsonb default '[]'::jsonb,
  p_oos jsonb default '[]'::jsonb
) returns jsonb
language sql as $$
  select jsonb_build_array(
    jsonb_build_object(
      'vendor', jsonb_build_object(
        'slug', 'mpav', 'name', 'MPA Vendor', 'status', 'pilot', 'profile', 'generic',
        'own_filers', '[]'::jsonb, 'own_filer_org_ids', '[]'::jsonb),
      'products', jsonb_build_array(
        jsonb_build_object('slug', 'mpap1', 'name', 'MPA P1', 'kind', 'os', 'reviewed', true, 'platforms', '[]'::jsonb,
          'aliases', jsonb_build_array(jsonb_build_object('source', 'cna', 'vendor', 'MPA Vendor', 'product', 'MPA P1')) || p_extra_aliases),
        jsonb_build_object('slug', 'mpap2', 'name', 'MPA P2', 'kind', 'os', 'reviewed', true, 'platforms', '[]'::jsonb,
          'aliases', jsonb_build_array(jsonb_build_object('source', 'cna', 'vendor', 'MPA Vendor', 'product', 'MPA P2'))),
        jsonb_build_object('slug', 'mpap3', 'name', 'MPA P3', 'kind', 'os', 'reviewed', true, 'platforms', '[]'::jsonb,
          'aliases', jsonb_build_array(jsonb_build_object('source', 'cna', 'vendor', 'MPA Vendor', 'product', 'MPA P3')))
      ),
      'out_of_scope', p_oos,
      'multi_product_aliases', p_multi
    ),
    jsonb_build_object(
      'vendor', jsonb_build_object(
        'slug', 'mpaw', 'name', 'MPA Other', 'status', 'pilot', 'profile', 'generic',
        'own_filers', '[]'::jsonb, 'own_filer_org_ids', '[]'::jsonb),
      'products', jsonb_build_array(
        jsonb_build_object('slug', 'mpaq1', 'name', 'MPA Q1', 'kind', 'os', 'reviewed', true, 'platforms', '[]'::jsonb,
          'aliases', jsonb_build_array(jsonb_build_object('source', 'cna', 'vendor', 'MPA Other', 'product', 'MPA Q1')))
      )
    )
  )
$$;

-- ------------------------------------------------------------------ table & privileges

select ok(
  (select relrowsecurity from pg_class where oid = 'public.multi_product_aliases'::regclass),
  'P1 public.multi_product_aliases has RLS enabled');
select is(pg_temp.attempt('anon', 'select * from public.multi_product_aliases'), '42501',
  'P2 anon cannot read multi_product_aliases');
select is(pg_temp.attempt('authenticated', 'select * from public.multi_product_aliases'), '42501',
  'P3 authenticated cannot read multi_product_aliases');
select is(pg_temp.attempt('anon', 'select ops.seed_catalog(''[]''::jsonb)'), '42501',
  'P4 anon cannot call ops.seed_catalog');
select is(pg_temp.attempt('service_role', 'select ops.seed_catalog(''[]''::jsonb)'), '42501',
  'P5 service_role cannot call ops.seed_catalog directly');
select is(pg_temp.attempt('service_role', 'select ops.seed_multi_product_aliases(''[]''::jsonb, 12)'), '42501',
  'P6 service_role cannot call ops.seed_multi_product_aliases directly');

-- ------------------------------------------------------------------ seed_catalog atomic & validation (Condition 8)

-- Seed initial vendors (mpav + mpaw) with no multi aliases.
select is(pg_temp.state(format('select public.seed_catalog(%L::jsonb)', pg_temp.cat())), 'ok',
  'S1 seed_catalog accepts an empty multi_product_aliases array');

-- CVE fixtures (published, in-scope).
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select 'CVE-2026-' || (98000 + n), 'since_2024', '{}'::jsonb, repeat('a', 64) from generate_series(1, 8) n;

-- Existing unmapped entry on CVE-2026-98001 for the combined string (with an open unmapped_product issue).
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     default_status, rules, normalizer_version, entry_sha256)
values ('CVE-2026-98001', 'cna', 'MPA Vendor', '  MPA P1, MPA P2  ', pg_temp.vid('mpav'), null, 'unknown',
        '[{"kind": "unspecified", "status": "affected", "parser": "generic:na", "raw": {"version": "N/A"}}]'::jsonb,
        '12', repeat('b', 64));

-- Validation refusals (Condition 8) + atomicity check.
select isnt(pg_temp.state(format('select public.seed_catalog(%L::jsonb)',
  pg_temp.cat('[{"cna_vendor":"MPA Vendor","cna_product":"MPA P1, MPA P2","products":["mpap1"],"evidence":"e","reviewed":"2026-12-29"}]'::jsonb))),
  'ok', 'V1 seed refuses multi_product_aliases with fewer than 2 products');

select isnt(pg_temp.state(format('select public.seed_catalog(%L::jsonb)',
  pg_temp.cat('[{"cna_vendor":"MPA Vendor","cna_product":"MPA P1, MPA P2","products":["mpap1","mpaq1"],"evidence":"e","reviewed":"2026-12-29"}]'::jsonb))),
  'ok', 'V2 seed refuses product slug not in the same vendor file');

select isnt(pg_temp.state(format('select public.seed_catalog(%L::jsonb)',
  pg_temp.cat('[{"cna_vendor":"MPA Vendor","cna_product":"MPA P1, MPA P2","products":["mpap1","mpap1"],"evidence":"e","reviewed":"2026-12-29"}]'::jsonb))),
  'ok', 'V3 seed refuses duplicate product slugs in one row');

select isnt(pg_temp.state(format('select public.seed_catalog(%L::jsonb)',
  pg_temp.cat(
    '[{"cna_vendor":"MPA Vendor","cna_product":"MPA P1, MPA P2","products":["mpap1","mpap2"],"evidence":"e","reviewed":"2026-12-29"}]'::jsonb,
    '[{"source":"cna","vendor":"MPA Vendor","product":"mpa p1, mpa p2"}]'::jsonb))),
  'ok', 'V4 seed refuses collision with a plain CNA alias (case/space insensitive)');

select is((select count(*)::int from public.product_aliases where vendor_id = pg_temp.vid('mpav')), 3,
  'V5 failed multi_product_aliases seed rolls back the colliding plain alias write atomically');

select isnt(pg_temp.state(format('select public.seed_catalog(%L::jsonb)',
  pg_temp.cat(
    '[{"cna_vendor":"MPA Vendor","cna_product":"MPA P1, MPA P2","products":["mpap1","mpap2"],"evidence":"e","reviewed":"2026-12-29"}]'::jsonb,
    '[]'::jsonb,
    '[{"source":"cna","vendor":"MPA Vendor","product":"MPA P1, MPA P2","reason":"excluded"}]'::jsonb))),
  'ok', 'V6 seed refuses collision with an out_of_scope CNA alias');

select isnt(pg_temp.state(format('select public.seed_catalog(%L::jsonb)',
  pg_temp.cat('[{"cna_vendor":"MPA Vendor","cna_product":"MPA P1, MPA P2","products":["mpap1","mpap2"],"evidence":"e","reviewed":"2026-12-29","extra":1}]'::jsonb))),
  'ok', 'V7 seed refuses unknown key on a multi_product_aliases row');

-- ------------------------------------------------------------------ catalog_kev & rev fencing (Condition 6)

create temp table t_rev (k text primary key, rev text);
insert into t_rev values ('before', public.catalog_kev()->>'rev');

select is(pg_temp.state(format('select public.seed_catalog(%L::jsonb)',
  pg_temp.cat('[{"cna_vendor":"MPA Vendor","cna_product":"MPA P1, MPA P2","products":["mpap1","mpap2"],"evidence":"panel 2026-12-29","reviewed":"2026-12-29"}]'::jsonb))),
  'ok', 'S2 seed_catalog writes a valid multi_product_aliases row');

select ok(
  public.catalog_kev()->'multi_product_aliases' @> jsonb_build_array(jsonb_build_object(
    'vendor_id', pg_temp.vid('mpav'),
    'cna_vendor', 'MPA Vendor',
    'cna_product', 'MPA P1, MPA P2',
    'product_ids', jsonb_build_array(pg_temp.pid('mpap1'), pg_temp.pid('mpap2')))),
  'K1 catalog_kev returns multi_product_aliases row');

select is(
  (select string_agg(k, ',' order by k)
     from jsonb_object_keys((select m from jsonb_array_elements(public.catalog_kev()->'multi_product_aliases') m
                              where m->>'cna_product' = 'MPA P1, MPA P2')) k),
  'cna_product,cna_vendor,product_ids,vendor_id',
  'K2 catalog_kev multi_product_aliases row carries no free text (evidence/reviewed omitted)');

select isnt(public.catalog_kev()->>'rev', (select rev from t_rev where k = 'before'),
  'K3 catalog_kev.rev changes when multi_product_aliases changes (Condition 6)');

select is((select normalizer_version from public.affected_entries where cve_id = 'CVE-2026-98001'),
  'multi_product_alias', 'S3 adding a multi_product_aliases row marks matching stored CVE entries stale');

select is((select count(*)::int from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-98001' and status = 'pending'),
  1, 'S4 adding a multi_product_aliases row queues renormalize_cve for matching CVE');

-- ------------------------------------------------------------------ marker, trigger & Condition 9 issue resolution

-- CVE-2026-98001 had an open unmapped_product issue from its unmapped entry above.
select is(pg_temp.issues('CVE-2026-98001'), 1, 'I1 CVE-2026-98001 starts with 1 open unmapped_product issue');

-- Simulate worker re-parse replacing the unmapped entry with two multi-product copies (case/space variant product_raw, Condition 5).
delete from public.affected_entries where cve_id = 'CVE-2026-98001';
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     default_status, rules, normalizer_version, entry_sha256)
values
  ('CVE-2026-98001', 'cna', 'MPA Vendor', '  mpa p1, mpa p2  ', pg_temp.vid('mpav'), pg_temp.pid('mpap1'), 'unknown',
   '[{"kind": "unspecified", "status": "affected", "parser": "generic:na", "raw": {"version": "N/A"}}]'::jsonb, '12', repeat('c', 64)),
  ('CVE-2026-98001', 'cna', 'MPA Vendor', '  mpa p1, mpa p2  ', pg_temp.vid('mpav'), pg_temp.pid('mpap2'), 'unknown',
   '[{"kind": "unspecified", "status": "affected", "parser": "generic:na", "raw": {"version": "N/A"}}]'::jsonb, '12', repeat('c', 64));

select is(
  (select array_agg(product_id order by product_id) from public.affected_entries where cve_id = 'CVE-2026-98001'),
  array[pg_temp.pid('mpap1'), pg_temp.pid('mpap2')],
  'T1 resolve trigger keeps multi-product copies on alias_key match (Condition 5)');

select is(pg_temp.issues('CVE-2026-98001'), 0,
  'T2 resolve trigger resolves open unmapped_product issue when multi-product copies are written (Condition 9)');

-- Negative control: an unlisted product (mpap3) on the same string loses its product and opens an issue.
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     default_status, rules, normalizer_version, entry_sha256)
values ('CVE-2026-98002', 'cna', 'MPA Vendor', 'MPA P1, MPA P2', pg_temp.vid('mpav'), pg_temp.pid('mpap3'), 'unknown',
        '[{"kind": "unspecified"}]'::jsonb, '12', repeat('d', 64));

select is((select product_id from public.affected_entries where cve_id = 'CVE-2026-98002'), null::bigint,
  'T3 unlisted product on multi-product string is nulled by trigger');
select is(pg_temp.issues('CVE-2026-98002'), 1,
  'T4 unlisted product on multi-product string opens unmapped_product issue');

-- Negative control: wrong vendor (mpaw) with same string is nulled.
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     default_status, rules, normalizer_version, entry_sha256)
values ('CVE-2026-98003', 'cna', 'MPA Other', 'MPA P1, MPA P2', pg_temp.vid('mpaw'), pg_temp.pid('mpaq1'), 'unknown',
        '[{"kind": "unspecified"}]'::jsonb, '12', repeat('e', 64));

select is((select product_id from public.affected_entries where cve_id = 'CVE-2026-98003'), null::bigint,
  'T5 same product string under another vendor is not matched');

-- ------------------------------------------------------------------ 2026-12-29 panel: issue-dedup invariant

-- CVE-2026-98004: gate fails (readable rules) -> ingest writes product_id = null, then writes inert-row issue.
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     default_status, rules, normalizer_version, entry_sha256)
values ('CVE-2026-98004', 'cna', 'MPA Vendor', 'MPA P1, MPA P2', pg_temp.vid('mpav'), null, 'unknown',
        '[{"kind": "exact", "value": "1.0", "status": "affected", "parser": "generic:exact", "raw": {"version": "1.0"}}]'::jsonb,
        '12', repeat('f', 64));
insert into public.ingest_issues (kind, cve_id, vendor_raw, product_raw, raw_value)
values ('unmapped_product', 'CVE-2026-98004', 'MPA Vendor', 'MPA P1, MPA P2', 'multi-product alias did not apply: rules parse');

select is(pg_temp.issues('CVE-2026-98004'), 1,
  'D1 inert multi-product row leaves exactly 1 open unmapped_product issue (no blank + message duplicate)');
select is((select raw_value from public.ingest_issues where kind = 'unmapped_product' and cve_id = 'CVE-2026-98004' and resolved_at is null),
  'multi-product alias did not apply: rules parse',
  'D2 the kept open issue carries the inert-row explanation');

-- Reverse order (CVE-2026-98005): inert-row issue already open, then entry re-inserted with product_id = null.
insert into public.ingest_issues (kind, cve_id, vendor_raw, product_raw, raw_value)
values ('unmapped_product', 'CVE-2026-98005', 'MPA Vendor', 'MPA P1, MPA P2', 'multi-product alias did not apply: rules parse');
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     default_status, rules, normalizer_version, entry_sha256)
values ('CVE-2026-98005', 'cna', 'MPA Vendor', 'MPA P1, MPA P2', pg_temp.vid('mpav'), null, 'unknown',
        '[{"kind": "exact", "value": "1.0", "status": "affected", "parser": "generic:exact", "raw": {"version": "1.0"}}]'::jsonb,
        '12', repeat('f', 64));

select is(pg_temp.issues('CVE-2026-98005'), 1,
  'D3 reverse order (issue before entry) also leaves exactly 1 open unmapped_product issue');

-- Rewrites as the ingest writers do them: entries replaced first, then the issue upserted, and the upsert only
-- moves last_seen_at. An entry that stays unmapped must keep its open issue on every rewrite, because the
-- publisher lists unmapped strings from open issues only.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select 'CVE-2026-' || n, 'since_2024', '{}'::jsonb, repeat('a', 64) from generate_series(98101, 98105) n;

-- shape: 'rc' = readable entry, then copies; 'cr' = copies, then readable; 'r' = readable only; 'c' = copies only.
create function pg_temp.rewrite(cve text, shape text, product text default 'MPA P1, MPA P2') returns void
language plpgsql as $$
begin
  delete from public.affected_entries where cve_id = cve;
  insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                       default_status, rules, normalizer_version, entry_sha256)
  select cve, 'cna', 'MPA Vendor', product, pg_temp.vid('mpav'), x.pid, 'unknown', x.rules, '12', repeat('b', 64)
    from (select 1 as o, null::bigint as pid,
                 '[{"kind": "exact", "value": "1.0", "status": "affected", "parser": "generic:exact", "raw": {"version": "1.0"}}]'::jsonb as rules
           where shape in ('rc', 'cr', 'r')
          union all
          select case when shape = 'cr' then 0 else 2 end, p,
                 '[{"kind": "unspecified", "status": "affected", "parser": "generic:na", "raw": {"version": "N/A"}}]'::jsonb
            from unnest(array[pg_temp.pid('mpap1'), pg_temp.pid('mpap2')]) p
           where shape in ('rc', 'cr', 'c')) x
   order by x.o;
  if shape <> 'c' then
    insert into public.ingest_issues (kind, cve_id, vendor_raw, product_raw, raw_value)
    values ('unmapped_product', cve, 'MPA Vendor', product, 'multi-product alias did not apply: rules parse')
    on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
    do update set last_seen_at = pg_catalog.now();
  end if;
end;
$$;

select pg_temp.rewrite('CVE-2026-98101', 'rc');
select is(pg_temp.issues('CVE-2026-98101'), 1, 'D4 readable entry beside copies: the first write has 1 open issue');
select pg_temp.rewrite('CVE-2026-98101', 'rc');
select is(pg_temp.issues('CVE-2026-98101'), 1, 'D5 readable entry before copies: a rewrite keeps 1 open issue');
select pg_temp.rewrite('CVE-2026-98102', 'cr');
select pg_temp.rewrite('CVE-2026-98102', 'cr');
select is(pg_temp.issues('CVE-2026-98102'), 1, 'D6 copies before readable entry: a rewrite keeps 1 open issue');
select pg_temp.rewrite('CVE-2026-98103', 'r');
select pg_temp.rewrite('CVE-2026-98103', 'c');
select is(pg_temp.issues('CVE-2026-98103'), 0, 'D7 inert, then applied: no open issue');
select pg_temp.rewrite('CVE-2026-98103', 'r');
select is(pg_temp.issues('CVE-2026-98103'), 1, 'D8 inert, applied, inert again: 1 open issue');

-- A plain alias maps the string: a late inert message must not reopen a resolved issue.
select pg_temp.rewrite('CVE-2026-98104', 'r', 'MPA P3');
select is(pg_temp.issues('CVE-2026-98104'), 0, 'D9 a string a plain alias maps gets no open issue');
select pg_temp.rewrite('CVE-2026-98104', 'r', 'MPA P3');
select is(pg_temp.issues('CVE-2026-98104'), 0, 'D10 a rewrite does not reopen it');

-- Strings that differ only in case or outer whitespace are one string (ops.alias_key), so they share one issue.
select pg_temp.rewrite('CVE-2026-98105', 'r');
select pg_temp.rewrite('CVE-2026-98105', 'r', ' mpa p1, MPA P2 ');
select is(pg_temp.issues('CVE-2026-98105'), 1, 'D11 a whitespace change while inert keeps 1 open issue');
select pg_temp.rewrite('CVE-2026-98105', 'c');
select pg_temp.rewrite('CVE-2026-98105', 'r', ' mpa p1, MPA P2 ');
select is(pg_temp.issues('CVE-2026-98105'), 1, 'D12 a whitespace variant reopens the string''s resolved issue');

-- unmapped_over_24h counts from first_seen_at. A mixed record's rewrite resolves and reopens its issue in one
-- transaction, which must not restart the age; an issue resolved by an earlier write starts again.
update public.ingest_issues set first_seen_at = now() - interval '3 days', alerted_at = now() - interval '2 days'
 where cve_id in ('CVE-2026-98101', 'CVE-2026-98102') and resolved_at is null;
select pg_temp.rewrite('CVE-2026-98101', 'rc');
select pg_temp.rewrite('CVE-2026-98102', 'cr');
select is(
  (select count(*)::int from public.ingest_issues
    where cve_id in ('CVE-2026-98101', 'CVE-2026-98102') and resolved_at is null
      and first_seen_at = now() - interval '3 days' and alerted_at = now() - interval '2 days'),
  2, 'D13 a mixed record''s rewrite keeps the issue''s age and alert time');
select pg_temp.rewrite('CVE-2026-98103', 'c');
update public.ingest_issues set first_seen_at = now() - interval '3 days', alerted_at = now() - interval '2 days',
                                resolved_at = now() - interval '1 day'
 where cve_id = 'CVE-2026-98103';
select pg_temp.rewrite('CVE-2026-98103', 'r');
select is(
  (select count(*)::int from public.ingest_issues
    where cve_id = 'CVE-2026-98103' and resolved_at is null and first_seen_at = now() and alerted_at is null),
  1, 'D14 an issue resolved by an earlier write starts a new age when it reopens');

-- ------------------------------------------------------------------ alias_reconcile sweep & narrowing (Condition 10)

select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'R1 alias_reconcile runs cleanly');

select is(
  (select array_agg(product_id order by product_id) from public.affected_entries where cve_id = 'CVE-2026-98001'),
  array[pg_temp.pid('mpap1'), pg_temp.pid('mpap2')],
  'R2 sweep leaves multi-product copies alone (Condition 10)');
select is(pg_temp.issues('CVE-2026-98001'), 0,
  'R3 sweep opens no issue for valid multi-product copies');
select is(pg_temp.issues('CVE-2026-98004'), 1,
  'R4 sweep keeps single open inert-row issue on gate-failing CVE');

-- Narrow the row: replace mpap2 with mpap3 (so mpap2 is no longer listed).
select is(pg_temp.state(format('select public.seed_catalog(%L::jsonb)',
  pg_temp.cat('[{"cna_vendor":"MPA Vendor","cna_product":"MPA P1, MPA P2","products":["mpap1","mpap3"],"evidence":"narrowed","reviewed":"2026-12-29"}]'::jsonb))),
  'ok', 'R5 seed_catalog narrows multi_product_aliases row (mpap2 -> mpap3)');

select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'R6 alias_reconcile runs after narrowing');

select is(
  (select count(*)::int from public.affected_entries where cve_id = 'CVE-2026-98001' and product_id = pg_temp.pid('mpap1')),
  1, 'R7 sweep keeps remaining listed product copy (mpap1)');
select is(
  (select count(*)::int from public.affected_entries where cve_id = 'CVE-2026-98001' and product_id is null),
  1, 'R8 sweep nulls the narrowed-out copy (mpap2 -> null, Condition 10)');
select is(pg_temp.issues('CVE-2026-98001'), 1,
  'R9 sweep opens an unmapped_product issue for the narrowed-out copy (Condition 10)');

-- Removing the row completely clears multi_product_aliases and restores catalog_kev.rev.
select is(pg_temp.state(format('select public.seed_catalog(%L::jsonb)', pg_temp.cat('[]'::jsonb))),
  'ok', 'R10 seed_catalog removes multi_product_aliases when empty');
select is(public.catalog_kev()->>'rev', (select rev from t_rev where k = 'before'),
  'R11 catalog_kev.rev returns to baseline once row is removed');

-- Lock order check (same invariant as 0024/0026): lock 24001 after row writes, before marker update.
create function pg_temp.before(fn text, a text, b text) returns boolean
language sql as $$
  select strpos(s, a) > 0 and strpos(s, b) > strpos(s, a)
    from (select prosrc as s from pg_proc where oid = to_regprocedure(fn)) x
$$;
select ok(pg_temp.before('ops.seed_multi_product_aliases(jsonb, bigint)', 'insert into public.multi_product_aliases', 'pg_advisory_xact_lock(24001)')
      and pg_temp.before('ops.seed_multi_product_aliases(jsonb, bigint)', 'pg_advisory_xact_lock(24001)', 'set normalizer_version = ''multi_product_alias'''),
  'R12 seed_multi_product_aliases takes lock 24001 after row writes and before marking entries');

select * from finish();

rollback;
