-- KEV attributions (pgTAP, run by `supabase test db`). Migration 0024 is the thing
-- under test (D-13, D-47, D-48, 2026-12-14):
--   * public.kev_attributions is deny by default (rule 4): RLS on, no policies,
--     nothing for anon or authenticated.
--   * public.catalog_kev() is executable by service_role only and returns the KEV
--     ids and the attribution rows.
--   * An entry a row covers (same CVE, vendor, both CNA strings, a listed product)
--     keeps its product_id through the 0011 resolve trigger, an alias change and
--     ops.alias_reconcile(), with no unmapped_product issue.
--   * Any other entry behaves as before (no alias: product_id null and an open issue).
--   * A stale-attribution issue ("attribution no longer matches CNA data...") is never
--     resolved automatically: not by the sweep (orphan or not), not by an aliased
--     entry, not at its own insert.
--   * seed_catalog refuses a malformed row and a CVE listed twice, writes exactly the
--     files' rows (product ids in row order), and marks the stored in-scope record of
--     each inserted, changed or removed row stale (normalizer_version 'kev_attribution')
--     with a renormalize_cve job, so the change reaches it.
--   * public.renormalize_cve_descope (service_role only) keeps a record whose re-parse
--     is out of scope with in_scope 'none' and no entries, writes its issues and queues
--     its vendors' publish jobs.
-- Own vendor q2kv, products q2kp1 to q2kp3, CVE ids CVE-2026-950xx. One transaction,
-- rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(94);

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

-- A stored KEV record (created if needed) with one CNA entry of vendor q2kv,
-- written as postgres, so the 0011 before-insert trigger runs on it.
create function pg_temp.ent(cve text, vraw text, praw text, prod text) returns void
language plpgsql as $$
begin
  insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
  values (cve, 'kev', '{}'::jsonb, repeat('a', 64)) on conflict (cve_id) do nothing;
  insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                       rules, normalizer_version, entry_sha256)
  values (cve, 'cna', vraw, praw, pg_temp.vid('q2kv'), pg_temp.pid(prod),
          '[{"kind": "unspecified"}]'::jsonb, 'q2k', repeat('b', 64));
end;
$$;

-- An unmapped_product issue as ingest writes it (raw_value '' for a plain one).
create function pg_temp.iss(cve text, vraw text, praw text, raw_value text) returns void
language sql as $$
  insert into public.ingest_issues (kind, cve_id, vendor_raw, product_raw, raw_value)
  values ('unmapped_product', cve, vraw, praw, raw_value);
$$;

-- The products of a CVE's entries, by slug, in entry order ('null' for none).
create function pg_temp.products_of(cve text) returns text
language sql as $$
  select coalesce(string_agg(coalesce(p.slug, 'null'), ',' order by e.id), '(none)')
    from public.affected_entries e left join public.products p on p.id = e.product_id
   where e.cve_id = cve
$$;

create function pg_temp.open_n(cve text) returns int
language sql as $$
  select count(*)::int from public.ingest_issues
   where cve_id = cve and kind = 'unmapped_product' and resolved_at is null
$$;

create function pg_temp.stale_open(cve text) returns int
language sql as $$
  select count(*)::int from public.ingest_issues
   where cve_id = cve and kind = 'unmapped_product' and resolved_at is null
     and raw_value like 'attribution no longer matches CNA data%'
$$;

-- ------------------------------------------------------------------ fixtures

insert into public.vendors (slug, name) values ('q2kv', 'Q2K Vendor');
insert into public.products (vendor_id, slug, name) values
  (pg_temp.vid('q2kv'), 'q2kp1', 'Q2K P1'),
  (pg_temp.vid('q2kv'), 'q2kp2', 'Q2K P2'),
  (pg_temp.vid('q2kv'), 'q2kp3', 'Q2K P3');
insert into public.product_aliases (vendor_id, product_id, source, vendor_string, product_string)
values (pg_temp.vid('q2kv'), pg_temp.pid('q2kp3'), 'cna', 'Q2K', 'Q2K Aliased');

-- 95001: n/a / n/a on p1 and p2. 95003: pinned to "Q2K Foo" on p1.
insert into public.kev_attributions (cve_id, vendor_id, assigner_org_id, cna_vendor, cna_product, product_ids, basis, reviewed)
values ('CVE-2026-95001', pg_temp.vid('q2kv'), '11111111-1111-4111-8111-111111111111', 'n/a', 'n/a',
        array[pg_temp.pid('q2kp1'), pg_temp.pid('q2kp2')], 'Q2K Vendor P1 and P2', '2026-12-14'),
       ('CVE-2026-95003', pg_temp.vid('q2kv'), '11111111-1111-4111-8111-111111111111', 'Q2K', 'Q2K Foo',
        array[pg_temp.pid('q2kp1')], 'Q2K Vendor Foo', '2026-12-14');

insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-95001', 'kev', '{}'::jsonb, repeat('a', 64));
insert into public.cve_signals (cve_id, kev_added) values ('CVE-2026-95001', '2026-12-01');

-- ------------------------------------------------------ deny by default (rule 4)

select has_table('public', 'kev_attributions', 'public.kev_attributions exists');

select ok((select relrowsecurity from pg_class where oid = 'public.kev_attributions'::regclass),
  'row-level security is on for kev_attributions');

select is_empty($$ select policyname from pg_policies where schemaname = 'public' and tablename = 'kev_attributions' $$,
  'kev_attributions has no policy');

select is_empty($$
  select r.r || ' ' || p.p
    from (values ('anon'), ('authenticated')) r (r)
   cross join (values ('select'), ('insert'), ('update'), ('delete'), ('truncate'), ('references'), ('trigger')) p (p)
   where has_table_privilege(r.r, 'public.kev_attributions'::regclass, p.p)
$$, 'anon and authenticated have no privilege on kev_attributions');

select is(pg_temp.attempt('anon', 'select 1 from public.kev_attributions limit 1'), '42501',
  'anon select on kev_attributions fails with 42501');
select is(pg_temp.attempt('authenticated', 'select 1 from public.kev_attributions limit 1'), '42501',
  'authenticated select on kev_attributions fails with 42501');
select is(pg_temp.attempt('anon', $q$delete from public.kev_attributions where cve_id = 'CVE-2026-95001'$q$), '42501',
  'anon delete on kev_attributions fails with 42501');
select is((select count(*)::int from public.kev_attributions where cve_id like 'CVE-2026-9500%'), 2,
  'the attribution rows are still there after the attempts');

-- ------------------------------------------------------------------ catalog_kev

select has_function('public', 'catalog_kev', array[]::text[], 'public.catalog_kev() exists');

select results_eq($$
  select distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure('public.catalog_kev()')),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure('public.catalog_kev()'))))) a
   where a.privilege_type = 'EXECUTE'
   order by 1
$$, $$ values ('postgres'), ('service_role') $$,
  'catalog_kev is executable by its owner and service_role only');

select is(pg_temp.attempt('anon', 'select public.catalog_kev()'), '42501', 'anon calling catalog_kev fails with 42501');
select is(pg_temp.attempt('authenticated', 'select public.catalog_kev()'), '42501', 'authenticated calling catalog_kev fails with 42501');
-- It runs as the caller, so this also proves service_role can read what it reads.
select is(pg_temp.attempt('service_role', 'select public.catalog_kev()'), 'ok', 'service_role can call catalog_kev');

select ok(public.catalog_kev()->'kev_ids' @> '["CVE-2026-95001"]'::jsonb,
  'catalog_kev lists a stored record with kev_added set in kev_ids');

select ok(public.catalog_kev()->'attributions' @> jsonb_build_array(jsonb_build_object(
    'vendor_id', pg_temp.vid('q2kv'), 'cve_id', 'CVE-2026-95001',
    'assigner_org_id', '11111111-1111-4111-8111-111111111111',
    'cna_vendor', 'n/a', 'cna_product', 'n/a',
    'product_ids', jsonb_build_array(pg_temp.pid('q2kp1'), pg_temp.pid('q2kp2')))),
  'catalog_kev returns the attribution row with its pins and product ids in order');

-- 0026 folds the override rows into rev; 0033 folds multi_product_aliases into rev.
select is(public.catalog_kev()->>'rev', md5((public.catalog_kev()->'attributions')::text || (public.catalog_kev()->'overrides')::text || (public.catalog_kev()->'multi_product_aliases')::text),
  'R1 catalog_kev returns rev, the md5 of its attribution, override and multi-product alias rows');

select results_eq($$
  select distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure('ops.entry_attributed(text, bigint, text, text, bigint)')),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure('ops.entry_attributed(text, bigint, text, text, bigint)'))))) a
   where a.privilege_type = 'EXECUTE'
   order by 1
$$, $$ values ('postgres') $$,
  'ops.entry_attributed is executable by its owner only');

-- --------------------------------------------------------- table constraints

select is(pg_temp.state($q$insert into public.kev_attributions (cve_id, vendor_id, assigner_org_id, cna_vendor, cna_product, product_ids, basis, reviewed)
  values ('CVE-2026-95009', pg_temp.vid('q2kv'), '11111111-1111-4111-8111-111111111111', 'n/a', 'n/a', '{}', 'x', '2026-12-14')$q$),
  '23514', 'a row with no product is refused');
select is(pg_temp.state($q$insert into public.kev_attributions (cve_id, vendor_id, assigner_org_id, cna_vendor, cna_product, product_ids, basis, reviewed)
  values ('CVE-2026-95009', pg_temp.vid('q2kv'), '11111111-1111-4111-8111-111111111111', 'n/a', 'n/a', array[1::bigint], ' ', '2026-12-14')$q$),
  '23514', 'a row with a blank basis is refused');

-- ------------------------------------------ attributed entries keep their product

select pg_temp.ent('CVE-2026-95001', 'n/a', 'n/a', 'q2kp1');
select pg_temp.ent('CVE-2026-95001', 'n/a', 'n/a', 'q2kp2');

select is(pg_temp.products_of('CVE-2026-95001'), 'q2kp1,q2kp2',
  'the resolve trigger keeps the products of two attributed entries (no alias for "n/a")');
select is(pg_temp.open_n('CVE-2026-95001'), 0, 'no unmapped_product issue is opened for an attributed entry');

-- A product the row does not list is not attributed: the trigger nulls it and opens an issue.
select pg_temp.ent('CVE-2026-95001', 'n/a', 'n/a', 'q2kp3');
select is(pg_temp.products_of('CVE-2026-95001'), 'q2kp1,q2kp2,null',
  'an entry on a product the row does not list goes through the alias path (null, no alias)');
select is(pg_temp.open_n('CVE-2026-95001'), 1, 'and that entry gets an open unmapped_product issue');
delete from public.affected_entries where cve_id = 'CVE-2026-95001' and product_id is null;
delete from public.ingest_issues where cve_id = 'CVE-2026-95001';

-- A CNA product string other than the pin is not attributed either.
select pg_temp.ent('CVE-2026-95003', 'Q2K', 'Q2K Bar', 'q2kp1');
select is(pg_temp.products_of('CVE-2026-95003'), 'null',
  'an entry whose CNA product differs from the row''s pin is not attributed (null, no alias)');
select is(pg_temp.open_n('CVE-2026-95003'), 1, 'and it gets an open unmapped_product issue');

-- A normal entry with no row behaves as before: aliased maps, unaliased is null with an issue.
select pg_temp.ent('CVE-2026-95002', 'Q2K', 'Q2K Aliased', 'q2kp1');
select pg_temp.ent('CVE-2026-95002', 'Q2K', 'Q2K Unknown', 'q2kp1');
select is(pg_temp.products_of('CVE-2026-95002'), 'q2kp3,null',
  'with no row, an aliased entry takes the alias''s product and an unaliased one is null');
select is(pg_temp.open_n('CVE-2026-95002'), 1, 'with no row, the unaliased entry has one open issue');

-- ------------------------------------------------------------- alias changes

-- The lint refuses an alias for a row's cna_product; the database still leaves the
-- attributed entries alone if one appears and goes.
insert into public.product_aliases (vendor_id, product_id, source, vendor_string, product_string)
values (pg_temp.vid('q2kv'), pg_temp.pid('q2kp3'), 'cna', 'n/a', 'n/a');
select is(pg_temp.products_of('CVE-2026-95001'), 'q2kp1,q2kp2',
  'an alias added for the pinned string does not move the attributed entries');
delete from public.product_aliases where vendor_id = pg_temp.vid('q2kv') and product_string = 'n/a';
select is(pg_temp.products_of('CVE-2026-95001'), 'q2kp1,q2kp2',
  'removing that alias does not null the attributed entries');
select is(pg_temp.open_n('CVE-2026-95001'), 0, 'and opens no issue for them');

-- ------------------------------------------------------------ stale issues

-- 95004: out of scope, no entry at all (an orphan to the sweep). 95005: a plain
-- orphan issue, the control that proves the sweep resolves orphans.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-95004', 'none', '{}'::jsonb, repeat('a', 64)),
       ('CVE-2026-95005', 'kev', '{}'::jsonb, repeat('a', 64));
select pg_temp.iss('CVE-2026-95004', 'n/a', 'n/a', 'attribution no longer matches CNA data: cna_product');
select pg_temp.iss('CVE-2026-95005', 'Q2K', 'Q2K Gone', '');
select is(pg_temp.stale_open('CVE-2026-95004'), 1, 'a stale-attribution issue with no entry is open at insert');

-- 95006: a stale issue and a plain one on a key an aliased entry then arrives for.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-95006', 'kev', '{}'::jsonb, repeat('a', 64));
select pg_temp.iss('CVE-2026-95006', 'Q2K', 'Q2K Aliased', 'attribution no longer matches CNA data: cna_vendor');
select pg_temp.iss('CVE-2026-95006', 'Q2K', 'Q2K Aliased', '');
select pg_temp.ent('CVE-2026-95006', 'Q2K', 'Q2K Aliased', null);
select is(pg_temp.products_of('CVE-2026-95006'), 'q2kp3', 'the aliased entry maps');
select is(pg_temp.stale_open('CVE-2026-95006'), 1,
  'an aliased entry arriving does not resolve a stale-attribution issue on its key');
select is(pg_temp.open_n('CVE-2026-95006'), 1, 'it resolves only the plain issue on that key');

-- 95002 already has an aliased "Q2K Aliased" entry: a stale issue inserted on that key
-- stays open, where a plain one is born resolved.
select pg_temp.iss('CVE-2026-95002', 'Q2K', 'Q2K Aliased', 'attribution no longer matches CNA data: rules parse');
select is(pg_temp.stale_open('CVE-2026-95002'), 1,
  'a stale-attribution issue inserted on an aliased key is not born resolved');
select pg_temp.iss('CVE-2026-95002', 'Q2K', 'Q2K Aliased', '');
select is((select resolved_at is not null from public.ingest_issues
            where cve_id = 'CVE-2026-95002' and product_raw = 'Q2K Aliased' and raw_value = ''), true,
  'a plain issue inserted on an aliased key is born resolved (unchanged)');

-- ------------------------------------------------------------- the sweep

select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'ops.alias_reconcile() runs');
select is(pg_temp.products_of('CVE-2026-95001'), 'q2kp1,q2kp2', 'the sweep leaves the attributed entries'' products');
select is(pg_temp.open_n('CVE-2026-95001'), 0, 'the sweep opens no issue for an attributed entry');
select is(pg_temp.open_n('CVE-2026-95005'), 0, 'the sweep resolves a plain orphan issue (control)');
select is(pg_temp.stale_open('CVE-2026-95004'), 1, 'the sweep does not resolve a stale-attribution orphan issue');
select is(pg_temp.stale_open('CVE-2026-95006') + pg_temp.stale_open('CVE-2026-95002'), 2,
  'the sweep does not resolve stale-attribution issues on aliased keys');

-- ------------------------------------------------------- seed_catalog backstop

-- One vendor file: these raise before anything is written.
create function pg_temp.seed_file(rows jsonb) returns jsonb
language sql as $$
  select jsonb_build_object(
    'vendor', jsonb_build_object('slug', 'q2kv', 'name', 'Q2K Vendor', 'profile', 'generic', 'status', 'pilot', 'own_filers', '[]'::jsonb),
    'products', jsonb_build_array(jsonb_build_object('slug', 'q2kp1', 'name', 'Q2K P1', 'kind', null, 'reviewed', true,
      'platforms', '[]'::jsonb, 'aliases', jsonb_build_array(jsonb_build_object('source', 'cna', 'vendor', 'Q2K', 'product', 'Q2K P1')))),
    'kev_attributions', rows)
$$;

select throws_like(
  format('select public.seed_catalog(%L::jsonb)', jsonb_build_array(pg_temp.seed_file(jsonb_build_array(jsonb_build_object(
    'cve_id', 'CVE-2026-95001', 'assigner_org_id', '11111111-1111-4111-8111-111111111111', 'cna_vendor', 'n/a',
    'cna_product', 'n/a', 'products', jsonb_build_array('q2kp9'), 'basis', 'x', 'reviewed', '2026-12-14'))))),
  '%products not in this vendor file: q2kp9%',
  'seed_catalog refuses an attribution row naming a product not in its vendor file');

select throws_like(
  format('select public.seed_catalog(%L::jsonb)', jsonb_build_array(pg_temp.seed_file(jsonb_build_array(jsonb_build_object(
    'cve_id', 'CVE-2026-95001', 'assigner_org_id', '11111111-1111-4111-8111-111111111111', 'cna_vendor', 'n/a',
    'cna_product', '', 'products', jsonb_build_array('q2kp1'), 'basis', 'x', 'reviewed', '2026-12-14'))))),
  '%kev_attributions[0]%',
  'seed_catalog refuses an attribution row with an empty cna_product');

-- ------------------------------------------------------- seed_catalog writes

-- The whole catalog: vendor q2kv with its three products (each keeps an alias, so the
-- seed deletes none), plus the kev_attributions key when rows is not null.
create function pg_temp.prod(slug text, name text, alias text) returns jsonb
language sql as $$
  select jsonb_build_object('slug', slug, 'name', name, 'kind', null, 'reviewed', true, 'platforms', '[]'::jsonb,
    'aliases', jsonb_build_array(jsonb_build_object('source', 'cna', 'vendor', 'Q2K', 'product', alias)))
$$;
create function pg_temp.cat(rows jsonb) returns jsonb
language sql as $$
  select jsonb_build_array(
    jsonb_build_object(
      'vendor', jsonb_build_object('slug', 'q2kv', 'name', 'Q2K Vendor', 'profile', 'generic', 'status', 'pilot', 'own_filers', '[]'::jsonb),
      'products', jsonb_build_array(pg_temp.prod('q2kp1', 'Q2K P1', 'Q2K P1'), pg_temp.prod('q2kp2', 'Q2K P2', 'Q2K P2'),
                                    pg_temp.prod('q2kp3', 'Q2K P3', 'Q2K Aliased')))
    || case when rows is null then '{}'::jsonb else jsonb_build_object('kev_attributions', rows) end)
$$;
create function pg_temp.arow(cve text, prods text[], cna_product text default 'n/a') returns jsonb
language sql as $$
  select jsonb_build_object('cve_id', cve, 'assigner_org_id', '11111111-1111-4111-8111-111111111111', 'cna_vendor', 'n/a',
    'cna_product', cna_product, 'products', to_jsonb(prods), 'basis', 'Q2K Vendor', 'reviewed', '2026-12-14')
$$;
create function pg_temp.seed(rows jsonb) returns text
language sql as $$ select pg_temp.state(format('select public.seed_catalog(%L::jsonb)', pg_temp.cat(rows))) $$;
-- The table's rows as "cve:slug,slug" in cve order, products in row order.
create function pg_temp.krows() returns text
language sql as $$
  select coalesce(string_agg(k.cve_id || ':' || (select string_agg(p.slug, ',' order by s.n)
                                                   from unnest(k.product_ids) with ordinality s (id, n)
                                                   join public.products p on p.id = s.id), ' ' order by k.cve_id), '(none)')
    from public.kev_attributions k
$$;

select is(pg_temp.seed(jsonb_build_array(pg_temp.arow('CVE-2026-95001', array['q2kp1', 'q2kp2']),
                                         pg_temp.arow('CVE-2026-95010', array['q2kp2', 'q2kp1']))),
  'ok', 'S3a seed_catalog with two attribution rows succeeds');
select is(pg_temp.krows(), 'CVE-2026-95001:q2kp1,q2kp2 CVE-2026-95010:q2kp2,q2kp1',
  'S3b the table holds exactly the files'' rows, product ids in row order (95003, not in the files, is gone)');

select is(pg_temp.seed(jsonb_build_array(pg_temp.arow('CVE-2026-95001', array['q2kp3'], 'Q2K Foo'))),
  'ok', 'S3c re-seeding with one row changed and one removed succeeds');
select is(pg_temp.krows() || ' ' || (select cna_product from public.kev_attributions where cve_id = 'CVE-2026-95001'),
  'CVE-2026-95001:q2kp3 Q2K Foo', 'S3d the changed row is updated and the removed row deleted');

select is(pg_temp.seed(null), 'ok', 'S3e seeding a file with no kev_attributions key succeeds');
select is(pg_temp.krows(), '(none)', 'S3f an absent key leaves no row');

select throws_like(
  format('select public.seed_catalog(%L::jsonb)', pg_temp.cat(jsonb_build_array(
    pg_temp.arow('CVE-2026-95001', array['q2kp1']), pg_temp.arow('CVE-2026-95001', array['q2kp2'])))),
  '%list a CVE more than once: CVE-2026-95001%',
  'S3g seed_catalog refuses a CVE listed twice');

-- ------------------------------------------- descope on re-normalisation (S2)

-- 95030: an in-scope record with one aliased entry at version 6 and a running
-- renormalize_cve job for version 7, as the worker sees it when the CVE left KEV.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-95030', 'kev', '{}'::jsonb, repeat('a', 64));
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
values ('CVE-2026-95030', 'cna', 'Q2K', 'Q2K Aliased', pg_temp.vid('q2kv'), null, '[{"kind": "unspecified"}]'::jsonb, '6', repeat('b', 64));
-- 95031 (for W2): no row, one entry at version 6. Written here, before any entry at 7,
-- because the version floor refuses an entry older than the newest stored one.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-95031', 'kev', '{}'::jsonb, repeat('a', 64));
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
values ('CVE-2026-95031', 'cna', 'Q2K', 'Q2K Aliased', pg_temp.vid('q2kv'), null, '[{"kind": "unspecified"}]'::jsonb, '6', repeat('b', 64));
insert into public.jobs (kind, payload, dedup_key, status, attempts)
values ('renormalize_cve', '{"cve_id": "CVE-2026-95030", "normalizer_version": "7"}', 'renormalize_cve:CVE-2026-95030', 'running', 1);
delete from public.jobs where kind = 'publish_vendor' and dedup_key = 'vendor:q2kv';

create function pg_temp.descope(attempts int, sha text) returns text
language sql as $$
  select pg_temp.state(format(
    'select public.renormalize_cve_descope(%s, %s, %L, %L, %L, %L::jsonb, %L)',
    (select id from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-95030'), attempts, 'CVE-2026-95030', '7', sha,
    '[{"kind": "unmapped_product", "cve_id": "CVE-2026-95030", "vendor_raw": "n/a", "product_raw": "n/a", "raw_value": "attribution no longer matches CNA data: not on KEV"}]',
    public.catalog_kev()->>'rev'))
$$;

select has_function('public', 'renormalize_cve_descope', array['bigint', 'integer', 'text', 'text', 'text', 'jsonb', 'text'],
  'D1 public.renormalize_cve_descope exists');
select is(pg_temp.descope(2, repeat('a', 64)), '22023', 'D2 a wrong claim token is refused (22023)');
select is(pg_temp.descope(1, repeat('c', 64)), '40001', 'D3 a record whose raw changed since it was read is refused (40001)');
select is(pg_temp.products_of('CVE-2026-95030'), 'q2kp3', 'D4 the refused calls changed nothing');
select is((select public.renormalize_cve_descope((select id from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-95030'),
            1, 'CVE-2026-95030', '7', repeat('a', 64),
            '[{"kind": "unmapped_product", "cve_id": "CVE-2026-95030", "vendor_raw": "n/a", "product_raw": "n/a", "raw_value": "attribution no longer matches CNA data: not on KEV"}]'::jsonb,
            public.catalog_kev()->>'rev')),
  1, 'D5 the descope returns 1');
select is(pg_temp.products_of('CVE-2026-95030') || ' ' || (select in_scope from public.cve_records where cve_id = 'CVE-2026-95030'),
  '(none) none', 'D6 the record is kept with in_scope none and no entry');
select is(pg_temp.stale_open('CVE-2026-95030'), 1, 'D7 the issues are written');
select is((select count(*)::int from public.jobs where kind = 'publish_vendor' and status = 'pending' and dedup_key = 'vendor:q2kv'), 1,
  'D8 the vendor it named gets a publish_vendor job');
select is((select public.renormalize_cve_descope((select id from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-95030'),
            1, 'CVE-2026-95030', '7', repeat('a', 64), '[]'::jsonb, public.catalog_kev()->>'rev')),
  0, 'D9 a record already out of scope is a no-op (0)');
select results_eq($$
  select distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end
    from aclexplode(coalesce(
           (select proacl from pg_proc where oid = to_regprocedure('public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text)')),
           acldefault('f', (select proowner from pg_proc where oid = to_regprocedure('public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text)'))))) a
   where a.privilege_type = 'EXECUTE'
   order by 1
$$, $$ values ('postgres'), ('service_role') $$,
  'D10 renormalize_cve_descope is executable by its owner and service_role only');

-- 95032: ingest already rewrote every entry at the job's version (it found the record in
-- scope), so the descope leaves it.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-95032', 'kev', '{}'::jsonb, repeat('a', 64));
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
values ('CVE-2026-95032', 'cna', 'Q2K', 'Q2K Aliased', pg_temp.vid('q2kv'), null, '[{"kind": "unspecified"}]'::jsonb, '7', repeat('b', 64));
insert into public.jobs (kind, payload, dedup_key, status, attempts)
values ('renormalize_cve', '{"cve_id": "CVE-2026-95032", "normalizer_version": "7"}', 'renormalize_cve:CVE-2026-95032', 'running', 1);
select is((select public.renormalize_cve_descope((select id from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-95032'),
            1, 'CVE-2026-95032', '7', repeat('c', 64), '[]'::jsonb, public.catalog_kev()->>'rev')),
  0, 'D11 a record whose entries ingest already rewrote at the job''s version is left (0), even with another raw_sha256');
select is(pg_temp.products_of('CVE-2026-95032') || ' ' || (select in_scope from public.cve_records where cve_id = 'CVE-2026-95032'),
  'q2kp3 kev', 'D12 that record stays in scope with its entry');

-- ------------------------------------------- a row change re-parses its record (S1)

-- 95020 and 95022: in-scope records with entries at version 7. 95021: out of scope.
-- 95023: withdrawn, with an entry at 7 (0012 never re-normalises a withdrawn record).
-- 95031 (written above at version 6, no row): the job's version must be the highest
-- stored one (7), not the lowest.
-- (95001's entries were marked by the S3a seed above, which changed its row; that is
-- the marker working, not a leak.)
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-95020', 'kev', '{}'::jsonb, repeat('a', 64)),
       ('CVE-2026-95021', 'none', '{}'::jsonb, repeat('a', 64)),
       ('CVE-2026-95022', 'kev', '{}'::jsonb, repeat('a', 64));
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256, state, withdrawn_at)
values ('CVE-2026-95023', 'kev', '{}'::jsonb, repeat('a', 64), 'withdrawn', now());
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
select c, 'cna', 'Q2K', 'Q2K Aliased', pg_temp.vid('q2kv'), null, '[{"kind": "unspecified"}]'::jsonb, v, repeat('b', 64)
  from (values ('CVE-2026-95020', '7'), ('CVE-2026-95021', '7'), ('CVE-2026-95022', '7'),
               ('CVE-2026-95023', '7')) x (c, v);

-- Entry versions of a CVE, and its pending renormalize_cve job's version ('-' for none).
create function pg_temp.vers(cve text) returns text
language sql as $$
  select coalesce((select string_agg(distinct normalizer_version, ',') from public.affected_entries where cve_id = cve), '(none)')
      || ' ' || coalesce((select payload->>'normalizer_version' from public.jobs
                           where dedup_key = 'renormalize_cve:' || cve and status = 'pending'), '-')
$$;
create function pg_temp.reset_vers() returns void
language sql as $$
  update public.affected_entries set normalizer_version = '7' where cve_id like 'CVE-2026-9502_';
  delete from public.jobs where dedup_key like 'renormalize_cve:CVE-2026-9502_';
$$;

select is(pg_temp.seed(jsonb_build_array(pg_temp.arow('CVE-2026-95020', array['q2kp1']),
                                         pg_temp.arow('CVE-2026-95021', array['q2kp1']),
                                         pg_temp.arow('CVE-2026-95022', array['q2kp1']),
                                         pg_temp.arow('CVE-2026-95023', array['q2kp1']))),
  'ok', 'W1 seeding four new rows succeeds');
select is(pg_temp.vers('CVE-2026-95020'), 'kev_attribution 7',
  'W2 a new row marks its stored in-scope record''s entries stale and queues a renormalize_cve job at the highest stored version');
select is(pg_temp.vers('CVE-2026-95023'), '7 -', 'W10 a withdrawn record with a new row is not marked or queued');
select pg_temp.reset_vers();

select is(pg_temp.seed(jsonb_build_array(pg_temp.arow('CVE-2026-95020', array['q2kp1', 'q2kp2']),
                                         pg_temp.arow('CVE-2026-95021', array['q2kp1', 'q2kp2']),
                                         pg_temp.arow('CVE-2026-95022', array['q2kp1']))),
  'ok', 'W3 re-seeding with two rows widened succeeds');
select is(pg_temp.vers('CVE-2026-95020'), 'kev_attribution 7', 'W4 a widened row marks its record and queues a re-normalise');
select is(pg_temp.vers('CVE-2026-95021'), '7 -', 'W5 a record out of scope is not marked or queued');
select is(pg_temp.vers('CVE-2026-95022'), '7 -', 'W6 an unchanged row marks nothing');

delete from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-95020';
-- In plpgsql, so the check after the call sees the job it inserted (one SQL statement
-- would read the jobs table from its own start).
create function pg_temp.queued_after(cve text) returns boolean
language plpgsql as $$
declare n integer;
begin
  n := public.queue_renormalize('7', 1000);
  -- 95022 (unchanged row, entries at 7) is the negative control: it must not be queued.
  return n > 0 and exists (select 1 from public.jobs where dedup_key = 'renormalize_cve:' || cve and status = 'pending')
         and not exists (select 1 from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-95022' and status = 'pending');
end;
$$;
select ok(pg_temp.queued_after('CVE-2026-95020'), 'W7 queue_renormalize sees a marked record as stale, and leaves a current one');
select pg_temp.reset_vers();

select is(pg_temp.seed(jsonb_build_array(pg_temp.arow('CVE-2026-95020', array['q2kp1', 'q2kp2']),
                                         pg_temp.arow('CVE-2026-95021', array['q2kp1', 'q2kp2']))),
  'ok', 'W8 re-seeding with one row removed succeeds');
select is(pg_temp.vers('CVE-2026-95022') || ' / ' || pg_temp.vers('CVE-2026-95020'), 'kev_attribution 7 / 7 -',
  'W9 a removed row marks its record; the unchanged ones are left');

select is(pg_temp.seed(jsonb_build_array(pg_temp.arow('CVE-2026-95020', array['q2kp1', 'q2kp2'], 'Q2K Bar'),
                                         pg_temp.arow('CVE-2026-95021', array['q2kp1', 'q2kp2']))),
  'ok', 'W11 re-seeding with only one row''s cna_product changed succeeds');
select is((select cna_product from public.kev_attributions where cve_id = 'CVE-2026-95020') || ' ' || pg_temp.vers('CVE-2026-95020'),
  'Q2K Bar kev_attribution 7', 'W12 a pin-only change updates the row and marks its record');

-- ------------------------------- a write parsed with old attribution rows (r3 S1)

-- Every write built from a parse carries the rev of the rows it parsed with; a seed that
-- changed them since makes it fail (40001) with nothing written, so the seed's marker
-- stays and the job is retried with the new rows. 95034 and 95035: in-scope records
-- whose entries carry the marker, each with a running job for version 7.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-95034', 'kev', '{}'::jsonb, repeat('a', 64)),
       ('CVE-2026-95035', 'kev', '{}'::jsonb, repeat('a', 64));
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
select c, 'cna', 'Q2K', 'Q2K Aliased', pg_temp.vid('q2kv'), null, '[{"kind": "unspecified"}]'::jsonb, 'kev_attribution', repeat('b', 64)
  from (values ('CVE-2026-95034'), ('CVE-2026-95035')) x (c);
insert into public.jobs (kind, payload, dedup_key, status, attempts)
values ('renormalize_cve', '{"cve_id": "CVE-2026-95034", "normalizer_version": "7"}', 'renormalize_cve:CVE-2026-95034', 'running', 1),
       ('renormalize_cve', '{"cve_id": "CVE-2026-95035", "normalizer_version": "7"}', 'renormalize_cve:CVE-2026-95035', 'running', 1);

create function pg_temp.job(cve text) returns bigint
language sql as $$ select id from public.jobs where dedup_key = 'renormalize_cve:' || cve and status = 'running' $$;
create function pg_temp.apply8(cve text, rev text) returns text
language sql as $$
  select pg_temp.state(format(
    'select public.renormalize_cve_apply(%s, 1, %L, ''7'', repeat(''a'', 64), %L::jsonb, ''[]''::jsonb, %L)',
    pg_temp.job(cve), cve,
    jsonb_build_array(jsonb_build_object('container', 'cna', 'vendor_raw', 'Q2K', 'product_raw', 'Q2K Aliased',
      'vendor_id', pg_temp.vid('q2kv'), 'product_id', null, 'default_status', 'unknown', 'rules', '[{"kind": "unspecified"}]'::jsonb,
      'has_unparsed', false, 'exact_only', false, 'normalizer_version', '7', 'entry_sha256', repeat('c', 64))),
    rev))
$$;

select has_function('public', 'renormalize_cve_apply', array['bigint', 'integer', 'text', 'text', 'text', 'jsonb', 'jsonb', 'text'],
  'R0 public.renormalize_cve_apply with p_kev_rev exists');
select is(pg_temp.apply8('CVE-2026-95034', 'stale'), '40001',
  'R2 an apply parsed with attribution rows that changed since is refused (40001)');
select is(pg_temp.vers('CVE-2026-95034'), 'kev_attribution -', 'R3 the refused apply keeps the seed''s marker');
select is(pg_temp.apply8('CVE-2026-95034', public.catalog_kev()->>'rev'), 'ok', 'R4 the same apply with the current rev runs');
select is(pg_temp.vers('CVE-2026-95034'), '7 -', 'R5 and its entries are at the job''s version');
select is(pg_temp.apply8('CVE-2026-95035', null), '40001', 'R6 an apply with no rev is refused');
select is(pg_temp.state(format('select public.renormalize_cve_descope(%s, 1, %L, ''7'', repeat(''a'', 64), ''[]''::jsonb, %L)',
            pg_temp.job('CVE-2026-95035'), 'CVE-2026-95035', 'stale')),
  '40001', 'R7 a descope with a stale rev is refused');
select is(pg_temp.vers('CVE-2026-95035') || ' ' || (select in_scope from public.cve_records where cve_id = 'CVE-2026-95035'),
  'kev_attribution - kev', 'R8 and changes nothing');

-- ingest-cves and ingest-kev put the rev in the run's stats; the run's last write (status
-- 'ok') is checked, after the batch's records are locked and written.
insert into public.ingest_runs (source, status) values ('cvelist', 'running');
create function pg_temp.finish_run(stats jsonb) returns text
language sql as $$
  select pg_temp.state(format(
    'update public.ingest_runs set status = ''ok'', stats = %L::jsonb where id = (select max(id) from public.ingest_runs where source = ''cvelist'')',
    stats))
$$;
select is(pg_temp.finish_run('{"kev_rev": "stale"}'), '40001', 'R9 an ingest batch whose stats carry a stale kev_rev is refused (40001)');
select is(pg_temp.finish_run(jsonb_build_object('kev_rev', public.catalog_kev()->>'rev')), 'ok', 'R10 with the current kev_rev it finishes');
select is(pg_temp.finish_run('{}'), 'ok', 'R11 a batch that read no catalog (no kev_rev, so no entries) is not checked');

-- The same check reached through the two ingest writes (review r4 tests N1): their last
-- statement sets the run to 'ok' with p_stats, so a stale kev_rev refuses the whole batch
-- and the records it wrote roll back with it. Run as service_role, as the functions do.
create temp table t_ing (src text primary key, run_id bigint, cur text);
create function pg_temp.ing_start(src text) returns void
language plpgsql as $$
declare v jsonb;
begin
  v := case src when 'cvelist' then public.ingest_cvelist_start() else public.ingest_kev_start() end;
  insert into t_ing values (src, (v->>'run_id')::bigint, v->>'cursor');
end;
$$;
create function pg_temp.ing_rec(cve text, win text) returns jsonb
language sql as $$
  select jsonb_build_object('cve_id', cve, 'state', 'published', 'window', win, 'raw', '{}'::jsonb,
                            'raw_sha256', repeat('a', 64), 'entries', '[]'::jsonb)
$$;
create function pg_temp.cvelist_batch(rev text) returns text
language sql as $$
  select pg_temp.attempt('service_role', format(
    'select public.ingest_cvelist_apply(%s, %L, ''r4-to'', %L::jsonb, ''[]''::jsonb, ''[]''::jsonb, %L::jsonb)',
    (select run_id from t_ing where src = 'cvelist'), (select cur from t_ing where src = 'cvelist'),
    jsonb_build_array(pg_temp.ing_rec('CVE-2026-95040', 'since_2024')), jsonb_build_object('kev_rev', rev)))
$$;
create function pg_temp.kev_batch(rev text) returns text
language sql as $$
  select pg_temp.attempt('service_role', format(
    'select public.ingest_kev_apply(%s, %L, ''r4-to'', %L::jsonb, %L::jsonb, ''[]''::jsonb, %L::jsonb, ''["*"]''::jsonb)',
    (select run_id from t_ing where src = 'kev'), (select cur from t_ing where src = 'kev'),
    jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-95041', 'date_added', '2026-12-01')),
    jsonb_build_array(pg_temp.ing_rec('CVE-2026-95041', 'before_2024')), jsonb_build_object('kev_rev', rev)))
$$;
create function pg_temp.stored(cve text) returns text
language sql as $$
  select coalesce((select in_scope from public.cve_records where cve_id = cve), '-') || ' '
      || coalesce((select kev_added::text from public.cve_signals where cve_id = cve), '-')
$$;
select pg_temp.ing_start('cvelist');
select pg_temp.ing_start('kev');
select is(pg_temp.cvelist_batch('stale') || ' ' || pg_temp.stored('CVE-2026-95040'), '40001 - -',
  'R16 ingest_cvelist_apply with a stale kev_rev is refused and stores nothing');
select is(pg_temp.cvelist_batch(public.catalog_kev()->>'rev') || ' ' || pg_temp.stored('CVE-2026-95040'), 'ok since_2024 -',
  'R17 the same batch with the current kev_rev stores its record');
select is(pg_temp.kev_batch('stale') || ' ' || pg_temp.stored('CVE-2026-95041'), '40001 - -',
  'R18 ingest_kev_apply with a stale kev_rev is refused and stores neither the pulled record nor the KEV fields');
select is(pg_temp.kev_batch(public.catalog_kev()->>'rev') || ' ' || pg_temp.stored('CVE-2026-95041'), 'ok kev 2026-12-01',
  'R19 the same batch with the current kev_rev stores both');

-- A writer checks under a shared lock the seed takes exclusively before it marks records,
-- so a writer in flight commits first and the seed's marker then sees its entries. The
-- order is the fix (review r4 tests S2), so it is pinned by position in the function text:
-- the seed's lock after its attribution row writes and before the marker update; the
-- wrapper's and descope's before any row is locked or written.
create function pg_temp.before(fn text, a text, b text) returns boolean
language sql as $$
  select strpos(s, a) > 0 and strpos(s, b) > strpos(s, a)
    from (select prosrc as s from pg_proc where oid = to_regprocedure(fn)) x
$$;
select ok(pg_temp.before('ops.seed_catalog(jsonb, text[])', 'insert into public.kev_attributions', 'pg_advisory_xact_lock(24001)')
      and pg_temp.before('ops.seed_catalog(jsonb, text[])', 'pg_advisory_xact_lock(24001)', 'set normalizer_version = ''kev_attribution'''),
  'R12 seed_catalog takes the attribution lock after its row writes and before it marks records');
select is((select count(*)::int from pg_proc
            where oid in (to_regprocedure('public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb, text)'),
                          to_regprocedure('public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text)'),
                          to_regprocedure('ops.ingest_runs_kev_rev_trg()'))
              and prosrc like '%pg_advisory_xact_lock_shared(24001)%'), 3,
  'R13 each write check takes the shared attribution lock');
select ok(pg_temp.before('public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb, text)',
                         'pg_advisory_xact_lock_shared(24001)', 'public.renormalize_cve_apply(p_job_id'),
  'R14 the 8-argument apply takes the shared lock before it calls the 7-argument one');
select ok(pg_temp.before('public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text)',
                         'pg_advisory_xact_lock_shared(24001)', 'from public.jobs j')
      and pg_temp.before('public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text)',
                         'pg_advisory_xact_lock_shared(24001)', 'delete from public.affected_entries'),
  'R15 descope takes the shared lock before it locks the job or writes');

select * from finish();
rollback;
