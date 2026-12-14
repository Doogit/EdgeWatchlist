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
-- seed_catalog's writes are specified in scripts/test/db/seed-catalog.db.ts; only its
-- kev_attributions backstop is checked here. Own vendor q2kv, products q2kp1 to
-- q2kp3, CVE ids CVE-2026-9500x. One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(43);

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
    'vendor', jsonb_build_object('slug', 'q2kv', 'name', 'Q2K Vendor', 'profile', 'generic', 'status', 'active', 'own_filers', '[]'::jsonb),
    'products', jsonb_build_array(jsonb_build_object('slug', 'q2kp1', 'name', 'Q2K P1', 'kind', null, 'reviewed', true,
      'platforms', '[]'::jsonb, 'aliases', jsonb_build_array(jsonb_build_object('source', 'cna', 'vendor', 'Q2K', 'product', 'Q2K P1')))),
    'kev_attributions', rows)
$$;

select throws_like(
  format('select public.seed_catalog(%L::jsonb)', jsonb_build_array(pg_temp.seed_file(jsonb_build_array(jsonb_build_object(
    'cve_id', 'CVE-2026-95001', 'assigner_org_id', '11111111-1111-4111-8111-111111111111', 'cna_vendor', 'n/a',
    'cna_product', 'n/a', 'products', jsonb_build_array('q2kp9'), 'basis', 'x', 'reviewed', '2026-12-14')))))),
  '%products not in this vendor file: q2kp9%',
  'seed_catalog refuses an attribution row naming a product not in its vendor file');

select throws_like(
  format('select public.seed_catalog(%L::jsonb)', jsonb_build_array(pg_temp.seed_file(jsonb_build_array(jsonb_build_object(
    'cve_id', 'CVE-2026-95001', 'assigner_org_id', '11111111-1111-4111-8111-111111111111', 'cna_vendor', 'n/a',
    'cna_product', '', 'products', jsonb_build_array('q2kp1'), 'basis', 'x', 'reviewed', '2026-12-14')))))),
  '%kev_attributions[0]%',
  'seed_catalog refuses an attribution row with an empty cna_product');

select * from finish();
rollback;
