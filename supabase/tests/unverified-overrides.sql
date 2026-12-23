-- Unverified overrides (pgTAP, run by `supabase test db`). Migration 0026 is the thing
-- under test (U2.16, D-47 and D-48, 2026-12-16):
--   * public.unverified_overrides is deny by default (rule 4): RLS on, no policies,
--     nothing for anon or authenticated.
--   * public.catalog_kev() also returns the rows as "overrides" (cve_id, product_ids;
--     vendor_id since 0031)
--     and folds them into "rev", so 0024's rev check refuses a write parsed before a
--     seed changed an override.
--   * seed_catalog refuses what scripts/check-catalog.ts refuses, writes exactly the
--     files' rows (product ids in row order), and marks the stored in-scope record of
--     each inserted, changed or removed row stale (normalizer_version
--     'unverified_override') with a renormalize_cve job, under the attribution lock.
--   * every seed and every alias sweep (ops.alias_reconcile) also marks and queues an
--     in-scope record whose current entries disagree with its unchanged row (an alias move,
--     or a re-parse without the rule): the drift check, ops.override_drift_requeue().
-- Own vendors u216v and u216w, products u216p1 to u216p3 and u216q1, CVE ids
-- CVE-2026-960xx. One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(75);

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

-- ------------------------------------------------------------------ fixtures

insert into public.vendors (slug, name) values ('u216v', 'U216 Vendor'), ('u216w', 'U216 Other');
insert into public.products (vendor_id, slug, name) values
  (pg_temp.vid('u216v'), 'u216p1', 'U216 P1'),
  (pg_temp.vid('u216v'), 'u216p2', 'U216 P2'),
  (pg_temp.vid('u216v'), 'u216p3', 'U216 P3'),
  (pg_temp.vid('u216w'), 'u216q1', 'U216 Q1');

insert into public.unverified_overrides (cve_id, vendor_id, product_ids, reason, evidence, reviewed)
values ('CVE-2026-96001', pg_temp.vid('u216v'), array[pg_temp.pid('u216p1'), pg_temp.pid('u216p2')],
        'CNA data leaves out versions the advisory calls affected', 'description 1.0-1.2; data 1.0', '2026-12-16');

-- ------------------------------------------------------ deny by default (rule 4)

select has_table('public', 'unverified_overrides', 'public.unverified_overrides exists');

select ok((select relrowsecurity from pg_class where oid = 'public.unverified_overrides'::regclass),
  'row-level security is on for unverified_overrides');

select is_empty($$ select policyname from pg_policies where schemaname = 'public' and tablename = 'unverified_overrides' $$,
  'unverified_overrides has no policy');

select is_empty($$
  select r.r || ' ' || p.p
    from (values ('anon'), ('authenticated')) r (r)
   cross join (values ('select'), ('insert'), ('update'), ('delete'), ('truncate'), ('references'), ('trigger')) p (p)
   where has_table_privilege(r.r, 'public.unverified_overrides'::regclass, p.p)
$$, 'anon and authenticated have no privilege on unverified_overrides');

select is(pg_temp.attempt('anon', 'select 1 from public.unverified_overrides limit 1'), '42501',
  'anon select on unverified_overrides fails with 42501');
select is(pg_temp.attempt('authenticated', 'select 1 from public.unverified_overrides limit 1'), '42501',
  'authenticated select on unverified_overrides fails with 42501');
select is(pg_temp.attempt('anon', $q$insert into public.unverified_overrides (cve_id, vendor_id, product_ids, reason, evidence, reviewed)
  values ('CVE-2026-96009', 1, '{1}', 'x', 'x', '2026-12-16')$q$), '42501',
  'anon insert on unverified_overrides fails with 42501');
select is(pg_temp.attempt('authenticated', $q$delete from public.unverified_overrides where cve_id = 'CVE-2026-96001'$q$), '42501',
  'authenticated delete on unverified_overrides fails with 42501');
select is((select count(*)::int from public.unverified_overrides where cve_id = 'CVE-2026-96001'), 1,
  'the override row is still there after the attempts');

-- --------------------------------------------------------- table constraints

create function pg_temp.ins(cve text, prods bigint[], reason text, evidence text) returns text
language sql as $$
  select pg_temp.state(format(
    'insert into public.unverified_overrides (cve_id, vendor_id, product_ids, reason, evidence, reviewed) values (%L, %s, %L, %L, %L, ''2026-12-16'')',
    cve, pg_temp.vid('u216v'), prods, reason, evidence))
$$;
select is(pg_temp.ins('CVE-2026-96009', '{}', 'r', 'e'), '23514', 'C1 a row with no product is refused');
select is(pg_temp.ins('CVE-2026-96009', array[pg_temp.pid('u216p1')], ' ', 'e'), '23514', 'C2 a row with a blank reason is refused');
select is(pg_temp.ins('CVE-2026-96009', array[pg_temp.pid('u216p1')], 'r', ''), '23514', 'C3 a row with a blank evidence is refused');
select is(pg_temp.ins('cve-2026-96009', array[pg_temp.pid('u216p1')], 'r', 'e'), '23514', 'C4 a row whose cve_id is not a CVE id is refused');

-- ------------------------------------------------------------------ catalog_kev

select ok(public.catalog_kev()->'overrides' @> jsonb_build_array(jsonb_build_object(
    'cve_id', 'CVE-2026-96001', 'product_ids', jsonb_build_array(pg_temp.pid('u216p1'), pg_temp.pid('u216p2')))),
  'K1 catalog_kev returns the override row with its product ids in order');
select is((select string_agg(k, ',' order by k) from jsonb_object_keys(public.catalog_kev()->'overrides'->0) k),
  'cve_id,product_ids,vendor_id', 'K2 an override row carries cve_id, vendor_id and product_ids only (no free text; vendor_id since 0031)');
select is(pg_temp.attempt('service_role', 'select public.catalog_kev()'), 'ok', 'K3 service_role can still call catalog_kev');
select is(pg_temp.attempt('anon', 'select public.catalog_kev()'), '42501', 'K4 anon calling catalog_kev still fails with 42501');

-- rev covers the overrides: it moves when a row changes and comes back when it is restored.
create temp table t_rev (k text primary key, rev text);
insert into t_rev values ('before', public.catalog_kev()->>'rev');
update public.unverified_overrides set product_ids = array[pg_temp.pid('u216p1')] where cve_id = 'CVE-2026-96001';
select isnt(public.catalog_kev()->>'rev', (select rev from t_rev where k = 'before'),
  'K5 rev changes when an override row''s products change');
update public.unverified_overrides set product_ids = array[pg_temp.pid('u216p1'), pg_temp.pid('u216p2')] where cve_id = 'CVE-2026-96001';
select is(public.catalog_kev()->>'rev', (select rev from t_rev where k = 'before'), 'K6 rev is the same for the same rows');
delete from public.unverified_overrides where cve_id = 'CVE-2026-96001';
select isnt(public.catalog_kev()->>'rev', (select rev from t_rev where k = 'before'), 'K7 rev changes when an override row is removed');

-- ------------------------------------------------------- seed_catalog backstop

create function pg_temp.prod(slug text, name text) returns jsonb
language sql as $$
  select jsonb_build_object('slug', slug, 'name', name, 'kind', null, 'reviewed', true, 'platforms', '[]'::jsonb,
    'aliases', jsonb_build_array(jsonb_build_object('source', 'cna', 'vendor', 'U216', 'product', name)))
$$;
-- The whole test catalog: u216v (three products) with rows_v, u216w (one product) with rows_w; a null leaves the key out.
create function pg_temp.cat(rows_v jsonb, rows_w jsonb default null) returns jsonb
language sql as $$
  select jsonb_build_array(
    jsonb_build_object(
      'vendor', jsonb_build_object('slug', 'u216v', 'name', 'U216 Vendor', 'profile', 'generic', 'status', 'pilot', 'own_filers', '[]'::jsonb),
      'products', jsonb_build_array(pg_temp.prod('u216p1', 'U216 P1'), pg_temp.prod('u216p2', 'U216 P2'), pg_temp.prod('u216p3', 'U216 P3')))
    || case when rows_v is null then '{}'::jsonb else jsonb_build_object('unverified_overrides', rows_v) end,
    jsonb_build_object(
      'vendor', jsonb_build_object('slug', 'u216w', 'name', 'U216 Other', 'profile', 'generic', 'status', 'pilot', 'own_filers', '[]'::jsonb),
      'products', jsonb_build_array(pg_temp.prod('u216q1', 'U216 Q1')))
    || case when rows_w is null then '{}'::jsonb else jsonb_build_object('unverified_overrides', rows_w) end)
$$;
create function pg_temp.orow(cve text, prods text[], evidence text default 'description 1.0-1.2; data 1.0') returns jsonb
language sql as $$
  select jsonb_build_object('cve_id', cve, 'products', to_jsonb(prods),
    'reason', 'CNA data leaves out versions the advisory calls affected', 'evidence', evidence, 'reviewed', '2026-12-16')
$$;
create function pg_temp.seed(rows_v jsonb, rows_w jsonb default null) returns text
language sql as $$ select pg_temp.state(format('select public.seed_catalog(%L::jsonb)', pg_temp.cat(rows_v, rows_w))) $$;
-- The SQLSTATE and message of a seed (to check what it refuses and why).
create function pg_temp.seed_err(rows_v jsonb, rows_w jsonb default null) returns text
language plpgsql as $$
begin
  perform public.seed_catalog(pg_temp.cat(rows_v, rows_w));
  return 'ok';
exception when others then
  return sqlerrm;
end;
$$;
-- The table's rows as "cve:slug,slug" in cve order, products in row order.
create function pg_temp.orows() returns text
language sql as $$
  select coalesce(string_agg(o.cve_id || ':' || (select string_agg(p.slug, ',' order by s.n)
                                                   from unnest(o.product_ids) with ordinality s (id, n)
                                                   join public.products p on p.id = s.id), ' ' order by o.cve_id), '(none)')
    from public.unverified_overrides o
$$;

select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216q1']))) like '%products not in this vendor file: u216q1%',
  'B1 seed_catalog refuses an override naming a product of another vendor file');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p9']))) like '%products not in this vendor file: u216p9%',
  'B2 seed_catalog refuses an override naming a product in no file');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1', 'u216p1']))) like '%unverified_overrides[0]%',
  'B3 seed_catalog refuses an override listing a product twice');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1'])),
                           jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216q1']))) like '%unverified_overrides list a CVE more than once: CVE-2026-96001%',
  'B4 seed_catalog refuses a CVE in two override rows across files');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1']), pg_temp.orow('CVE-2026-96001', array['u216p2'])))
            like '%unverified_overrides list a CVE more than once: CVE-2026-96001%',
  'B5 seed_catalog refuses a CVE in two override rows of one file');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1'], ' '))) like '%unverified_overrides[0]%',
  'B6 seed_catalog refuses an override with a blank evidence');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1']) || '{"reason": ""}')) like '%unverified_overrides[0]%',
  'B7 seed_catalog refuses an override with an empty reason');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1']) || '{"reviewed": "16 Dec 2026"}')) like '%unverified_overrides[0]%',
  'B8 seed_catalog refuses an override with a reviewed that is not YYYY-MM-DD');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1']) || '{"reviewed": "2026-02-30"}')) like '%unverified_overrides[0]%',
  'B9 seed_catalog refuses an override with a reviewed that is no real date');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1']) || '{"cve_id": "CVE-26-1"}')) like '%unverified_overrides[0]%',
  'B10 seed_catalog refuses an override whose cve_id is not a CVE id');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array[]::text[]))) like '%unverified_overrides[0]%',
  'B11 seed_catalog refuses an override with no products');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1']) || '{"note": "x"}')) like '%unverified_overrides[0]%',
  'B12 seed_catalog refuses an override row with an unknown key');
select ok(pg_temp.seed_err('{"cve_id": "CVE-2026-96001"}'::jsonb) like '%unverified_overrides: must be an array when present%',
  'B13 seed_catalog refuses an unverified_overrides that is not an array');
select ok(pg_temp.seed_err(jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-96001', 'products', jsonb_build_array(1),
            'reason', 'r', 'evidence', 'e', 'reviewed', '2026-12-16'))) like '%unverified_overrides[0]%',
  'B14 seed_catalog refuses an override whose products are not slugs');
select ok(pg_temp.seed_err(jsonb_build_array(pg_temp.orow('CVE-2026-96001', array['u216p1'], E'\t\r\n '))) like '%unverified_overrides[0]%',
  'B16 seed_catalog refuses an override whose evidence is only tabs, line breaks and spaces (as the lint does)');
select is(pg_temp.orows(), '(none)', 'B15 the refused seeds wrote no row');

-- ------------------------------- drift check scope (no lock for a record it will not mark)

-- 96060: withdrawn; 96061: out of scope. Each has an override row and an entry on the listed
-- product without the rule. Neither may be marked, so the drift check takes no advisory lock for
-- them. Every seed above was refused, so this transaction holds no advisory lock yet.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256, state, withdrawn_at)
values ('CVE-2026-96060', 'since_2024', '{}'::jsonb, repeat('a', 64), 'withdrawn', now());
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-96061', 'none', '{}'::jsonb, repeat('a', 64));
insert into public.unverified_overrides (cve_id, vendor_id, product_ids, reason, evidence, reviewed)
select c, pg_temp.vid('u216v'), array[pg_temp.pid('u216p1')], 'r', 'e', '2026-12-16'
  from (values ('CVE-2026-96060'), ('CVE-2026-96061')) x (c);
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
select c, 'cna', 'U216', 'U216 P1', pg_temp.vid('u216v'), null, '[{"kind": "unspecified"}]'::jsonb, '7', repeat('b', 64)
  from (values ('CVE-2026-96060'), ('CVE-2026-96061')) x (c);
-- No alias exists yet, so the insert trigger left the product null; put the entries on the listed product.
update public.affected_entries set product_id = pg_temp.pid('u216p1') where cve_id in ('CVE-2026-96060', 'CVE-2026-96061');

select is(pg_temp.state('select ops.override_drift_requeue()'), 'ok',
  'L1 the drift check runs over a withdrawn and an out-of-scope record whose entries lack the rule');
select is((select count(*)::int from pg_locks where locktype = 'advisory' and pid = pg_backend_pid()), 0,
  'L2 the drift check takes no advisory lock when the only drift is on records it does not mark');
select is((select string_agg(distinct normalizer_version, ',') from public.affected_entries
            where cve_id in ('CVE-2026-96060', 'CVE-2026-96061'))
          || ' ' || (select count(*)::text from public.jobs where dedup_key in ('renormalize_cve:CVE-2026-96060', 'renormalize_cve:CVE-2026-96061')),
  '7 0', 'L3 a withdrawn or out-of-scope record is not marked or queued by the drift check');
delete from public.unverified_overrides where cve_id in ('CVE-2026-96060', 'CVE-2026-96061');

-- ------------------------------------------------------- seed_catalog writes

-- 96020 and 96022: in-scope records with entries at version 7. 96021: out of scope.
-- 96023: withdrawn, with an entry at 7. 96024: in scope, never listed (the control).
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-96020', 'since_2024', '{}'::jsonb, repeat('a', 64)),
       ('CVE-2026-96021', 'none', '{}'::jsonb, repeat('a', 64)),
       ('CVE-2026-96022', 'since_2024', '{}'::jsonb, repeat('a', 64)),
       ('CVE-2026-96024', 'since_2024', '{}'::jsonb, repeat('a', 64));
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256, state, withdrawn_at)
values ('CVE-2026-96023', 'since_2024', '{}'::jsonb, repeat('a', 64), 'withdrawn', now());
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
select c, 'cna', 'U216', 'U216 P1', pg_temp.vid('u216v'), pg_temp.pid('u216p1'), '[{"kind": "unspecified"}]'::jsonb, '7', repeat('b', 64)
  from (values ('CVE-2026-96020'), ('CVE-2026-96021'), ('CVE-2026-96022'), ('CVE-2026-96023'), ('CVE-2026-96024')) x (c);
-- 96020 and 96022 also have an entry on u216p2, the second product their rows list, so those rows
-- agree with their records (0032 re-queues a listed product with no entry).
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
select c, 'cna', 'U216', 'U216 P2', pg_temp.vid('u216v'), pg_temp.pid('u216p2'), '[{"kind": "unspecified"}]'::jsonb, '7', repeat('b', 64)
  from (values ('CVE-2026-96020'), ('CVE-2026-96022')) x (c);

-- Entry versions of a CVE, and its pending renormalize_cve job's version ('-' for none).
create function pg_temp.vers(cve text) returns text
language sql as $$
  select coalesce((select string_agg(distinct normalizer_version, ',') from public.affected_entries where cve_id = cve), '(none)')
      || ' ' || coalesce((select payload->>'normalizer_version' from public.jobs
                           where dedup_key = 'renormalize_cve:' || cve and status = 'pending'), '-')
$$;
-- As a worker re-parse would leave them: version 7, and the override rule on an entry whose
-- product its CVE's row lists (else the seed's drift check would mark them again).
create function pg_temp.reset_vers() returns void
language sql as $$
  update public.affected_entries e
     set normalizer_version = '7',
         rules = case when exists (select 1 from public.unverified_overrides o
                                    where o.cve_id = e.cve_id and e.product_id = any (o.product_ids))
                      then '[{"kind": "unspecified"}, {"kind": "unparsed", "status": "unknown", "parser": "u2-16:override", "raw": {}}]'::jsonb
                      else '[{"kind": "unspecified"}]'::jsonb end
   where cve_id like 'CVE-2026-9602_';
  delete from public.jobs where dedup_key like 'renormalize_cve:CVE-2026-9602_';
$$;

select is(pg_temp.seed(jsonb_build_array(pg_temp.orow('CVE-2026-96020', array['u216p1', 'u216p2']),
                                         pg_temp.orow('CVE-2026-96021', array['u216p1']),
                                         pg_temp.orow('CVE-2026-96022', array['u216p2', 'u216p1']),
                                         pg_temp.orow('CVE-2026-96023', array['u216p1'])),
                       jsonb_build_array(pg_temp.orow('CVE-2026-96025', array['u216q1']))),
  'ok', 'W1 seeding five new rows over two files succeeds');
select is(pg_temp.orows(),
  'CVE-2026-96020:u216p1,u216p2 CVE-2026-96021:u216p1 CVE-2026-96022:u216p2,u216p1 CVE-2026-96023:u216p1 CVE-2026-96025:u216q1',
  'W2 the table holds exactly the files'' rows, product ids in row order');
select is((select vendor_id from public.unverified_overrides where cve_id = 'CVE-2026-96025'), pg_temp.vid('u216w'),
  'W3 a row takes the vendor of the file it sits in');
select is((select reason || ' / ' || evidence || ' / ' || reviewed::text from public.unverified_overrides where cve_id = 'CVE-2026-96020'),
  'CNA data leaves out versions the advisory calls affected / description 1.0-1.2; data 1.0 / 2026-12-16',
  'W4 reason, evidence and reviewed are stored');
select is(pg_temp.vers('CVE-2026-96020'), 'unverified_override 7',
  'W5 a new row marks its stored in-scope record''s entries stale and queues a renormalize_cve job at the highest stored version');
select is(pg_temp.vers('CVE-2026-96021'), '7 -', 'W6 a record out of scope is not marked or queued');
select is(pg_temp.vers('CVE-2026-96023'), '7 -', 'W7 a withdrawn record is not marked or queued');
select is(pg_temp.vers('CVE-2026-96024'), '7 -', 'W8 a record with no row is not marked or queued');
select pg_temp.reset_vers();

select is(pg_temp.seed(jsonb_build_array(pg_temp.orow('CVE-2026-96020', array['u216p1', 'u216p2']),
                                         pg_temp.orow('CVE-2026-96021', array['u216p1']),
                                         pg_temp.orow('CVE-2026-96022', array['u216p2', 'u216p1']),
                                         pg_temp.orow('CVE-2026-96023', array['u216p1'])),
                       jsonb_build_array(pg_temp.orow('CVE-2026-96025', array['u216q1']))),
  'ok', 'W9 re-seeding the same rows succeeds');
select is(pg_temp.vers('CVE-2026-96020') || ' / ' || pg_temp.vers('CVE-2026-96022'), '7 - / 7 -', 'W10 unchanged rows mark nothing');

select is(pg_temp.seed(jsonb_build_array(pg_temp.orow('CVE-2026-96020', array['u216p1']),
                                         pg_temp.orow('CVE-2026-96022', array['u216p2', 'u216p1'], 'description 1.0-1.3; data 1.0'))),
  'ok', 'W11 re-seeding with one row narrowed, one row''s evidence changed and three removed succeeds');
select is(pg_temp.orows(), 'CVE-2026-96020:u216p1 CVE-2026-96022:u216p2,u216p1', 'W12 the changed rows are updated and the removed rows deleted');
select is(pg_temp.vers('CVE-2026-96020'), 'unverified_override 7', 'W13 a narrowed row marks its record and queues a re-normalise');
select is(pg_temp.vers('CVE-2026-96022'), 'unverified_override 7',
  'W14 an evidence-only change marks its record too (any row change re-parses, as for attributions)');
select pg_temp.reset_vers();

select is(pg_temp.seed(null), 'ok', 'W15 seeding files with no unverified_overrides key succeeds');
select is(pg_temp.orows(), '(none)', 'W16 an absent key leaves no row');
select is(pg_temp.vers('CVE-2026-96020') || ' / ' || pg_temp.vers('CVE-2026-96022'), 'unverified_override 7 / unverified_override 7',
  'W17 a removed row marks its record and queues a re-normalise');

-- ----------------------------------- a write parsed with old override rows (rev check)

-- 96030: an in-scope record whose entry carries the marker, with a running job for version 7.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-96030', 'since_2024', '{}'::jsonb, repeat('a', 64));
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
values ('CVE-2026-96030', 'cna', 'U216', 'U216 P1', pg_temp.vid('u216v'), pg_temp.pid('u216p1'), '[{"kind": "unspecified"}]'::jsonb,
        'unverified_override', repeat('b', 64));
insert into public.jobs (kind, payload, dedup_key, status, attempts)
values ('renormalize_cve', '{"cve_id": "CVE-2026-96030", "normalizer_version": "7"}', 'renormalize_cve:CVE-2026-96030', 'running', 1);
update t_rev set rev = public.catalog_kev()->>'rev' where k = 'before';

create function pg_temp.apply8(rev text) returns text
language sql as $$
  select pg_temp.state(format(
    'select public.renormalize_cve_apply(%s, 1, ''CVE-2026-96030'', ''7'', repeat(''a'', 64), %L::jsonb, ''[]''::jsonb, %L)',
    (select id from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-96030' and status = 'running'),
    jsonb_build_array(jsonb_build_object('container', 'cna', 'vendor_raw', 'U216', 'product_raw', 'U216 P1',
      'vendor_id', pg_temp.vid('u216v'), 'product_id', pg_temp.pid('u216p1'), 'default_status', 'unknown',
      'rules', '[{"kind": "unspecified"}]'::jsonb, 'has_unparsed', false, 'exact_only', false,
      'normalizer_version', '7', 'entry_sha256', repeat('c', 64))),
    rev))
$$;

select is(pg_temp.seed(jsonb_build_array(pg_temp.orow('CVE-2026-96030', array['u216p1']))), 'ok',
  'R1 a seed adds an override row while the job holds the old rev');
select is(pg_temp.apply8((select rev from t_rev where k = 'before')), '40001',
  'R2 an apply parsed before the override changed is refused (40001)');
select is(pg_temp.vers('CVE-2026-96030'), 'unverified_override 7', 'R3 the refused apply keeps the marker (and the seed queued a re-parse)');
select is(pg_temp.apply8(public.catalog_kev()->>'rev'), 'ok', 'R4 the same apply with the current rev runs');

-- The seed takes the attribution lock after its row writes and before it marks records
-- (0024's order, kept for the override rows).
create function pg_temp.before(fn text, a text, b text) returns boolean
language sql as $$
  select strpos(s, a) > 0 and strpos(s, b) > strpos(s, a)
    from (select prosrc as s from pg_proc where oid = to_regprocedure(fn)) x
$$;
select ok(pg_temp.before('public.seed_catalog(jsonb, text[])', 'insert into public.unverified_overrides', 'pg_advisory_xact_lock(24001)')
      and pg_temp.before('public.seed_catalog(jsonb, text[])', 'pg_advisory_xact_lock(24001)', 'set normalizer_version = ''unverified_override'''),
  'R5 seed_catalog takes the attribution lock after its override row writes and before it marks records');

-- ----------------------------------------- drift check (an unchanged row, entries that disagree)

-- The override rule is written at parse time by product, so an alias edit (its trigger re-maps
-- stored entries with no re-parse) or a re-parse by a worker older than 0026 can leave a listed
-- CVE's entry without it. Every seed marks and queues such a record, even with no row change.
-- 96040: an entry whose product string has no alias yet (product null). 96041: an entry on an
-- unlisted product that carries the rule. 96042: an entry on a listed product with the rule (the
-- control). 96043: an entry on a listed product without the rule (a re-parse by a
-- worker older than 0026 after an early seed). 96044: in both lists (see D7). All at version 8.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select c, 'since_2024', '{}'::jsonb, repeat('a', 64)
  from (values ('CVE-2026-96040'), ('CVE-2026-96041'), ('CVE-2026-96042'), ('CVE-2026-96043'), ('CVE-2026-96044')) x (c);
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
values ('CVE-2026-96040', 'cna', 'U216', 'U216 Moved', pg_temp.vid('u216v'), null, '[]'::jsonb, '8', repeat('b', 64)),
       ('CVE-2026-96041', 'cna', 'U216', 'U216 P3', pg_temp.vid('u216v'), pg_temp.pid('u216p3'), '[]'::jsonb, '8', repeat('b', 64)),
       ('CVE-2026-96042', 'cna', 'U216', 'U216 P1', pg_temp.vid('u216v'), pg_temp.pid('u216p1'), '[]'::jsonb, '8', repeat('b', 64)),
       ('CVE-2026-96043', 'cna', 'U216', 'U216 P1', pg_temp.vid('u216v'), pg_temp.pid('u216p1'), '[]'::jsonb, '8', repeat('b', 64)),
       ('CVE-2026-96044', 'cna', 'U216', 'U216 P1', pg_temp.vid('u216v'), pg_temp.pid('u216p1'), '[]'::jsonb, '8', repeat('b', 64));

create function pg_temp.drows() returns jsonb
language sql as $$
  select jsonb_build_array(pg_temp.orow('CVE-2026-96040', array['u216p1']), pg_temp.orow('CVE-2026-96041', array['u216p1']),
                           pg_temp.orow('CVE-2026-96042', array['u216p1']), pg_temp.orow('CVE-2026-96043', array['u216p1']))
$$;
-- The entries as a re-parse under the rows would leave them, but with the stated faults.
create function pg_temp.reset_drift() returns void
language sql as $$
  update public.affected_entries
     set normalizer_version = '8',
         rules = case when cve_id in ('CVE-2026-96041', 'CVE-2026-96042')
                      then '[{"kind": "unspecified"}, {"kind": "unparsed", "status": "unknown", "parser": "u2-16:override", "raw": {}}]'::jsonb
                      else '[{"kind": "unspecified"}]'::jsonb end
   where cve_id like 'CVE-2026-9604_';
  delete from public.jobs where dedup_key like 'renormalize_cve:CVE-2026-9604_';
$$;
-- Entry versions of a CVE, and 'job' if it has a pending renormalize_cve job ('-' if not).
create function pg_temp.mq(cve text) returns text
language sql as $$
  select coalesce((select string_agg(distinct normalizer_version, ',') from public.affected_entries where cve_id = cve), '(none)')
      || ' ' || case when exists (select 1 from public.jobs where dedup_key = 'renormalize_cve:' || cve and status = 'pending')
                     then 'job' else '-' end
$$;
-- The test catalog with one more alias on u216p1.
create function pg_temp.cat_alias(rows_v jsonb, product_string text) returns jsonb
language sql as $$
  select jsonb_insert(pg_temp.cat(rows_v), '{0,products,0,aliases,0}',
                      jsonb_build_object('source', 'cna', 'vendor', 'U216', 'product', product_string), true)
$$;

select is(pg_temp.seed(pg_temp.drows()), 'ok', 'D0 a seed writes the drift rows');
select pg_temp.reset_drift();
select is(pg_temp.state(format('select public.seed_catalog(%L::jsonb)', pg_temp.cat_alias(pg_temp.drows(), 'U216 Moved'))), 'ok',
  'D1 the same rows with a new alias that maps 96040''s entry to the listed product seed');
select is((select product_id from public.affected_entries where cve_id = 'CVE-2026-96040'), pg_temp.pid('u216p1'),
  'D2 the alias moved 96040''s stored entry onto the listed product (no re-parse)');
select is(pg_temp.mq('CVE-2026-96040'), 'unverified_override job',
  'D3 an entry moved onto a listed product without the rule is marked and queued, with no row change');
select is(pg_temp.mq('CVE-2026-96041'), 'unverified_override job',
  'D4 an entry on a product the row does not list that carries the rule is marked and queued');
select is(pg_temp.mq('CVE-2026-96043'), 'unverified_override job',
  'D5 an entry on a listed product re-parsed without the rule (an old worker) is marked and queued by a later seed');
select is(pg_temp.mq('CVE-2026-96042'), '8 -', 'D6 an entry that agrees with its row is not marked or queued');

-- 96044 changes in both lists in one seed: the attribution marker wins and one job is queued.
select is(pg_temp.state(format('select public.seed_catalog(%L::jsonb)',
          jsonb_set(pg_temp.cat(jsonb_build_array(pg_temp.orow('CVE-2026-96044', array['u216p1']))), '{0,kev_attributions}',
                    jsonb_build_array(jsonb_build_object('cve_id', 'CVE-2026-96044', 'assigner_org_id', '11111111-1111-4111-8111-111111111111',
                      'cna_vendor', 'n/a', 'cna_product', 'n/a', 'products', jsonb_build_array('u216p1'), 'basis', 'U216 Vendor',
                      'reviewed', '2026-12-16'))))), 'ok',
  'D7 a seed adds an attribution row and an override row for the same CVE');
select is(pg_temp.mq('CVE-2026-96044'), 'kev_attribution job', 'D8 a CVE in both lists keeps the attribution marker');
select is((select count(*)::int from public.jobs where dedup_key = 'renormalize_cve:CVE-2026-96044' and status = 'pending'), 1,
  'D9 a CVE in both lists gets one renormalize_cve job');

-- ------------------------------------------- the alias sweep runs the drift check too

-- 96050: a listed CVE whose entry has no alias yet. Its alias lands without re-mapping the entry,
-- as when the seed's alias write skipped an entry a writer held (FOR UPDATE SKIP LOCKED). The
-- 15-minute sweep (ops.alias_reconcile) then moves it onto the listed product with no re-parse,
-- and must mark and queue it, with no seed after it.
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
values ('CVE-2026-96050', 'since_2024', '{}'::jsonb, repeat('a', 64));
insert into public.unverified_overrides (cve_id, vendor_id, product_ids, reason, evidence, reviewed)
values ('CVE-2026-96050', pg_temp.vid('u216v'), array[pg_temp.pid('u216p1')], 'r', 'e', '2026-12-16');
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, product_id,
                                     rules, normalizer_version, entry_sha256)
values ('CVE-2026-96050', 'cna', 'U216', 'U216 Swept', pg_temp.vid('u216v'), null, '[{"kind": "unspecified"}]'::jsonb, '8', repeat('b', 64));
set local session_replication_role = replica;
insert into public.product_aliases (vendor_id, product_id, source, vendor_string, product_string)
values (pg_temp.vid('u216v'), pg_temp.pid('u216p1'), 'cna', 'U216', 'U216 Swept');
set local session_replication_role = origin;

select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'S1 the alias sweep runs');
select is((select product_id from public.affected_entries where cve_id = 'CVE-2026-96050'), pg_temp.pid('u216p1'),
  'S2 the sweep moved 96050''s entry onto the listed product (no re-parse)');
select is(pg_temp.mq('CVE-2026-96050'), 'unverified_override job',
  'S3 the sweep marks and queues an entry it moved onto a listed product without the rule');
select ok(pg_temp.before('ops.alias_reconcile()', '-- 3. Lock the unaliased', 'ops.override_drift_requeue()')
      and pg_temp.before('ops.alias_reconcile()', 'ops.override_drift_requeue()', 'insert into public.jobs'),
  'S4 the sweep runs the drift check after its entry steps and before its publish job inserts');

select * from finish();
rollback;
