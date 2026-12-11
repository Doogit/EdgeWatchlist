-- U2.3 catalog seed marks changed vendors for republish (pgTAP, run by
-- `supabase test db`). Written before the code (CI plan 4a): the migration that
-- redefines seed_catalog (0013) is the thing under test; this file is its spec.
-- E1 to E6 and E8 of the unit's expected behaviour. E7 (two sessions) is in
-- catalog-seed-concurrency.sh.
--
-- Rule: a vendor with at least one real write in a seed_catalog call is appended
-- to ops.alias_publish_queue (no waiting, no unique index); the next
-- ops.alias_reconcile() sweep turns it into one publish_vendor job
-- (dedup vendor:<slug>). A seed that changes nothing marks nothing. The result
-- gains the add-only field vendors_queued (sorted slugs). The seed never claims,
-- completes or deletes a job, and never queues a kind other than publish_vendor.
-- Own vendors c3a, c3b, c3c, c3d. One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(44);

-- ------------------------------------------------------------------ helpers

create function pg_temp.state(q text) returns text
language plpgsql as $$
begin
  execute q;
  return 'ok';
exception when others then
  return sqlstate;
end;
$$;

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

create function pg_temp.al(v text, p text) returns jsonb language sql as $$
  select jsonb_build_object('source', 'cna', 'vendor', v, 'product', p)
$$;

create function pg_temp.prod(slug text, name text, kind jsonb, reviewed jsonb, platforms jsonb, aliases jsonb) returns jsonb
language sql as $$
  select jsonb_build_object('slug', slug, 'name', name, 'kind', kind, 'reviewed', reviewed,
                            'platforms', platforms, 'aliases', aliases)
$$;

-- The catalog for the options in o (all optional):
--   a_vendor_name, a_prod_name, a_kind, a_platforms, a_reviewed (c3a-p1 and vendor c3a),
--   a_add_product (adds c3a-p3), a_drop_p2 (drops c3a-p2), a_add_alias (second alias on c3a-p1),
--   b_name (vendor c3b's name), c_present (default true; false drops vendor c3c).
create function pg_temp.cat(o jsonb default '{}') returns jsonb language sql as $$
  select jsonb_build_array(jsonb_build_object(
      'vendor', jsonb_build_object('slug', 'c3a', 'name', coalesce(o->>'a_vendor_name', 'C3A'),
                                   'profile', 'generic', 'status', 'pilot', 'own_filers', '[]'::jsonb),
      'products',
        jsonb_build_array(pg_temp.prod('c3a-p1', coalesce(o->>'a_prod_name', 'C3A P1'),
                            coalesce(o->'a_kind', 'null'::jsonb), coalesce(o->'a_reviewed', 'false'::jsonb),
                            coalesce(o->'a_platforms', '[]'::jsonb),
                            jsonb_build_array(pg_temp.al('C3A', 'c3a-p1x'))
                              || case when coalesce((o->>'a_add_alias')::boolean, false)
                                      then jsonb_build_array(pg_temp.al('C3A', 'c3a-p1y')) else '[]'::jsonb end))
        || case when coalesce((o->>'a_drop_p2')::boolean, false) then '[]'::jsonb
                else jsonb_build_array(pg_temp.prod('c3a-p2', 'C3A P2', 'null'::jsonb, 'false'::jsonb, '[]'::jsonb,
                                                    jsonb_build_array(pg_temp.al('C3A', 'c3a-p2x')))) end
        || case when coalesce((o->>'a_add_product')::boolean, false)
                then jsonb_build_array(pg_temp.prod('c3a-p3', 'C3A P3', 'null'::jsonb, 'false'::jsonb, '[]'::jsonb,
                                                    jsonb_build_array(pg_temp.al('C3A', 'c3a-p3x')))) else '[]'::jsonb end))
    || jsonb_build_array(jsonb_build_object(
      'vendor', jsonb_build_object('slug', 'c3b', 'name', coalesce(o->>'b_name', 'C3B'),
                                   'profile', 'generic', 'status', 'pilot', 'own_filers', '[]'::jsonb),
      'products', jsonb_build_array(pg_temp.prod('c3b-p1', 'C3B P1', 'null'::jsonb, 'false'::jsonb, '[]'::jsonb,
                                                 jsonb_build_array(pg_temp.al('C3B', 'c3b-p1x'))))))
    || case when coalesce((o->>'c_present')::boolean, true)
            then jsonb_build_array(jsonb_build_object(
              'vendor', jsonb_build_object('slug', 'c3c', 'name', 'C3C',
                                           'profile', 'generic', 'status', 'pilot', 'own_filers', '[]'::jsonb),
              'products', jsonb_build_array(pg_temp.prod('c3c-p1', 'C3C P1', 'null'::jsonb, 'false'::jsonb, '[]'::jsonb,
                                                         jsonb_build_array(pg_temp.al('C3C', 'c3c-p1x'))))))
            else '[]'::jsonb end
$$;

-- vendors_queued of one seed call ('(absent)' if the field is missing).
create function pg_temp.seed(o jsonb default '{}', retire text[] default '{}') returns jsonb language sql as $$
  select coalesce(public.seed_catalog(pg_temp.cat(o), retire) -> 'vendors_queued', '"(absent)"'::jsonb)
$$;

create function pg_temp.q(slug text) returns int language sql as $$
  select count(*)::int from ops.alias_publish_queue where vendor_id = (select id from public.vendors where vendors.slug = q.slug)
$$;

create function pg_temp.pending(slug text) returns int language sql as $$
  select count(*)::int from public.jobs where kind = 'publish_vendor' and status = 'pending' and dedup_key = 'vendor:' || slug
$$;

create function pg_temp.reset_queue() returns void language sql as $$
  delete from ops.alias_publish_queue where vendor_id in (select id from public.vendors where slug like 'c3_');
  delete from public.jobs where dedup_key like 'vendor:c3_'
$$;

-- void wrappers, so a bare select prints nothing the TAP parser could misread
create function pg_temp.sweep() returns void language sql as $$ select ops.alias_reconcile() $$;
create function pg_temp.go(o jsonb) returns void language sql as $$ select pg_temp.seed(o) $$;

-- every job that exists before the first seed (E6e)
create temp table c3_jobs0 on commit drop as select id from public.jobs;

-- ------------------------------------------------ first seed: three new vendors
select is(pg_temp.seed(), '["c3a", "c3b", "c3c"]'::jsonb,
  'E3 a seed that inserts vendors marks each of them (sorted)');
select is(pg_temp.q('c3a') + pg_temp.q('c3b') + pg_temp.q('c3c'), 3,
  'E3b the three new vendors are on the publish queue, once each');

-- ------------------------------------------------------------------ E1 unchanged
select pg_temp.reset_queue();
select is(pg_temp.seed(), '[]'::jsonb, 'E1a seeding the unchanged catalog again marks no vendor');
select is(pg_temp.q('c3a') + pg_temp.q('c3b') + pg_temp.q('c3c'), 0, 'E1b and queues nothing');
select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'E1c the sweep runs');
select is((select count(*)::int from public.jobs where dedup_key like 'vendor:c3_'), 0, 'E1d and no publish_vendor job exists');

-- ------------------------------------------------------------------ E2 one vendor
select pg_temp.reset_queue();
select is(pg_temp.seed('{"a_prod_name":"New name"}'), '["c3a"]'::jsonb, 'E2a changing a product name of c3a marks only c3a');
select is(pg_temp.q('c3b') + pg_temp.q('c3c'), 0, 'E2b the other vendors are not on the queue');
select pg_temp.sweep();
select is(pg_temp.pending('c3a'), 1, 'E2c after the sweep c3a has exactly one pending publish_vendor job');
select is((select payload from public.jobs where dedup_key = 'vendor:c3a' and status = 'pending'),
  '{"vendor": "c3a"}'::jsonb, 'E2d with payload {"vendor":"c3a"}');
select is(pg_temp.pending('c3b') + pg_temp.pending('c3c'), 0, 'E2e and no job exists for the other vendors');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware"}'), '["c3a"]'::jsonb, 'E2f changing a product kind marks c3a');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"]}'), '["c3a"]'::jsonb,
  'E2g changing product platforms marks c3a');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true}'), '["c3a"]'::jsonb,
  'E2h changing a product reviewed flag marks c3a');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc"}'),
  '["c3a"]'::jsonb, 'E2i changing the vendor name marks c3a');

-- ------------------------------------------------------------------ E3 each kind of change
-- cumulative: every call below starts from the state the one before left
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true}'),
  '["c3a"]'::jsonb, 'E3c adding a product marks only its vendor');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"a_drop_p2":true}'),
  '["c3a"]'::jsonb, 'E3d retiring a product (dropped from the file) marks only its vendor');
select isnt((select retired_at from public.products where slug = 'c3a-p2'), null, 'E3d2 and the product is retired');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"a_drop_p2":true,"a_add_alias":true}'),
  '["c3a"]'::jsonb, 'E3e adding an alias marks only its vendor');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"a_drop_p2":true}'),
  '["c3a"]'::jsonb, 'E3f deleting an alias marks only its vendor');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"a_drop_p2":true,"b_name":"C3B Renamed"}'),
  '["c3b"]'::jsonb, 'E3g changing a vendor field of c3b marks only c3b');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"b_name":"C3B Renamed"}'),
  '["c3a"]'::jsonb, 'E3h un-retiring a product (back in the file) marks only its vendor');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"b_name":"C3B Renamed"}'),
  '[]'::jsonb, 'E3i and the same seed again marks nobody');

-- ------------------------------------------------------------------ E4 retire a vendor
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"b_name":"C3B Renamed","c_present":false}', array['c3c']),
  '["c3c"]'::jsonb, 'E4a retiring vendor c3c marks c3c (and nobody else)');
select is((select status from public.vendors where slug = 'c3c'), 'paused', 'E4b c3c is paused');
select is(pg_temp.seed('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"b_name":"C3B Renamed","c_present":false}', array['c3c']),
  '[]'::jsonb, 'E4c retiring it again changes nothing, so marks nothing');

-- -------------------------------------- E3j, E4d marks where one write is the only one
-- E3j: c3a-p2 is dropped and its only alias moves to c3b-p1 in the same call. The
-- alias is not deleted, and its upsert returns only the new vendor (c3b), so the
-- product retirement alone must mark c3a.
select is((public.seed_catalog(jsonb_insert(
    pg_temp.cat('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"a_drop_p2":true,"b_name":"C3B Renamed","c_present":false}'),
    '{1,products,0,aliases,-1}', pg_temp.al('C3A', 'c3a-p2x'), true))) -> 'vendors_queued',
  '["c3a", "c3b"]'::jsonb, 'E3j retiring a product whose only alias moves to another vendor marks both vendors');
select is((select v.slug from public.product_aliases pa join public.vendors v on v.id = pa.vendor_id
            where pa.source = 'cna' and pa.vendor_string = 'C3A' and pa.product_string = 'c3a-p2x'),
  'c3b', 'E3j2 and the alias now belongs to c3b');
-- E4d: a vendor whose products are all retired and which has no mapped alias;
-- pausing it is the only write.
insert into public.vendors (slug, name, profile, own_filers, status) values ('c3d', 'C3D', 'generic', '{}', 'pilot');
insert into public.products (vendor_id, slug, name, kind, reviewed, platforms, retired_at)
  select id, 'c3d-p1', 'C3D P1', null, false, '{}', now() from public.vendors where slug = 'c3d';
select pg_temp.reset_queue();
select is((public.seed_catalog(jsonb_insert(
    pg_temp.cat('{"a_prod_name":"New name","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"a_drop_p2":true,"b_name":"C3B Renamed","c_present":false}'),
    '{1,products,0,aliases,-1}', pg_temp.al('C3A', 'c3a-p2x'), true), array['c3d'])) -> 'vendors_queued',
  '["c3d"]'::jsonb, 'E4d pausing a vendor whose products are already retired marks it (and nobody else)');
select is(pg_temp.q('c3d'), 1, 'E4e and c3d is on the publish queue');

-- ------------------------------------------------------------------ E5 dedupe with a pending job
select pg_temp.reset_queue();
insert into public.jobs (kind, payload, dedup_key) values ('publish_vendor', '{"vendor":"c3a"}', 'vendor:c3a');
select is(pg_temp.state($$select pg_temp.seed('{"a_prod_name":"N5","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"b_name":"C3B Renamed","c_present":false}')$$),
  'ok', 'E5a seeding while a publish_vendor job for c3a is pending raises no error');
select pg_temp.sweep();
select is(pg_temp.pending('c3a'), 1, 'E5b and the sweep leaves exactly one pending job for c3a');

-- ------------------------------------------------------------------ E6 never touches other jobs
select pg_temp.reset_queue();
insert into public.jobs (kind, payload, dedup_key, run_after) values
  ('publish_signals', '{}', 'c3-held-sig', '-infinity'),
  ('publish_vendor', '{"vendor":"c3-held"}', 'vendor:c3-held', '-infinity');
insert into public.jobs (kind, payload, dedup_key, status, attempts, locked_until) values
  ('renormalize_cve', '{"cve_id":"CVE-2099-9301","normalizer_version":"3"}', 'c3-held-run', 'running', 1, now() + interval '5 minutes');
create temp table c3_before on commit drop as
  select id, kind, status, attempts, run_after from public.jobs where dedup_key like 'c3-held%' or dedup_key = 'vendor:c3-held';
select pg_temp.go('{"a_prod_name":"N6","a_kind":"firmware","a_platforms":["x"],"a_reviewed":true,"a_vendor_name":"C3A Inc","a_add_product":true,"b_name":"C3B Renamed","c_present":false}');
select is((select count(*)::int from public.jobs j join c3_before b using (id)
            where j.status = b.status and j.attempts = b.attempts and j.run_after = b.run_after and j.kind = b.kind),
  (select count(*)::int from c3_before), 'E6a the seed leaves every other job (held, running) as it was');
select is((select count(*)::int from public.jobs where dedup_key like 'vendor:c3_'), 0,
  'E6b and the seed itself inserts no job (the sweep does)');
select is((select count(*)::int from public.jobs
            where id not in (select id from c3_jobs0)
              and not (kind = 'publish_vendor' and dedup_key like 'vendor:c3_')
              and dedup_key not like 'c3-held%' and dedup_key <> 'vendor:c3-held'), 0,
  'E6e no seed in this file has inserted a job of any other kind or key');
select pg_temp.sweep();
select is((select array_agg(distinct kind order by kind) from public.jobs j
            where j.id not in (select id from c3_before) and j.dedup_key like 'vendor:c3_'),
  array['publish_vendor'], 'E6c the only kind queued after the sweep is publish_vendor');
select is((select count(*)::int from public.jobs where dedup_key like 'vendor:c3_' and (status <> 'pending' or attempts <> 0)), 0,
  'E6d nothing is claimed, run or completed');

-- ------------------------------------------------------------------ E8 access
select ok(has_function_privilege('service_role', 'public.seed_catalog(jsonb, text[])', 'execute'),
  'E8a service_role may execute seed_catalog');
select is(pg_temp.attempt('anon', 'select public.seed_catalog(''[]''::jsonb)'), '42501', 'E8b anon is refused (42501)');
select is(pg_temp.attempt('authenticated', 'select public.seed_catalog(''[]''::jsonb)'), '42501', 'E8c authenticated is refused (42501)');
select is((select count(*)::int from pg_proc p join pg_namespace n on n.oid = p.pronamespace
            where n.nspname in ('ops', 'public')
              and (has_function_privilege('anon', p.oid, 'execute') or has_function_privilege('authenticated', p.oid, 'execute'))
              and p.proname in ('seed_catalog', 'alias_reconcile', 'alias_key', 'alias_resolve_key')),
  0, 'E8d no seed or sweep helper is executable by anon or authenticated');
select is((select count(distinct p.proname)::int from pg_proc p join pg_namespace n on n.oid = p.pronamespace
            where n.nspname in ('ops', 'public')
              and p.proname in ('seed_catalog', 'alias_reconcile', 'alias_key', 'alias_resolve_key')),
  4, 'E8d2 every helper named in E8d exists');
select ok(not has_table_privilege('service_role', 'ops.alias_publish_queue', 'insert')
          and not has_table_privilege('service_role', 'ops.alias_publish_queue', 'select'),
  'E8e service_role still has no direct access to the publish queue');
select ok((select prosecdef and coalesce(proconfig, '{}') @> array['search_path=""']
             from pg_proc where oid = 'public.seed_catalog(jsonb, text[])'::regprocedure),
  'E8f seed_catalog is SECURITY DEFINER with search_path = ''''');

select * from finish();

rollback;
