-- A mapped alias that seed_catalog moves to another vendor queues the OLD vendor
-- for republish (migration 0026). Written before the migration (CI plan 4a).
--
-- seed_catalog's alias upsert returns only the new vendor, so without the
-- trigger the old vendor's file is never republished. Own vendors m6a, m6b.
-- One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(9);

create function pg_temp.al(v text, p text) returns jsonb language sql as $$
  select jsonb_build_object('source', 'cna', 'vendor', v, 'product', p)
$$;

create function pg_temp.prod(slug text, aliases jsonb) returns jsonb language sql as $$
  select jsonb_build_object('slug', slug, 'name', slug, 'kind', 'null'::jsonb, 'reviewed', false,
                            'platforms', '[]'::jsonb, 'aliases', aliases)
$$;

create function pg_temp.vend(slug text, prods jsonb) returns jsonb language sql as $$
  select jsonb_build_object(
    'vendor', jsonb_build_object('slug', slug, 'name', upper(slug), 'profile', 'generic',
                                 'status', 'pilot', 'own_filers', '[]'::jsonb),
    'products', prods)
$$;

-- moved = false: the alias m6x belongs to m6b-p1; true: it is listed on m6a-p1.
create function pg_temp.cat(moved boolean) returns jsonb language sql as $$
  select jsonb_build_array(
    pg_temp.vend('m6a', jsonb_build_array(pg_temp.prod('m6a-p1',
      jsonb_build_array(pg_temp.al('M6A', 'm6a-p1x'))
        || case when moved then jsonb_build_array(pg_temp.al('M6B', 'm6x')) else '[]'::jsonb end))),
    pg_temp.vend('m6b', jsonb_build_array(pg_temp.prod('m6b-p1',
      jsonb_build_array(pg_temp.al('M6B', 'm6b-p1x'))
        || case when moved then '[]'::jsonb else jsonb_build_array(pg_temp.al('M6B', 'm6x')) end))))
$$;

create function pg_temp.q(slug text) returns int language sql as $$
  select count(*)::int from ops.alias_publish_queue
   where vendor_id = (select id from public.vendors where vendors.slug = q.slug)
$$;

create function pg_temp.clear() returns void language sql as $$
  delete from ops.alias_publish_queue where vendor_id in (select id from public.vendors where slug like 'm6_')
$$;

create function pg_temp.go(moved boolean) returns void language sql as $$
  select public.seed_catalog(pg_temp.cat(moved), '{}')
$$;

select pg_temp.go(false);
select is((select v.slug from public.product_aliases pa join public.vendors v on v.id = pa.vendor_id
            where pa.source = 'cna' and pa.vendor_string = 'M6B' and pa.product_string = 'm6x'),
  'm6b', 'M1 before the move the alias belongs to m6b');

select pg_temp.clear();
select is(public.seed_catalog(pg_temp.cat(true), '{}') -> 'vendors_queued', '["m6a"]'::jsonb,
  'M2 vendors_queued still lists only the new vendor');
select is((select v.slug from public.product_aliases pa join public.vendors v on v.id = pa.vendor_id
            where pa.source = 'cna' and pa.vendor_string = 'M6B' and pa.product_string = 'm6x'),
  'm6a', 'M3 the alias now belongs to m6a');
select is(pg_temp.q('m6b'), 1, 'M4 the old vendor m6b is on the publish queue');
select ok(pg_temp.q('m6a') >= 1, 'M5 the new vendor m6a is on the publish queue');

-- the trigger function: definer, empty search_path, not callable by API roles
select ok((select prosecdef and coalesce(proconfig, '{}') @> array['search_path=""']
             from pg_proc where oid = 'ops.product_aliases_old_vendor_trg()'::regprocedure),
  'M6 the old-vendor trigger function is SECURITY DEFINER with search_path = ''''');
select ok(not has_function_privilege('anon', 'ops.product_aliases_old_vendor_trg()', 'execute')
          and not has_function_privilege('authenticated', 'ops.product_aliases_old_vendor_trg()', 'execute'),
  'M7 anon and authenticated cannot execute it');
select is((select pg_get_userbyid(proowner) from pg_proc
            where oid = 'ops.product_aliases_old_vendor_trg()'::regprocedure),
  'postgres', 'M8 it is owned by postgres');
select is((select count(*)::int from pg_trigger
            where tgrelid = 'public.product_aliases'::regclass and tgname = 'product_aliases_old_vendor_upd'
              and not tgisinternal),
  1, 'M9 the AFTER UPDATE trigger exists on product_aliases');

select * from finish();

rollback;
