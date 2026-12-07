-- U2.3 catalog seed marks changed vendors for republish.
-- supabase/tests/catalog-seed-publish.sql and catalog-seed-concurrency.sh are the spec.
--
-- seed_catalog keeps 0003's signature, rules and result fields. Added:
--   * every vendor with at least one real write in the call is appended to
--     ops.alias_publish_queue (0011). A real write is: the vendor inserted or a
--     vendor column changed (including paused by p_retire_vendors), a product
--     inserted, changed, retired or un-retired, or a mapped alias inserted,
--     changed or deleted. The rows the call writes already decide this (each
--     write is skipped when nothing differs), so a seed that changes nothing
--     marks nothing. The next ops.alias_reconcile() sweep (every 15 minutes)
--     turns each mark into one publish_vendor job (dedup vendor:<slug>).
--   * the result gains the add-only field vendors_queued: the marked slugs, sorted.
--
-- Locks: the seed never touches public.jobs. The queue is a plain append-only
-- table with no unique index, so its insert never waits on a pending job, an
-- entry or a running sweep. (0011's alias triggers still lock entries only
-- with SKIP LOCKED.)
--
-- Security: ops is not usable by service_role (0004), so the function is now
-- security definer to append to the queue. search_path is empty and every
-- table is schema-qualified. Execute stays with service_role only, as in 0003.
--
-- Not covered: an out-of-scope alias (product_id null) that a catalog alias
-- re-points from another vendor marks only the catalog vendor; 0011's alias
-- trigger still queues the old vendor when it has CNA entries for that string.

create or replace function public.seed_catalog(p_catalog jsonb, p_retire_vendors text[] default '{}')
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  jf jsonb;
  jp jsonb;
  ja jsonb;
  fidx bigint;
  pidx bigint;
  aidx bigint;
  loc text;
  missing text;
  n_vendors  integer;
  n_products integer;
  n_aliases  integer;
  retired_products jsonb;
  retired_vendors  jsonb;
  paused_now       text[];
  removed_aliases  jsonb;
  touched          bigint[];
  ids              bigint[];
  vendors_queued   jsonb;
begin
  if p_catalog is null or jsonb_typeof(p_catalog) <> 'array' or jsonb_array_length(p_catalog) = 0 then
    raise exception 'seed_catalog: p_catalog must be a non-empty array';
  end if;
  p_retire_vendors := coalesce(p_retire_vendors, '{}');

  -- shape backstop: jsonb_array_elements(null) yields no rows, so a missing key
  -- would otherwise be read as "empty" and retire or drop rows without an error
  for jf, fidx in select e.value, e.ordinality - 1 from jsonb_array_elements(p_catalog) with ordinality e loop
    loc := format('p_catalog[%s]', fidx);
    if jsonb_typeof(jf) is distinct from 'object' then
      raise exception 'seed_catalog: %: must be an object', loc;
    end if;
    if exists (select 1 from jsonb_object_keys(jf) k where k not in ('vendor', 'products')) then
      raise exception 'seed_catalog: %: only vendor and products are allowed', loc;
    end if;
    if jsonb_typeof(jf->'vendor') is distinct from 'object'
       or jsonb_typeof(jf->'vendor'->'slug') is distinct from 'string'
       or jsonb_typeof(jf->'vendor'->'name') is distinct from 'string'
       or jsonb_typeof(jf->'vendor'->'profile') is distinct from 'string'
       or jsonb_typeof(jf->'vendor'->'status') is distinct from 'string'
       or jsonb_typeof(jf->'vendor'->'own_filers') is distinct from 'array' then
      raise exception 'seed_catalog: %.vendor: needs string slug, name, profile, status and array own_filers', loc;
    end if;
    if jsonb_typeof(jf->'products') is distinct from 'array' or jsonb_array_length(jf->'products') = 0 then
      raise exception 'seed_catalog: %.products: must be a non-empty array', loc;
    end if;
    for jp, pidx in select e.value, e.ordinality - 1 from jsonb_array_elements(jf->'products') with ordinality e loop
      if jsonb_typeof(jp) is distinct from 'object'
         or jsonb_typeof(jp->'slug') is distinct from 'string'
         or jsonb_typeof(jp->'name') is distinct from 'string'
         or coalesce(jsonb_typeof(jp->'kind'), 'missing') not in ('string', 'null')
         or jsonb_typeof(jp->'reviewed') is distinct from 'boolean'
         or jsonb_typeof(jp->'platforms') is distinct from 'array' then
        raise exception 'seed_catalog: %.products[%]: needs string slug and name, string or null kind, boolean reviewed and array platforms', loc, pidx;
      end if;
      if jsonb_typeof(jp->'aliases') is distinct from 'array' or jsonb_array_length(jp->'aliases') = 0 then
        raise exception 'seed_catalog: %.products[%].aliases: must be a non-empty array', loc, pidx;
      end if;
      for ja, aidx in select e.value, e.ordinality - 1 from jsonb_array_elements(jp->'aliases') with ordinality e loop
        if jsonb_typeof(ja) is distinct from 'object'
           or jsonb_typeof(ja->'source') is distinct from 'string'
           or jsonb_typeof(ja->'vendor') is distinct from 'string'
           or jsonb_typeof(ja->'product') is distinct from 'string' then
          raise exception 'seed_catalog: %.products[%].aliases[%]: needs string source, vendor and product', loc, pidx, aidx;
        end if;
      end loop;
    end loop;
  end loop;

  select string_agg(r, ', ' order by r) into missing
    from unnest(p_retire_vendors) r
   where exists (select 1 from jsonb_array_elements(p_catalog) e where e->'vendor'->>'slug' = r);
  if missing is not null then
    raise exception 'seed_catalog: vendors both in the catalog and in p_retire_vendors: %', missing;
  end if;

  select string_agg(r, ', ' order by r) into missing
    from unnest(p_retire_vendors) r
   where not exists (select 1 from public.vendors v where v.slug = r);
  if missing is not null then
    raise exception 'seed_catalog: p_retire_vendors names vendors not in the database: %', missing;
  end if;

  select string_agg(v.slug, ', ' order by v.slug) into missing
    from public.vendors v
   where not exists (select 1 from jsonb_array_elements(p_catalog) e where e->'vendor'->>'slug' = v.slug)
     and not (v.slug = any (p_retire_vendors))
     and (v.status <> 'paused'
          or exists (select 1 from public.products pr where pr.vendor_id = v.id and pr.retired_at is null));
  if missing is not null then
    raise exception 'seed_catalog: vendors in the database but not in the catalog: %. Restore their files, or retire them on purpose by passing their slugs in p_retire_vendors', missing;
  end if;

  with w as (
    insert into public.vendors (slug, name, profile, own_filers, status)
    select f->'vendor'->>'slug',
           f->'vendor'->>'name',
           f->'vendor'->>'profile',
           array(select jsonb_array_elements_text(f->'vendor'->'own_filers')),
           f->'vendor'->>'status'
      from jsonb_array_elements(p_catalog) f
    on conflict (slug) do update
       set name = excluded.name,
           profile = excluded.profile,
           own_filers = excluded.own_filers,
           status = excluded.status
     where (vendors.name, vendors.profile, vendors.own_filers, vendors.status)
           is distinct from (excluded.name, excluded.profile, excluded.own_filers, excluded.status)
    returning id)
  select coalesce(array_agg(id), '{}'), count(*) into touched, n_vendors from w;

  with u as (
    update public.vendors set status = 'paused'
     where slug = any (p_retire_vendors) and status <> 'paused'
    returning id, slug)
  select coalesce(array_agg(slug), '{}'), coalesce(array_agg(id), '{}') into paused_now, ids from u;
  touched := touched || ids;

  with w as (
    insert into public.products (vendor_id, slug, name, kind, reviewed, platforms)
    select ven.id,
           p->>'slug',
           p->>'name',
           p->>'kind',
           (p->>'reviewed')::boolean,
           array(select jsonb_array_elements_text(p->'platforms'))
      from jsonb_array_elements(p_catalog) f
     cross join lateral jsonb_array_elements(f->'products') p
      join public.vendors ven on ven.slug = f->'vendor'->>'slug'
    on conflict (vendor_id, slug) do update
       set name = excluded.name,
           kind = excluded.kind,
           reviewed = excluded.reviewed,
           platforms = excluded.platforms,
           retired_at = null
     where (products.name, products.kind, products.reviewed, products.platforms, products.retired_at)
           is distinct from (excluded.name, excluded.kind, excluded.reviewed, excluded.platforms, null::timestamptz)
    returning vendor_id)
  select coalesce(array_agg(vendor_id), '{}'), count(*) into ids, n_products from w;
  touched := touched || ids;

  with r as (
    update public.products pr
       set retired_at = now()
      from public.vendors v
     where v.id = pr.vendor_id
       and pr.retired_at is null
       and not exists (
         select 1
           from jsonb_array_elements(p_catalog) f
          cross join lateral jsonb_array_elements(f->'products') p
          where f->'vendor'->>'slug' = v.slug
            and p->>'slug' = pr.slug)
    returning v.id, v.slug || '/' || pr.slug as s)
  select coalesce(jsonb_agg(s order by s), '[]'::jsonb), coalesce(array_agg(id), '{}')
    into retired_products, ids from r;
  touched := touched || ids;

  -- a retired vendor is reported when this run paused it or retired any of its
  -- products, so one that was already 'paused' is still reported
  select coalesce(jsonb_agg(r order by r), '[]'::jsonb) into retired_vendors
    from unnest(p_retire_vendors) r
   where r = any (paused_now)
      or exists (select 1 from jsonb_array_elements_text(retired_products) s
                  where split_part(s, '/', 1) = r);

  with d as (
    delete from public.product_aliases pa
     where pa.product_id is not null
       and not exists (
         select 1
           from jsonb_array_elements(p_catalog) f
          cross join lateral jsonb_array_elements(f->'products') p
          cross join lateral jsonb_array_elements(p->'aliases') a
          where a->>'source' = pa.source
            and lower(a->>'vendor') = lower(pa.vendor_string)
            and lower(a->>'product') = lower(pa.product_string))
    returning pa.vendor_id, pa.source, pa.vendor_string, pa.product_string)
  select coalesce(jsonb_agg(jsonb_build_object('source', source, 'vendor', vendor_string, 'product', product_string)
                            order by source, vendor_string, product_string), '[]'::jsonb),
         coalesce(array_agg(vendor_id), '{}')
    into removed_aliases, ids from d;
  touched := touched || ids;

  with w as (
    insert into public.product_aliases (vendor_id, product_id, source, vendor_string, product_string)
    select ven.id, pr.id, a->>'source', a->>'vendor', a->>'product'
      from jsonb_array_elements(p_catalog) f
     cross join lateral jsonb_array_elements(f->'products') p
     cross join lateral jsonb_array_elements(p->'aliases') a
      join public.vendors ven on ven.slug = f->'vendor'->>'slug'
      join public.products pr on pr.vendor_id = ven.id and pr.slug = p->>'slug'
    on conflict (source, lower(vendor_string), lower(product_string)) do update
       set vendor_id = excluded.vendor_id,
           product_id = excluded.product_id,
           out_of_scope_reason = null
     where (product_aliases.vendor_id, product_aliases.product_id, product_aliases.out_of_scope_reason)
           is distinct from (excluded.vendor_id, excluded.product_id, null::text)
    returning vendor_id)
  select coalesce(array_agg(vendor_id), '{}'), count(*) into ids, n_aliases from w;
  touched := touched || ids;

  -- Mark each touched vendor once. The queue has no unique index, so this
  -- insert never waits on another transaction.
  insert into ops.alias_publish_queue (vendor_id)
  select distinct t from unnest(touched) t where t is not null order by t;

  select coalesce(jsonb_agg(v.slug order by v.slug), '[]'::jsonb) into vendors_queued
    from public.vendors v
   where v.id in (select t from unnest(touched) t);

  return jsonb_build_object(
    'vendors_written', n_vendors,
    'products_written', n_products,
    'products_retired', jsonb_array_length(retired_products),
    'aliases_written', n_aliases,
    'retired_products', retired_products,
    'retired_vendors', retired_vendors,
    'removed_aliases', removed_aliases,
    'vendors_queued', vendors_queued);
end;
$$;

revoke all on function public.seed_catalog(jsonb, text[]) from public, anon, authenticated;
grant execute on function public.seed_catalog(jsonb, text[]) to service_role;
