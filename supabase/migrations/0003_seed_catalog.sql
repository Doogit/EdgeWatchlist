-- seed_catalog(p_catalog jsonb, p_retire_vendors text[]): one-transaction catalog
-- upsert, called by scripts/seed-catalog.ts through the Data API with the service
-- role key. An RPC is used because supabase-js upsert cannot target the expression
-- index product_aliases_lookup, and no DB_URL secret is allowed on hosted (D-58).
--
-- p_catalog is an array of vendor files: [{vendor: {...}, products: [...]}]. The
-- script validates every file first. The function checks the shape again (types,
-- required keys, non-empty products and aliases) and raises on any fault; allowed
-- values (status, kind, alias source) are left to the table check constraints.
--
-- Rules (execution plan U0.5):
--   * vendors:  upsert by slug. own_filer_org_ids is never written (stays empty
--               until the C7 work, and is kept if it is filled later).
--   * a vendor in the database but not in p_catalog is refused, unless its slug is
--     in p_retire_vendors: then its status becomes 'paused' and its products are
--     retired. Once paused with every product retired it is no longer refused.
--     A slug in p_retire_vendors that is not in the database is refused (a typo
--     would otherwise do nothing). retired_vendors lists each retire slug whose
--     vendor this run paused or whose products this run retired.
--   * products: upsert by (vendor_id, slug). version_pattern is never written, so
--               it stays null (D-22); a later phase owns it. A product that
--               reappears is un-retired (retired_at set back to null).
--   * products absent from the catalog: retired_at = now(), never deleted (C16).
--   * aliases:  upsert by (source, lower(vendor_string), lower(product_string)).
--               catalog/ is the source of truth for mapped aliases (D-48), so a
--               mapped alias (product_id not null) whose key is not in p_catalog is
--               deleted, including the aliases of a retired product. Nothing else
--               writes mapped aliases. Out-of-scope rows (product_id null) cannot be
--               written from catalog/ yet and are never deleted here; but if a
--               catalog alias has the same key, the catalog wins: the row is mapped
--               to the catalog product and out_of_scope_reason is cleared.
--               The alias row keeps the casing it was first inserted with.
--   * a row is written only when a value differs, so a second run changes nothing
--     (the products_updated trigger would otherwise bump updated_at).
--   * the result lists retired products ("vendor/slug"), paused vendors and removed
--     aliases, and the script prints them.
--
-- Rename procedure (C16): in catalog/vendors/<vendor>.json add the new product
-- with its new slug, keep the old name as an alias on the new product, and remove
-- the old product entry. The next run retires the old slug and moves the old
-- name's alias to the new product (the alias upsert re-points product_id).
--
-- Runs as the caller (service_role, which bypasses RLS and has table grants), so
-- it is not security definer. Execute is revoked from everyone but service_role.

create or replace function seed_catalog(p_catalog jsonb, p_retire_vendors text[] default '{}')
returns jsonb
language plpgsql
set search_path = public, pg_temp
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
   where not exists (select 1 from vendors v where v.slug = r);
  if missing is not null then
    raise exception 'seed_catalog: p_retire_vendors names vendors not in the database: %', missing;
  end if;

  select string_agg(v.slug, ', ' order by v.slug) into missing
    from vendors v
   where not exists (select 1 from jsonb_array_elements(p_catalog) e where e->'vendor'->>'slug' = v.slug)
     and not (v.slug = any (p_retire_vendors))
     and (v.status <> 'paused'
          or exists (select 1 from products pr where pr.vendor_id = v.id and pr.retired_at is null));
  if missing is not null then
    raise exception 'seed_catalog: vendors in the database but not in the catalog: %. Restore their files, or retire them on purpose by passing their slugs in p_retire_vendors', missing;
  end if;

  insert into vendors (slug, name, profile, own_filers, status)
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
         is distinct from (excluded.name, excluded.profile, excluded.own_filers, excluded.status);
  get diagnostics n_vendors = row_count;

  with u as (
    update vendors set status = 'paused'
     where slug = any (p_retire_vendors) and status <> 'paused'
    returning slug)
  select coalesce(array_agg(slug), '{}') into paused_now from u;

  insert into products (vendor_id, slug, name, kind, reviewed, platforms)
  select ven.id,
         p->>'slug',
         p->>'name',
         p->>'kind',
         (p->>'reviewed')::boolean,
         array(select jsonb_array_elements_text(p->'platforms'))
    from jsonb_array_elements(p_catalog) f
   cross join lateral jsonb_array_elements(f->'products') p
    join vendors ven on ven.slug = f->'vendor'->>'slug'
  on conflict (vendor_id, slug) do update
     set name = excluded.name,
         kind = excluded.kind,
         reviewed = excluded.reviewed,
         platforms = excluded.platforms,
         retired_at = null
   where (products.name, products.kind, products.reviewed, products.platforms, products.retired_at)
         is distinct from (excluded.name, excluded.kind, excluded.reviewed, excluded.platforms, null::timestamptz);
  get diagnostics n_products = row_count;

  with r as (
    update products pr
       set retired_at = now()
      from vendors v
     where v.id = pr.vendor_id
       and pr.retired_at is null
       and not exists (
         select 1
           from jsonb_array_elements(p_catalog) f
          cross join lateral jsonb_array_elements(f->'products') p
          where f->'vendor'->>'slug' = v.slug
            and p->>'slug' = pr.slug)
    returning v.slug || '/' || pr.slug as s)
  select coalesce(jsonb_agg(s order by s), '[]'::jsonb) into retired_products from r;

  -- a retired vendor is reported when this run paused it or retired any of its
  -- products, so one that was already 'paused' is still reported
  select coalesce(jsonb_agg(r order by r), '[]'::jsonb) into retired_vendors
    from unnest(p_retire_vendors) r
   where r = any (paused_now)
      or exists (select 1 from jsonb_array_elements_text(retired_products) s
                  where split_part(s, '/', 1) = r);

  with d as (
    delete from product_aliases pa
     where pa.product_id is not null
       and not exists (
         select 1
           from jsonb_array_elements(p_catalog) f
          cross join lateral jsonb_array_elements(f->'products') p
          cross join lateral jsonb_array_elements(p->'aliases') a
          where a->>'source' = pa.source
            and lower(a->>'vendor') = lower(pa.vendor_string)
            and lower(a->>'product') = lower(pa.product_string))
    returning pa.source, pa.vendor_string, pa.product_string)
  select coalesce(jsonb_agg(jsonb_build_object('source', source, 'vendor', vendor_string, 'product', product_string)
                            order by source, vendor_string, product_string), '[]'::jsonb)
    into removed_aliases from d;

  insert into product_aliases (vendor_id, product_id, source, vendor_string, product_string)
  select ven.id, pr.id, a->>'source', a->>'vendor', a->>'product'
    from jsonb_array_elements(p_catalog) f
   cross join lateral jsonb_array_elements(f->'products') p
   cross join lateral jsonb_array_elements(p->'aliases') a
    join vendors ven on ven.slug = f->'vendor'->>'slug'
    join products pr on pr.vendor_id = ven.id and pr.slug = p->>'slug'
  on conflict (source, lower(vendor_string), lower(product_string)) do update
     set vendor_id = excluded.vendor_id,
         product_id = excluded.product_id,
         out_of_scope_reason = null
   where (product_aliases.vendor_id, product_aliases.product_id, product_aliases.out_of_scope_reason)
         is distinct from (excluded.vendor_id, excluded.product_id, null::text);
  get diagnostics n_aliases = row_count;

  return jsonb_build_object(
    'vendors_written', n_vendors,
    'products_written', n_products,
    'products_retired', jsonb_array_length(retired_products),
    'aliases_written', n_aliases,
    'retired_products', retired_products,
    'retired_vendors', retired_vendors,
    'removed_aliases', removed_aliases);
end;
$$;

revoke all on function seed_catalog(jsonb, text[]) from public, anon, authenticated;
grant execute on function seed_catalog(jsonb, text[]) to service_role;
