-- seed_catalog(p_catalog jsonb): one-transaction catalog upsert, called by
-- scripts/seed-catalog.ts through the Data API with the service role key.
-- An RPC is used because supabase-js upsert cannot target the expression index
-- product_aliases_lookup, and no DB_URL secret is allowed on hosted (D-58).
--
-- p_catalog is an array of validated vendor files: [{vendor: {...}, products: [...]}].
-- The script validates the shape first; the checks here are a backstop.
--
-- Rules (execution plan U0.5):
--   * vendors:  upsert by slug. own_filer_org_ids is never written (stays empty
--               until the C7 work, and is kept if it is filled later).
--   * products: upsert by (vendor_id, slug). version_pattern is never written, so
--               it stays null (D-22); a later phase owns it. A product that
--               reappears is un-retired (retired_at set back to null).
--   * products absent from the catalog: retired_at = now(), never deleted (C16).
--   * aliases:  upsert by (source, lower(vendor_string), lower(product_string)).
--               Never deleted here: manual and console aliases are not in catalog/.
--               The alias row keeps the casing it was first inserted with.
--   * a row is written only when a value differs, so a second run changes nothing
--     (the products_updated trigger would otherwise bump updated_at).
--
-- Rename procedure (C16): in catalog/vendors/<vendor>.json add the new product
-- with its new slug, keep the old name as an alias on the new product, and remove
-- the old product entry. The next run retires the old slug and moves the old
-- name's alias to the new product (the alias upsert re-points product_id).
--
-- Runs as the caller (service_role, which bypasses RLS and has table grants), so
-- it is not security definer. Execute is revoked from everyone but service_role.

create or replace function seed_catalog(p_catalog jsonb)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare
  n_vendors  integer;
  n_products integer;
  n_retired  integer;
  n_aliases  integer;
begin
  if p_catalog is null or jsonb_typeof(p_catalog) <> 'array' or jsonb_array_length(p_catalog) = 0 then
    raise exception 'seed_catalog: p_catalog must be a non-empty array';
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

  update products pr
     set retired_at = now()
   where pr.retired_at is null
     and not exists (
       select 1
         from jsonb_array_elements(p_catalog) f
        cross join lateral jsonb_array_elements(f->'products') p
         join vendors ven on ven.slug = f->'vendor'->>'slug'
        where ven.id = pr.vendor_id
          and p->>'slug' = pr.slug);
  get diagnostics n_retired = row_count;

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
    'products_retired', n_retired,
    'aliases_written', n_aliases);
end;
$$;

revoke all on function seed_catalog(jsonb) from public, anon, authenticated;
grant execute on function seed_catalog(jsonb) to service_role;
