-- U3.11: the publisher reads the catalog end-of-life fields (D-67, D-69; ARCHITECTURE 4.1, 4.2).
-- supabase/tests/publish-eol.sql is the spec.
--
-- 0020 added products.trains and upgrade_url and vendors.hosts and hardware_eol_url, but 0019's source RPCs do not
-- return them. This redefines two of them (create or replace keeps the owner and the grants: execute for
-- service_role only, revoked from public, anon and authenticated in 0019):
--   * publish_catalog_source(): 0019's definition plus, per vendor, 'hosts' and 'hardware_eol_url', and per product,
--     'trains' and 'upgrade_url'; each json null when the column is null.
--   * publish_safe_versions_source(p_product): 0019's definition plus 'trains', the product's lifecycle rows (json
--     null when none). The worker passes every key other than "*" as a known train and copies a row's eol from them.
-- No table changes and no new privileges (rule 4, D-42).

create or replace function public.publish_catalog_source() returns jsonb
language sql stable security definer set search_path = '' as $$
  select pg_catalog.jsonb_build_object('vendors', coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
    'slug', v.slug, 'name', v.name, 'profile', v.profile,
    'hosts', pg_catalog.to_jsonb(v.hosts), 'hardware_eol_url', v.hardware_eol_url,
    'products', coalesce((
      select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
               'slug', p.slug, 'name', p.name, 'kind', p.kind, 'version_pattern', p.version_pattern,
               'platforms', pg_catalog.to_jsonb(p.platforms),
               'aliases', coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                             'source', a.source, 'vendor', a.vendor_string, 'product', a.product_string) order by a.id)
                                      from public.product_aliases a where a.product_id = p.id), '[]'::jsonb),
               'trains', p.trains, 'upgrade_url', p.upgrade_url)
             || case when p.version_hint is null then '{}'::jsonb
                     else pg_catalog.jsonb_build_object('version_hint', p.version_hint) end
             order by p.slug)
        from public.products p where p.vendor_id = v.id and p.retired_at is null), '[]'::jsonb),
    'out_of_scope', coalesce((
      select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
               'source', a.source, 'vendor', a.vendor_string, 'product', a.product_string, 'reason', a.out_of_scope_reason) order by a.id)
        from public.product_aliases a where a.vendor_id = v.id and a.product_id is null), '[]'::jsonb))
    order by v.slug), '[]'::jsonb))
    from public.vendors v
$$;

-- One product's input to buildSafeVersionTable: its CNA entries per in-scope CVE, the vendor's count of open
-- unmapped product strings (D-13), known trains (the worker adds the catalog's train keys), the data date (the
-- newest change to one of the product's records, else the product row's own) and the product's lifecycle rows.
-- null: no such product.
create or replace function public.publish_safe_versions_source(p_product text) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare
  p record;
  n integer;
  r jsonb;
begin
  select count(*) into n from public.products where slug = p_product;
  if n = 0 then
    return null;
  elsif n > 1 then
    raise exception 'product slug % is not unique', p_product using errcode = '22023';
  end if;
  select pr.id, pr.slug, pr.version_pattern, pr.updated_at, pr.trains, v.id as vendor_id, v.slug as vendor_slug
    into p
    from public.products pr join public.vendors v on v.id = pr.vendor_id
   where pr.slug = p_product;
  with per_cve as (
    select c.cve_id, c.state, c.last_changed_at,
           pg_catalog.jsonb_agg(ops.publish_entry(e) order by e.id) as entries
      from public.affected_entries e
      join public.cve_records c on c.cve_id = e.cve_id and c.in_scope <> 'none'
     where e.product_id = p.id and e.container = 'cna'
     group by c.cve_id, c.state, c.last_changed_at)
  select pg_catalog.jsonb_build_object(
    'product', pg_catalog.jsonb_build_object('slug', p.slug, 'vendor', p.vendor_slug, 'version_pattern', p.version_pattern),
    'cves', coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('cve_id', x.cve_id, 'state', x.state, 'entries', x.entries)
                                                  order by x.cve_id) from per_cve x), '[]'::jsonb),
    'unmapped_count', (select count(distinct u.product_raw) from ops.publish_unmapped(p.vendor_id) u),
    'known_trains', '[]'::jsonb,
    'as_of', ops.publish_iso(coalesce((select pg_catalog.max(x.last_changed_at) from per_cve x), p.updated_at)),
    'trains', p.trains)
    into r;
  return r;
end;
$$;
