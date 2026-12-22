-- Override reach, database side (D-47 and rule 6, 2026-12-21). supabase/tests/override-reach.sql
-- is the spec.
--
-- Deploy order: this migration first; it is inert until ingest builds override-only entries. An
-- ingest-cves, ingest-kev or worker that predates it ignores the new "vendor_id" key.
--
-- An unverified_overrides row may give each listed product that has no CNA entry on its CVE one
-- override-only entry: container 'cna', product_raw '' (no CNA product string), the row's vendor,
-- the listed product and only the unreadable override rule, so every version of that product is
-- unverified. This migration gets the database ready for such entries:
--
-- 1. public.catalog_kev(): 0026's function, with each "overrides" element also carrying the row's
--    vendor_id (an id, no free text), so ingest knows which vendor's CNA entry a row needs. "rev"
--    is computed as before over the elements, so applying this changes rev once and a write in
--    flight that read the old rev fails once with 40001 and is retried (as 0026 notes).
-- 2. ops.entry_attributed(): 0024's function, now also true for an override-only entry: vendor_raw
--    and product_raw '' and a row of the same CVE and vendor that lists the entry's product. Its
--    callers (the resolve-at-write trigger, ops.alias_resolve_key and ops.alias_reconcile steps 1 to
--    3) then keep its product and open no unmapped_product issue for it, as for a KEV-attributed
--    entry. No new column: the row itself is the marker, as in 0024. Any other entry with
--    product_raw '' is unmapped as before.
-- 3. product_aliases refuses a product_string whose alias key (ops.alias_key) is '', so no alias
--    can ever match key '' (the lint already refuses one; this is the backstop seed_catalog lacks).
--    The CHECK writes ops.alias_key's trim out, so service_role writes still work.
-- Same signatures and grants; nothing new for anon or authenticated.

-- ============================================================ catalog_kev
-- 0026's function; the one changed line is marked "0031".
create or replace function public.catalog_kev()
returns jsonb
language sql
stable
set search_path = ''
as $$
  select pg_catalog.jsonb_build_object(
    'kev_ids', coalesce((select pg_catalog.jsonb_agg(s.cve_id order by s.cve_id)
                           from public.cve_signals s where s.kev_added is not null), '[]'::jsonb),
    'attributions', x.a,
    'overrides', x.o,
    'rev', pg_catalog.md5(x.a::text || x.o::text))
  from (select coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                  'vendor_id', a.vendor_id, 'cve_id', a.cve_id,
                                  'assigner_org_id', a.assigner_org_id::text,
                                  'cna_vendor', a.cna_vendor, 'cna_product', a.cna_product,
                                  'product_ids', pg_catalog.to_jsonb(a.product_ids)) order by a.cve_id)
                           from public.kev_attributions a), '[]'::jsonb) as a,
               coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                  'cve_id', o.cve_id, 'vendor_id', o.vendor_id, -- 0031
                                  'product_ids', pg_catalog.to_jsonb(o.product_ids)) order by o.cve_id)
                           from public.unverified_overrides o), '[]'::jsonb) as o) x
$$;
-- create or replace keeps the grants; restated so this file reads on its own.
revoke all on function public.catalog_kev() from public, anon, authenticated;
grant execute on function public.catalog_kev() to service_role;

-- ============================================================ marker
-- True when a kev_attributions row put this CNA entry on this product, or (0031) when it is an
-- override-only entry: no vendor or product string, and an unverified_overrides row of its CVE and vendor
-- lists its product. Plain SQL with qualified names and no settings, so the planner inlines it.
create or replace function ops.entry_attributed(p_cve_id text, p_vendor_id bigint, p_vendor_raw text, p_product_raw text, p_product_id bigint)
returns boolean
language sql
stable
as $$
  select exists (
    select 1 from public.kev_attributions k
     where k.cve_id = p_cve_id and k.vendor_id = p_vendor_id
       and k.cna_vendor = p_vendor_raw and k.cna_product = p_product_raw
       and p_product_id = any (k.product_ids))
  or (p_vendor_raw = '' and p_product_raw = '' and exists (                   -- 0031
    select 1 from public.unverified_overrides o
     where o.cve_id = p_cve_id and o.vendor_id = p_vendor_id
       and p_product_id = any (o.product_ids)))
$$;
revoke all on function ops.entry_attributed(text, bigint, text, text, bigint) from public, anon, authenticated, service_role;

-- ============================================================ product_aliases
-- Refuses a product string whose alias key is '' (ops.alias_key, 0011, trims spaces, tabs, line
-- breaks and other blank characters, then lowercases), the key an override-only entry has. The
-- trim is ops.alias_key's body written out, with the same characters as escapes, as 0011's index
-- does: a CHECK is evaluated as the writing role (service_role), which may execute nothing in ops.
-- Keep the character set identical to ops.alias_key's.
alter table public.product_aliases
  add constraint product_aliases_product_string_not_blank check (pg_catalog.btrim(product_string,
    E' \t\n\u000B\f\r\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000\uFEFF') <> '');
