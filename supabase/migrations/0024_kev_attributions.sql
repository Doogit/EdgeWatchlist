-- KEV records whose CNA vendor names no catalog vendor (D-13, D-47, D-48, 2026-12-14).
-- supabase/tests/kev-attributions.sql is the spec.
--
-- Deploy order: this migration first, then ingest-cves, ingest-kev and the worker
-- (they call catalog_kev()).
--
-- 1. public.kev_attributions: the catalog's hand-reviewed rows (catalog/vendors/*.json
--    "kev_attributions"), one per CVE. Each pins the record's assigner org id and its
--    exact CNA vendor and product strings, and lists the products of its vendor file
--    the one CNA entry is put on. Deny by default, as the other catalog tables: row-level
--    security on with no policies, nothing for anon or authenticated.
-- 2. public.catalog_kev(): what ingest needs besides the aliases: the ids of stored
--    records on KEV (cve_signals.kev_added set) and every attribution row. service_role
--    only.
-- 3. seed_catalog: 0021's function with the vendor file's optional "kev_attributions"
--    added. The backstop refuses a malformed row, a product slug that is not in the same
--    vendor file and a CVE listed twice. catalog/ owns the rows (D-48): the table then
--    holds exactly the rows sent; an absent key means none for that file. The result
--    shape is unchanged. A row inserted, changed or removed re-parses its stored record:
--    the record's entries get the stale marker version 'kev_attribution' and a
--    renormalize_cve job is queued (see the seed's comment).
-- 4. The 0011 alias authority leaves attributed entries alone. An attributed entry has
--    no alias by design (the lint refuses an alias for a row's cna_product), so the
--    resolve-at-write trigger, ops.alias_resolve_key and ops.alias_reconcile would set
--    its product_id to null and open an unmapped_product issue. Each now skips an entry
--    that a row covers (ops.entry_attributed: same CVE, vendor, both CNA strings, and a
--    product_id the row lists). No new column: the row itself is the marker.
-- 5. A stale-attribution issue (raw_value starting "attribution no longer matches CNA
--    data", written by ingest when a row no longer matches its record) is never resolved
--    automatically: it has no alias to wait for, and its record may be out of scope with
--    no entry at all, which the sweep would read as an orphan. Only a person resolves it
--    (docs/ops/unmapped-report.md says when and how).
--    Every other unmapped_product issue behaves as before (all open ones carry an empty
--    raw_value on hosted, 2026-12-14).
-- 6. ops_status.kev_not_pulled_in_over_24h (ops-status 1.3, additive): the CVE ids of KEV
--    records still not pulled in after 24 hours, for the ops check's kev-not-pulled-in rule.
--    ops.refresh_status() is 0022's text plus this one column.
--    ops_status.kev_not_pulled_in_bad_ids counts such issues whose cve_id is not a CVE id.
-- 7. public.renormalize_cve_descope: a renormalize_cve job whose re-parse is out of scope
--    (its CVE left KEV, or a catalog change) descopes the record as ingest does for an
--    upstream update (0007): entries removed, in_scope 'none', the record kept, issues
--    written and its vendors' publish jobs queued. Same checks as renormalize_cve_apply
--    (0012). service_role only.
-- 8. The attribution rev check (review r3 S1): catalog_kev() returns "rev", a hash of the
--    attribution rows; the worker's apply (a new 8-argument renormalize_cve_apply that wraps
--    0012's) and descope, and the ingest runs (a trigger on ingest_runs), refuse a write parsed
--    with rows a seed has changed since (40001), ordered against the seed by advisory lock 24001.
--    See "attribution rev check" at the end.
-- Everything else in the redefined functions is 0011's (or 0021's, or 0022's) text unchanged.

-- ============================================================ table
create table public.kev_attributions (
  cve_id          text primary key check (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
  vendor_id       bigint not null references public.vendors (id) on delete cascade,
  assigner_org_id uuid not null,
  cna_vendor      text not null,
  cna_product     text not null check (cna_product <> ''),
  product_ids     bigint[] not null check (pg_catalog.cardinality(product_ids) > 0),
  basis           text not null check (pg_catalog.btrim(basis) <> ''),
  reviewed        date not null
);
alter table public.kev_attributions enable row level security;
revoke all on public.kev_attributions from public, anon, authenticated;

-- ============================================================ catalog_kev
-- Read by ingest-cves, ingest-kev, the worker and the backfill with the rest of the catalog. jsonb,
-- so PostgREST's row limit does not cut it. "rev" is the md5 of the attribution rows as returned;
-- every write built from a parse sends it back (see "attribution rev check" below).
create function public.catalog_kev()
returns jsonb
language sql
stable
set search_path = ''
as $$
  select pg_catalog.jsonb_build_object(
    'kev_ids', coalesce((select pg_catalog.jsonb_agg(s.cve_id order by s.cve_id)
                           from public.cve_signals s where s.kev_added is not null), '[]'::jsonb),
    'attributions', x.a,
    'rev', pg_catalog.md5(x.a::text))
  from (select coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                  'vendor_id', a.vendor_id, 'cve_id', a.cve_id,
                                  'assigner_org_id', a.assigner_org_id::text,
                                  'cna_vendor', a.cna_vendor, 'cna_product', a.cna_product,
                                  'product_ids', pg_catalog.to_jsonb(a.product_ids)) order by a.cve_id)
                           from public.kev_attributions a), '[]'::jsonb) as a) x
$$;
revoke all on function public.catalog_kev() from public, anon, authenticated;
grant execute on function public.catalog_kev() to service_role;

-- ============================================================ marker
-- True when a kev_attributions row put this CNA entry on this product. Plain SQL with
-- qualified names, so the planner inlines it.
create function ops.entry_attributed(p_cve_id text, p_vendor_id bigint, p_vendor_raw text, p_product_raw text, p_product_id bigint)
returns boolean
language sql
stable
as $$
  select exists (
    select 1 from public.kev_attributions k
     where k.cve_id = p_cve_id and k.vendor_id = p_vendor_id
       and k.cna_vendor = p_vendor_raw and k.cna_product = p_product_raw
       and p_product_id = any (k.product_ids))
$$;
revoke all on function ops.entry_attributed(text, bigint, text, text, bigint) from public, anon, authenticated, service_role;

-- ============================================================ seed_catalog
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
  n_out_of_scope   integer;
  removed_oos      jsonb;
  kev_changed      text[];
  kev_more         text[];
  kev_version      bigint;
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
    if exists (select 1 from jsonb_object_keys(jf) k where k not in ('vendor', 'products', 'out_of_scope', 'kev_attributions')) then
      raise exception 'seed_catalog: %: only vendor, products, out_of_scope and kev_attributions are allowed', loc;
    end if;
    if jf ? 'out_of_scope' then
      if jsonb_typeof(jf->'out_of_scope') is distinct from 'array' then
        raise exception 'seed_catalog: %.out_of_scope: must be an array when present', loc;
      end if;
      for ja, aidx in select e.value, e.ordinality - 1 from jsonb_array_elements(jf->'out_of_scope') with ordinality e loop
        if jsonb_typeof(ja) is distinct from 'object'
           or jsonb_typeof(ja->'source') is distinct from 'string'
           or jsonb_typeof(ja->'vendor') is distinct from 'string'
           or jsonb_typeof(ja->'product') is distinct from 'string'
           or jsonb_typeof(ja->'reason') is distinct from 'string'
           or btrim(ja->>'reason') = '' then
          raise exception 'seed_catalog: %.out_of_scope[%]: needs string source, vendor and product and a non-empty string reason', loc, aidx;
        end if;
      end loop;
    end if;
    if jf ? 'kev_attributions' then
      if jsonb_typeof(jf->'kev_attributions') is distinct from 'array' then
        raise exception 'seed_catalog: %.kev_attributions: must be an array when present', loc;
      end if;
      for ja, aidx in select e.value, e.ordinality - 1 from jsonb_array_elements(jf->'kev_attributions') with ordinality e loop
        if jsonb_typeof(ja) is distinct from 'object'
           or jsonb_typeof(ja->'cve_id') is distinct from 'string'
           or jsonb_typeof(ja->'assigner_org_id') is distinct from 'string'
           or jsonb_typeof(ja->'cna_vendor') is distinct from 'string'
           or jsonb_typeof(ja->'cna_product') is distinct from 'string'
           or jsonb_typeof(ja->'basis') is distinct from 'string'
           or jsonb_typeof(ja->'reviewed') is distinct from 'string'
           or jsonb_typeof(ja->'products') is distinct from 'array' then
          raise exception 'seed_catalog: %.kev_attributions[%]: needs string cve_id, assigner_org_id, cna_vendor, cna_product, basis and reviewed and an array products', loc, aidx;
        end if;
        if ja->>'cve_id' !~ '^CVE-[0-9]{4}-[0-9]{4,}$'
           or ja->>'assigner_org_id' !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
           or ja->>'cna_product' = ''
           or btrim(ja->>'basis') = ''
           or ja->>'reviewed' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
           or jsonb_array_length(ja->'products') = 0
           or exists (select 1 from jsonb_array_elements(ja->'products') e where jsonb_typeof(e) <> 'string') then
          raise exception 'seed_catalog: %.kev_attributions[%]: needs a CVE id, a lowercase UUID assigner_org_id, a non-empty cna_product and basis, a YYYY-MM-DD reviewed and a non-empty array of product slugs', loc, aidx;
        end if;
        select string_agg(s, ', ' order by s) into missing
          from jsonb_array_elements_text(ja->'products') s
         where not exists (select 1 from jsonb_array_elements(jf->'products') p where p->>'slug' = s);
        if missing is not null then
          raise exception 'seed_catalog: %.kev_attributions[%]: products not in this vendor file: %', loc, aidx, missing;
        end if;
      end loop;
    end if;
    if jsonb_typeof(jf->'vendor') is distinct from 'object'
       or jsonb_typeof(jf->'vendor'->'slug') is distinct from 'string'
       or jsonb_typeof(jf->'vendor'->'name') is distinct from 'string'
       or jsonb_typeof(jf->'vendor'->'profile') is distinct from 'string'
       or jsonb_typeof(jf->'vendor'->'status') is distinct from 'string'
       or jsonb_typeof(jf->'vendor'->'own_filers') is distinct from 'array' then
      raise exception 'seed_catalog: %.vendor: needs string slug, name, profile, status and array own_filers', loc;
    end if;
    if jf->'vendor' ? 'own_filer_org_ids'
       and (jsonb_typeof(jf->'vendor'->'own_filer_org_ids') is distinct from 'array'
            or exists (select 1 from jsonb_array_elements(jf->'vendor'->'own_filer_org_ids') e
                        where jsonb_typeof(e) <> 'string')) then
      raise exception 'seed_catalog: %.vendor.own_filer_org_ids: must be an array of strings when present', loc;
    end if;
    if jf->'vendor' ? 'hosts'
       and jsonb_typeof(jf->'vendor'->'hosts') <> 'null'
       and (jsonb_typeof(jf->'vendor'->'hosts') <> 'array'
            or exists (select 1 from jsonb_array_elements(jf->'vendor'->'hosts') e
                        where jsonb_typeof(e) <> 'string')) then
      raise exception 'seed_catalog: %.vendor.hosts: must be an array of strings or null when present', loc;
    end if;
    if jf->'vendor' ? 'hardware_eol_url' and jsonb_typeof(jf->'vendor'->'hardware_eol_url') not in ('string', 'null') then
      raise exception 'seed_catalog: %.vendor.hardware_eol_url: must be a string or null when present', loc;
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
      if jp ? 'version_hint' and jsonb_typeof(jp->'version_hint') not in ('string', 'null') then
        raise exception 'seed_catalog: %.products[%].version_hint: must be a string or null when present', loc, pidx;
      end if;
      if jp ? 'version_pattern' and jsonb_typeof(jp->'version_pattern') not in ('string', 'null') then
        raise exception 'seed_catalog: %.products[%].version_pattern: must be a string or null when present', loc, pidx;
      end if;
      if jp ? 'trains'
         and jsonb_typeof(jp->'trains') <> 'null'
         and (jsonb_typeof(jp->'trains') <> 'array'
              or exists (select 1 from jsonb_array_elements(jp->'trains') e
                          where jsonb_typeof(e) <> 'object')) then
        raise exception 'seed_catalog: %.products[%].trains: must be an array of objects or null when present', loc, pidx;
      end if;
      if jp ? 'upgrade_url' and jsonb_typeof(jp->'upgrade_url') not in ('string', 'null') then
        raise exception 'seed_catalog: %.products[%].upgrade_url: must be a string or null when present', loc, pidx;
      end if;
      if jp ? 'partial_exact_lists' and jsonb_typeof(jp->'partial_exact_lists') is distinct from 'boolean' then
        raise exception 'seed_catalog: %.products[%].partial_exact_lists: must be a boolean when present', loc, pidx;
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

  -- one attribution row per CVE over all files
  select string_agg(c, ', ' order by c) into missing
    from (select r->>'cve_id' as c
            from jsonb_array_elements(p_catalog) f
           cross join lateral jsonb_array_elements(coalesce(f->'kev_attributions', '[]'::jsonb)) r
           group by 1 having count(*) > 1) d;
  if missing is not null then
    raise exception 'seed_catalog: kev_attributions list a CVE more than once: %', missing;
  end if;

  -- one row per key: a string cannot be both a product alias and out of scope
  select string_agg(distinct format('%s "%s" / "%s"', o->>'source', o->>'vendor', o->>'product'), ', ') into missing
    from jsonb_array_elements(p_catalog) f
   cross join lateral jsonb_array_elements(coalesce(f->'out_of_scope', '[]'::jsonb)) o
   where exists (
           select 1
             from jsonb_array_elements(p_catalog) g
            cross join lateral jsonb_array_elements(g->'products') p
            cross join lateral jsonb_array_elements(p->'aliases') a
            where a->>'source' = o->>'source'
              and lower(a->>'vendor') = lower(o->>'vendor')
              and lower(a->>'product') = lower(o->>'product'));
  if missing is not null then
    raise exception 'seed_catalog: out_of_scope strings that are also product aliases: %', missing;
  end if;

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
    insert into public.vendors (slug, name, profile, own_filers, own_filer_org_ids, status, hosts, hardware_eol_url)
    select f->'vendor'->>'slug',
           f->'vendor'->>'name',
           f->'vendor'->>'profile',
           array(select jsonb_array_elements_text(f->'vendor'->'own_filers')),
           case when f->'vendor' ? 'own_filer_org_ids'
                then array(select jsonb_array_elements_text(f->'vendor'->'own_filer_org_ids'))::uuid[]
                else coalesce(ex.own_filer_org_ids, '{}') end,
           f->'vendor'->>'status',
           case when not (f->'vendor' ? 'hosts') then ex.hosts
                when jsonb_typeof(f->'vendor'->'hosts') = 'array'
                then array(select jsonb_array_elements_text(f->'vendor'->'hosts'))
                else null end,
           case when f->'vendor' ? 'hardware_eol_url' then f->'vendor'->>'hardware_eol_url' else ex.hardware_eol_url end
      from jsonb_array_elements(p_catalog) f
      left join public.vendors ex on ex.slug = f->'vendor'->>'slug'
    on conflict (slug) do update
       set name = excluded.name,
           profile = excluded.profile,
           own_filers = excluded.own_filers,
           own_filer_org_ids = excluded.own_filer_org_ids,
           status = excluded.status,
           hosts = excluded.hosts,
           hardware_eol_url = excluded.hardware_eol_url
     where (vendors.name, vendors.profile, vendors.own_filers, vendors.own_filer_org_ids, vendors.status, vendors.hosts, vendors.hardware_eol_url)
           is distinct from (excluded.name, excluded.profile, excluded.own_filers, excluded.own_filer_org_ids, excluded.status, excluded.hosts, excluded.hardware_eol_url)
    returning id)
  select coalesce(array_agg(id), '{}'), count(*) into touched, n_vendors from w;

  with u as (
    update public.vendors set status = 'paused'
     where slug = any (p_retire_vendors) and status <> 'paused'
    returning id, slug)
  select coalesce(array_agg(slug), '{}'), coalesce(array_agg(id), '{}') into paused_now, ids from u;
  touched := touched || ids;

  with w as (
    insert into public.products (vendor_id, slug, name, kind, reviewed, platforms, version_hint, version_pattern, trains, upgrade_url, partial_exact_lists)
    select ven.id,
           p->>'slug',
           p->>'name',
           p->>'kind',
           (p->>'reviewed')::boolean,
           array(select jsonb_array_elements_text(p->'platforms')),
           case when p ? 'version_hint' then p->>'version_hint' else ex.version_hint end,
           p->>'version_pattern',
           case when p ? 'trains' then nullif(p->'trains', 'null'::jsonb) else ex.trains end,
           case when p ? 'upgrade_url' then p->>'upgrade_url' else ex.upgrade_url end,
           coalesce((p->>'partial_exact_lists')::boolean, false)
      from jsonb_array_elements(p_catalog) f
     cross join lateral jsonb_array_elements(f->'products') p
      join public.vendors ven on ven.slug = f->'vendor'->>'slug'
      left join public.products ex on ex.vendor_id = ven.id and ex.slug = p->>'slug'
    on conflict (vendor_id, slug) do update
       set name = excluded.name,
           kind = excluded.kind,
           reviewed = excluded.reviewed,
           platforms = excluded.platforms,
           version_hint = excluded.version_hint,
           version_pattern = excluded.version_pattern,
           trains = excluded.trains,
           upgrade_url = excluded.upgrade_url,
           partial_exact_lists = excluded.partial_exact_lists,
           retired_at = null
     where (products.name, products.kind, products.reviewed, products.platforms, products.version_hint, products.version_pattern, products.trains, products.upgrade_url, products.partial_exact_lists, products.retired_at)
           is distinct from (excluded.name, excluded.kind, excluded.reviewed, excluded.platforms, excluded.version_hint, excluded.version_pattern, excluded.trains, excluded.upgrade_url, excluded.partial_exact_lists, null::timestamptz)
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

  -- kev_attributions: the table holds exactly the files' rows (D-48), product slugs
  -- resolved within the row's vendor, in row order. Writes only rows that differ, and
  -- collects the CVE ids of every row deleted, inserted or changed.
  with d as (
    delete from public.kev_attributions k
     where not exists (
             select 1
               from jsonb_array_elements(p_catalog) f
              cross join lateral jsonb_array_elements(coalesce(f->'kev_attributions', '[]'::jsonb)) r
              where r->>'cve_id' = k.cve_id)
    returning k.cve_id)
  select coalesce(array_agg(cve_id), '{}') into kev_changed from d;

  with w as (
  insert into public.kev_attributions as t (cve_id, vendor_id, assigner_org_id, cna_vendor, cna_product, product_ids, basis, reviewed)
  select r->>'cve_id',
         ven.id,
         (r->>'assigner_org_id')::uuid,
         r->>'cna_vendor',
         r->>'cna_product',
         array(select pr.id
                 from jsonb_array_elements_text(r->'products') with ordinality s (slug, n)
                 join public.products pr on pr.vendor_id = ven.id and pr.slug = s.slug
                order by s.n),
         r->>'basis',
         (r->>'reviewed')::date
    from jsonb_array_elements(p_catalog) f
   cross join lateral jsonb_array_elements(coalesce(f->'kev_attributions', '[]'::jsonb)) r
    join public.vendors ven on ven.slug = f->'vendor'->>'slug'
  on conflict (cve_id) do update
     set vendor_id = excluded.vendor_id,
         assigner_org_id = excluded.assigner_org_id,
         cna_vendor = excluded.cna_vendor,
         cna_product = excluded.cna_product,
         product_ids = excluded.product_ids,
         basis = excluded.basis,
         reviewed = excluded.reviewed
   where (t.vendor_id, t.assigner_org_id, t.cna_vendor, t.cna_product, t.product_ids, t.basis, t.reviewed)
         is distinct from (excluded.vendor_id, excluded.assigner_org_id, excluded.cna_vendor, excluded.cna_product, excluded.product_ids, excluded.basis, excluded.reviewed)
  returning t.cve_id)
  select coalesce(array_agg(cve_id), '{}') into kev_more from w;
  kev_changed := kev_changed || kev_more;

  -- A row change must reach a record already stored (D-13, 2026-12-14): its entries were
  -- written under the old row, and an old record rarely changes upstream. Mark every entry
  -- of each such record that is published and in scope with the non-integer version
  -- 'kev_attribution', and queue a renormalize_cve job at the highest stored version. The
  -- marker is never published (ops.publish_entry has no normalizer_version) and every
  -- version reader in 0012 treats it as stale or skips it: queue_renormalize and
  -- renormalize_cve_apply take it as older than any version, the version floor ignores
  -- it. So if the job is refused (a worker of another version), the next
  -- queue_renormalize still picks the record up. Known and accepted: right after a
  -- normaliser bump is deployed, before any entry is rewritten, the highest stored
  -- version is the old one, so the worker refuses this job and it ends 'failed'
  -- (the ops check's failed-jobs rule shows it until it is cleared).
  if cardinality(kev_changed) > 0 then
    -- The attribution lock (see "attribution rev check" below), taken after the row writes and
    -- before the marker: a worker apply or descope in flight holds it shared, so the seed waits
    -- for it to commit and the marker update below then sees its entries; one that starts after
    -- this waits for the seed to commit and then fails its rev check (40001, retried).
    perform pg_catalog.pg_advisory_xact_lock(24001);
    select max(case when e.normalizer_version ~ '^[0-9]{1,9}$' then e.normalizer_version::bigint end)
      into kev_version from public.affected_entries e;
    with m as (
      update public.affected_entries e
         set normalizer_version = 'kev_attribution'
        from public.cve_records r
       where r.cve_id = e.cve_id and e.cve_id = any (kev_changed)
         and r.state = 'published' and r.in_scope <> 'none'
      returning e.cve_id)
    insert into public.jobs (kind, payload, dedup_key)
    select 'renormalize_cve', jsonb_build_object('cve_id', c, 'normalizer_version', kev_version::text), 'renormalize_cve:' || c
      from (select distinct cve_id as c from m) x
     where kev_version is not null
     order by c
    on conflict (dedup_key) where status = 'pending' do nothing;
  end if;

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
       -- a key now out of scope is converted in place by the out-of-scope upsert below
       and not exists (
         select 1
           from jsonb_array_elements(p_catalog) f
          cross join lateral jsonb_array_elements(coalesce(f->'out_of_scope', '[]'::jsonb)) o
          where o->>'source' = pa.source
            and lower(o->>'vendor') = lower(pa.vendor_string)
            and lower(o->>'product') = lower(pa.product_string))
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

  -- Runs after the product-alias upsert, so a row it just converted back to a
  -- product (product_id set) is not deleted here.
  with d as (
    delete from public.product_aliases pa
     where pa.product_id is null
       and not exists (
         select 1
           from jsonb_array_elements(p_catalog) f
          cross join lateral jsonb_array_elements(coalesce(f->'out_of_scope', '[]'::jsonb)) o
          where o->>'source' = pa.source
            and lower(o->>'vendor') = lower(pa.vendor_string)
            and lower(o->>'product') = lower(pa.product_string))
    returning pa.vendor_id, pa.source, pa.vendor_string, pa.product_string)
  select coalesce(jsonb_agg(jsonb_build_object('source', source, 'vendor', vendor_string, 'product', product_string)
                            order by source, vendor_string, product_string), '[]'::jsonb),
         coalesce(array_agg(vendor_id), '{}')
    into removed_oos, ids from d;
  touched := touched || ids;

  with w as (
    insert into public.product_aliases (vendor_id, product_id, source, vendor_string, product_string, out_of_scope_reason)
    select ven.id, null, o->>'source', o->>'vendor', o->>'product', o->>'reason'
      from jsonb_array_elements(p_catalog) f
     cross join lateral jsonb_array_elements(coalesce(f->'out_of_scope', '[]'::jsonb)) o
      join public.vendors ven on ven.slug = f->'vendor'->>'slug'
    on conflict (source, lower(vendor_string), lower(product_string)) do update
       set vendor_id = excluded.vendor_id,
           product_id = null,
           out_of_scope_reason = excluded.out_of_scope_reason
     where (product_aliases.vendor_id, product_aliases.product_id, product_aliases.out_of_scope_reason)
           is distinct from (excluded.vendor_id, null::bigint, excluded.out_of_scope_reason)
    returning vendor_id)
  select coalesce(array_agg(vendor_id), '{}'), count(*) into ids, n_out_of_scope from w;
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
    'vendors_queued', vendors_queued,
    'out_of_scope_written', n_out_of_scope,
    'removed_out_of_scope', removed_oos);
end;
$$;

revoke all on function public.seed_catalog(jsonb, text[]) from public, anon, authenticated;
grant execute on function public.seed_catalog(jsonb, text[]) to service_role;

-- ============================================================ 0011 alias authority
-- 0011's text; the only changes are the lines marked "0024".

create or replace function ops.alias_resolve_key(p_vendor_id bigint, p_key text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_found   boolean;
  v_product bigint;
  v_ids     bigint[];
begin
  if not exists (
       select 1 from public.affected_entries e
        where e.container = 'cna' and e.vendor_id = p_vendor_id
          and ops.alias_key(e.product_raw) = p_key) then
    return;
  end if;

  insert into ops.alias_publish_queue (vendor_id) values (p_vendor_id);

  select pg_catalog.array_agg(l.id order by l.id) into v_ids
    from (select e.id from public.affected_entries e
           where e.container = 'cna' and e.vendor_id = p_vendor_id
             and ops.alias_key(e.product_raw) = p_key
             and not ops.entry_attributed(e.cve_id, e.vendor_id, e.vendor_raw, e.product_raw, e.product_id) -- 0024
           order by e.id
             for update skip locked) l;
  if v_ids is null then
    return;
  end if;

  select true, a.product_id into v_found, v_product
    from public.product_aliases a
   where a.source = 'cna' and a.vendor_id = p_vendor_id
     and ops.alias_key(a.product_string) = p_key
   order by a.id
   limit 1;
  v_found := coalesce(v_found, false);

  update public.affected_entries e
     set product_id = v_product
   where e.id = any (v_ids)
     and e.product_id is distinct from v_product;

  if v_found then
    update public.ingest_issues i
       set resolved_at = pg_catalog.now()
     where i.id in (
             select o.id
               from public.ingest_issues o
               join public.affected_entries e
                 on e.id = any (v_ids)
                and o.cve_id = e.cve_id
                and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(e.vendor_raw)
              where o.kind = 'unmapped_product' and o.resolved_at is null
                and o.raw_value not like 'attribution no longer matches CNA data%' -- 0024
                and ops.alias_key(o.product_raw) = p_key
              order by o.id
                for update of o skip locked);
  else
    -- Never silently mapped to a gone alias: each entry has an open issue.
    -- Issue strings are cut to 1000 characters, as ingest's write RPC does.
    -- This insert already skips open duplicates and inserts only for entries
    -- with no alias, so ingest_issues_resolve (whose per-row lookup would make
    -- a bulk insert slow) is told to stand aside for it.
    perform pg_catalog.set_config('ewl.issue_checked', 'on', true);
    insert into public.ingest_issues as t (kind, cve_id, vendor_raw, product_raw, raw_value)
    select distinct on (e.cve_id, pg_catalog.lower(e.vendor_raw), pg_catalog.lower(e.product_raw))
           'unmapped_product', e.cve_id, pg_catalog.left(e.vendor_raw, 1000), pg_catalog.left(e.product_raw, 1000), ''
      from public.affected_entries e
     where e.id = any (v_ids)
       and not exists (
             select 1 from public.ingest_issues o
              where o.kind = 'unmapped_product' and o.cve_id = e.cve_id and o.raw_value = ''
                and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(pg_catalog.left(e.vendor_raw, 1000))
                and pg_catalog.lower(o.product_raw) = pg_catalog.lower(pg_catalog.left(e.product_raw, 1000))
                and o.resolved_at is null)
     order by e.cve_id, pg_catalog.lower(e.vendor_raw), pg_catalog.lower(e.product_raw), e.id
    on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
    do update set resolved_at = null, alerted_at = null,
                  first_seen_at = pg_catalog.now(), last_seen_at = pg_catalog.now()
     where t.resolved_at is not null;
    perform pg_catalog.set_config('ewl.issue_checked', '', true);
  end if;
end;
$$;

create or replace function ops.affected_entries_resolve_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_key     text;
  v_product bigint;
begin
  -- 0024: an entry a kev_attributions row put on this product keeps it, with no issue.
  if ops.entry_attributed(new.cve_id, new.vendor_id, new.vendor_raw, new.product_raw, new.product_id) then
    return new;
  end if;

  v_key := ops.alias_key(new.product_raw);
  select a.product_id into v_product
    from public.product_aliases a
   where a.source = 'cna' and a.vendor_id = new.vendor_id
     and ops.alias_key(a.product_string) = v_key
   order by a.id
   limit 1;

  if found then
    new.product_id := v_product;
    update public.ingest_issues i
       set resolved_at = pg_catalog.now()
     where i.kind = 'unmapped_product' and i.cve_id = new.cve_id and i.resolved_at is null
       and i.raw_value not like 'attribution no longer matches CNA data%' -- 0024
       and pg_catalog.lower(i.vendor_raw) = pg_catalog.lower(new.vendor_raw)
       and ops.alias_key(i.product_raw) = v_key;
    return new;
  end if;

  -- No alias: never mapped from a stale snapshot, and never without an open issue.
  new.product_id := null;
  insert into public.ingest_issues as t (kind, cve_id, vendor_raw, product_raw, raw_value)
  select 'unmapped_product', new.cve_id, pg_catalog.left(new.vendor_raw, 1000), pg_catalog.left(new.product_raw, 1000), ''
   where not exists (
           select 1 from public.ingest_issues o
            where o.kind = 'unmapped_product' and o.cve_id = new.cve_id and o.raw_value = ''
              and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(pg_catalog.left(new.vendor_raw, 1000))
              and pg_catalog.lower(o.product_raw) = pg_catalog.lower(pg_catalog.left(new.product_raw, 1000))
              and o.resolved_at is null)
  on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
  do update set resolved_at = null, alerted_at = null,
                first_seen_at = pg_catalog.now(), last_seen_at = pg_catalog.now()
   where t.resolved_at is not null;
  return new;
end;
$$;

create or replace function ops.ingest_issues_resolve_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.ingest_issues o
     set last_seen_at = pg_catalog.now()
   where o.kind = new.kind and o.cve_id = new.cve_id and o.raw_value = new.raw_value
     and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(new.vendor_raw)
     and pg_catalog.lower(o.product_raw) = pg_catalog.lower(new.product_raw)
     and o.resolved_at is null;
  if found then
    return null;
  end if;

  if new.raw_value not like 'attribution no longer matches CNA data%' -- 0024
     and exists (
       select 1
         from public.affected_entries e
         join public.product_aliases a
           on a.source = 'cna' and a.vendor_id = e.vendor_id
          and ops.alias_key(a.product_string) = ops.alias_key(e.product_raw)
        where e.cve_id = new.cve_id and e.container = 'cna'
          and pg_catalog.lower(e.vendor_raw) = pg_catalog.lower(new.vendor_raw)
          and ops.alias_key(e.product_raw) = ops.alias_key(new.product_raw)) then
    new.resolved_at := pg_catalog.now();
  end if;
  return new;
end;
$$;

-- The sweep: 0011's function and comment; steps 1 and 3 skip attributed entries,
-- step 2 never resolves a stale-attribution issue and does not count an attributed
-- entry as unaliased.
create or replace function ops.alias_reconcile()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_mapped   integer;
  v_unmapped integer;
  v_vendors  integer;
  v_resolved integer;
  v_orphans  integer;
  v_opened   integer := 0;
  v_ids      bigint[];
  v_queue    bigint[];
  v_vendor   record;
  v_lock     text := pg_catalog.current_setting('lock_timeout');
  v_pub      integer := 0;
  v_deferred integer := 0;
  v_stopped  boolean := false;
  v_issues_deferred integer := 0;
  v_cves     text[];
  v_vraws    text[];
  v_praws    text[];
  v_n        integer;
  v_i        integer := 1;
  v_done     integer := 0;
  v_e        integer;
  v_slow     boolean;
  v_chunk    integer;
  v_rows     integer;
  v_t0       timestamptz;
  v_t        timestamptz;
  v_ms       double precision;
  v_waited   double precision := 0;
  v_late     bigint;
begin
  -- No lock wait below lasts longer than this (see the function comment).
  perform pg_catalog.set_config('lock_timeout', '100ms', true);

  -- 1. Lock the drifted entries nobody else holds, in id order; update only those.
  with first_alias as (
    select distinct on (a.vendor_id, ops.alias_key(a.product_string))
           a.vendor_id, ops.alias_key(a.product_string) as k, a.product_id
      from public.product_aliases a
     where a.source = 'cna'
     order by a.vendor_id, ops.alias_key(a.product_string), a.id
  )
  select pg_catalog.array_agg(l.id order by l.id) into v_ids
    from (select e.id from public.affected_entries e
           where e.id in (select x.id
                            from public.affected_entries x
                            left join first_alias f
                              on f.vendor_id = x.vendor_id and f.k = ops.alias_key(x.product_raw)
                           where x.container = 'cna' and x.vendor_id is not null
                             and x.product_id is distinct from f.product_id
                             and not ops.entry_attributed(x.cve_id, x.vendor_id, x.vendor_raw, x.product_raw, x.product_id)) -- 0024
           order by e.id
             for update of e skip locked) l;

  with first_alias as (
    select distinct on (a.vendor_id, ops.alias_key(a.product_string))
           a.vendor_id, ops.alias_key(a.product_string) as k, a.product_id
      from public.product_aliases a
     where a.source = 'cna'
     order by a.vendor_id, ops.alias_key(a.product_string), a.id
  ), changed as (
    update public.affected_entries e
       set product_id = t.want
      from (select x.id, f.product_id as want
              from public.affected_entries x
              left join first_alias f
                on f.vendor_id = x.vendor_id and f.k = ops.alias_key(x.product_raw)
             where x.id = any (v_ids)
               and x.container = 'cna' and x.vendor_id is not null) t
     where e.id = t.id and e.product_id is distinct from t.want
    returning e.vendor_id, e.product_id
  ), queued as (
    insert into ops.alias_publish_queue (vendor_id)
    select distinct c.vendor_id from changed c
  )
  select pg_catalog.count(*) filter (where c.product_id is not null),
         pg_catalog.count(*) filter (where c.product_id is null),
         pg_catalog.count(distinct c.vendor_id)
    into v_mapped, v_unmapped, v_vendors
    from changed c;

  -- 2. Lock the issues to resolve that nobody else holds, in id order; resolve only those.
  select pg_catalog.array_agg(l.id order by l.id) into v_ids
    from (select i.id from public.ingest_issues i
           where i.kind = 'unmapped_product' and i.resolved_at is null
             and i.raw_value not like 'attribution no longer matches CNA data%' -- 0024
             and not exists (
                   select 1 from public.affected_entries e
                    where e.cve_id = i.cve_id and e.container = 'cna' and e.vendor_id is not null
                      and pg_catalog.lower(pg_catalog.left(e.vendor_raw, 1000)) = pg_catalog.lower(i.vendor_raw)
                      and ops.alias_key(pg_catalog.left(e.product_raw, 1000)) = ops.alias_key(i.product_raw)
                      and not ops.entry_attributed(e.cve_id, e.vendor_id, e.vendor_raw, e.product_raw, e.product_id) -- 0024
                      and not exists (
                            select 1 from public.product_aliases a
                             where a.source = 'cna' and a.vendor_id = e.vendor_id
                               and ops.alias_key(a.product_string) = ops.alias_key(e.product_raw)))
           order by i.id
             for update of i skip locked) l;

  with r as (
    update public.ingest_issues i
       set resolved_at = pg_catalog.now()
     where i.id = any (v_ids) and i.resolved_at is null
    returning i.cve_id, i.vendor_raw, i.product_raw
  )
  select pg_catalog.count(*),
         pg_catalog.count(*) filter (where not exists (
           select 1 from public.affected_entries e
            where e.cve_id = r.cve_id and e.container = 'cna' and e.vendor_id is not null
              and pg_catalog.lower(pg_catalog.left(e.vendor_raw, 1000)) = pg_catalog.lower(r.vendor_raw)
              and ops.alias_key(pg_catalog.left(e.product_raw, 1000)) = ops.alias_key(r.product_raw)))
    into v_resolved, v_orphans
    from r;

  -- 3. Lock the unaliased entries with no open issue that nobody else holds
  -- (an entry step 1 skipped is still held, so it is skipped here too), then
  -- open their issues in batches of up to 500 keys (see 0011).
  select pg_catalog.array_agg(l.id order by l.id) into v_ids
    from (select e.id from public.affected_entries e
           where e.container = 'cna' and e.vendor_id is not null
             and not ops.entry_attributed(e.cve_id, e.vendor_id, e.vendor_raw, e.product_raw, e.product_id) -- 0024
             and not exists (
                   select 1 from public.product_aliases a
                    where a.source = 'cna' and a.vendor_id = e.vendor_id
                      and ops.alias_key(a.product_string) = ops.alias_key(e.product_raw))
             and not exists (
                   select 1 from public.ingest_issues o
                    where o.kind = 'unmapped_product' and o.cve_id = e.cve_id and o.resolved_at is null
                      and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(pg_catalog.left(e.vendor_raw, 1000))
                      and ops.alias_key(o.product_raw) = ops.alias_key(pg_catalog.left(e.product_raw, 1000)))
           order by e.id
             for update of e skip locked) l;

  if v_ids is not null then
    -- One row per issue key (open duplicates excluded, unaliased entries only).
    select pg_catalog.array_agg(k.cve_id order by k.cve_id, pg_catalog.lower(k.vr), pg_catalog.lower(k.pr)),
           pg_catalog.array_agg(k.vr order by k.cve_id, pg_catalog.lower(k.vr), pg_catalog.lower(k.pr)),
           pg_catalog.array_agg(k.pr order by k.cve_id, pg_catalog.lower(k.vr), pg_catalog.lower(k.pr))
      into v_cves, v_vraws, v_praws
      from (select distinct on (e.cve_id, pg_catalog.lower(pg_catalog.left(e.vendor_raw, 1000)), pg_catalog.lower(pg_catalog.left(e.product_raw, 1000)))
                   e.cve_id, pg_catalog.left(e.vendor_raw, 1000) as vr, pg_catalog.left(e.product_raw, 1000) as pr
              from public.affected_entries e
             where e.id = any (v_ids)
               and not exists (
                     select 1 from public.ingest_issues o
                      where o.kind = 'unmapped_product' and o.cve_id = e.cve_id and o.resolved_at is null
                        and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(pg_catalog.left(e.vendor_raw, 1000))
                        and ops.alias_key(o.product_raw) = ops.alias_key(pg_catalog.left(e.product_raw, 1000)))
             order by e.cve_id, pg_catalog.lower(pg_catalog.left(e.vendor_raw, 1000)), pg_catalog.lower(pg_catalog.left(e.product_raw, 1000)), e.id) k;
    v_n := coalesce(pg_catalog.cardinality(v_cves), 0);
    -- Checked above, so ingest_issues_resolve stands aside (see its comment).
    perform pg_catalog.set_config('ewl.issue_checked', 'on', true);
    <<keys>>
    while v_i <= v_n loop
      exit keys when v_waited >= 100;
      v_e := least(v_i + 499, v_n);
      -- Fast path: the batch in one insert that may not wait 1 ms on any lock.
      v_slow := false;
      begin
        perform pg_catalog.set_config('lock_timeout', '1ms', true);
        insert into public.ingest_issues as t (kind, cve_id, vendor_raw, product_raw, raw_value)
        select 'unmapped_product', u.c, u.v, u.p, ''
          from unnest(v_cves[v_i:v_e], v_vraws[v_i:v_e], v_praws[v_i:v_e]) as u(c, v, p)
        on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
        do update set resolved_at = null, alerted_at = null,
                      first_seen_at = pg_catalog.now(), last_seen_at = pg_catalog.now()
         where t.resolved_at is not null;
        get diagnostics v_rows = row_count;
        v_opened := v_opened + v_rows;
        v_done := v_e;
      exception when lock_not_available then
        v_waited := v_waited + 1;
        v_slow := true;
      end;
      -- Slow path, only for a batch that would wait: one key at a time, each
      -- try's lock_timeout what is left of the budget.
      v_chunk := 0;
      if v_slow then begin
        for v_j in v_i .. v_e loop
          exit keys when v_waited >= 100;
          perform pg_catalog.set_config('lock_timeout',
            greatest(1, pg_catalog.ceil(100 - v_waited))::integer || 'ms', true);
          v_t := pg_catalog.clock_timestamp();
          insert into public.ingest_issues as t (kind, cve_id, vendor_raw, product_raw, raw_value)
          values ('unmapped_product', v_cves[v_j], v_vraws[v_j], v_praws[v_j], '')
          on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
          do update set resolved_at = null, alerted_at = null,
                        first_seen_at = pg_catalog.now(), last_seen_at = pg_catalog.now()
           where t.resolved_at is not null;
          get diagnostics v_rows = row_count;
          v_chunk := v_chunk + v_rows;
          v_opened := v_opened + v_rows;
          v_done := v_j;
          v_ms := extract(epoch from pg_catalog.clock_timestamp() - v_t) * 1000;
          if v_ms > 1 then
            v_waited := v_waited + v_ms;
          end if;
        end loop;
      exception when lock_not_available then
        -- The batch's inserts are undone; it and the rest wait for the next sweep.
        v_opened := v_opened - v_chunk;
        v_done := v_i - 1;
        exit keys;
      end; end if;
      v_i := v_e + 1;
    end loop;
    perform pg_catalog.set_config('ewl.issue_checked', '', true);
    v_issues_deferred := v_n - v_done;
  end if;

  -- 4. Drain the publish queue into jobs, last (see 0011).
  with q as (
    delete from ops.alias_publish_queue d
     where d.id in (select x.id from ops.alias_publish_queue x for update skip locked)
    returning d.id, d.vendor_id
  )
  select pg_catalog.array_agg(f.vendor_id order by f.first_id) into v_queue
    from (select q.vendor_id, pg_catalog.min(q.id) as first_id from q group by q.vendor_id) f;

  v_t0 := pg_catalog.clock_timestamp();
  for v_vendor in
    select v.id, v.slug
      from pg_catalog.unnest(v_queue) with ordinality as u(vendor_id, n)
      join public.vendors v on v.id = u.vendor_id
     order by u.n
  loop
    v_ms := extract(epoch from pg_catalog.clock_timestamp() - v_t0) * 1000;
    if not v_stopped and v_ms >= 100 then
      v_stopped := true;
    end if;
    if v_stopped then
      insert into ops.alias_publish_queue (vendor_id) values (v_vendor.id);
      v_deferred := v_deferred + 1;
      continue;
    end if;
    perform pg_catalog.set_config('lock_timeout',
      greatest(1, pg_catalog.ceil(100 - v_ms))::integer || 'ms', true);
    begin
      insert into public.jobs (kind, payload, dedup_key)
      values ('publish_vendor', pg_catalog.jsonb_build_object('vendor', v_vendor.slug), 'vendor:' || v_vendor.slug)
      on conflict (dedup_key) where status = 'pending' do nothing;
      v_pub := v_pub + 1;
    exception when lock_not_available then
      v_late := v_vendor.id;
      v_deferred := v_deferred + 1;
      v_stopped := true;
    end;
  end loop;
  if v_late is not null then
    insert into ops.alias_publish_queue (vendor_id) values (v_late);
  end if;
  perform pg_catalog.set_config('lock_timeout', v_lock, true);

  insert into ops.alias_reconcile_state as s (id, last_ok_at)
  values (1, pg_catalog.clock_timestamp())
  on conflict (id) do update set last_ok_at = excluded.last_ok_at;

  return pg_catalog.jsonb_build_object(
    'publish_queued', v_pub,
    'publish_deferred', v_deferred,
    'entries_mapped', v_mapped,
    'entries_unmapped', v_unmapped,
    'vendors_queued', v_vendors,
    'issues_resolved', v_resolved - v_orphans,
    'orphan_issues_resolved', v_orphans,
    'issues_opened', v_opened,
    'issues_deferred', v_issues_deferred);
end;
$$;

-- create or replace keeps 0011's grants; restated so this file reads on its own.
revoke all on function ops.alias_resolve_key(bigint, text) from public, anon, authenticated, service_role;
revoke all on function ops.affected_entries_resolve_trg() from public, anon, authenticated, service_role;
revoke all on function ops.ingest_issues_resolve_trg() from public, anon, authenticated, service_role;
revoke all on function ops.alias_reconcile() from public, anon, authenticated, service_role;

-- ============================================================ ops_status (ops-status 1.3)
-- The CVE ids, sorted, of open invalid_record issues with ingest-kev's "names no catalog
-- vendor" text first seen over 24 hours ago: KEV records nothing pulled in. ingest-kev
-- (handler.ts) writes the text; ingest_kev_apply resolves the issue once the record is
-- stored. At most 400 ids, so the public body stays far under the ops check's 16 KiB limit
-- (400 ids is about 7 KiB); the ops check fails a list at the cap, since more may be missing.
-- Only ids that are CVE ids are listed (ingest-kev writes only feed ids that are), and the
-- column check refuses anything else, so the served field holds no free text.
alter table public.ops_status add column kev_not_pulled_in_over_24h text[] not null default '{}'
  check (pg_catalog.cardinality(kev_not_pulled_in_over_24h) <= 400
         and pg_catalog.array_to_string(kev_not_pulled_in_over_24h, ',')
             ~ '^(CVE-[0-9]{4}-[0-9]{4,}(,CVE-[0-9]{4}-[0-9]{4,})*)?$');
-- How many such issues carry a cve_id that is not a CVE id: the list leaves them out, so
-- this count keeps them visible (rule 2). The ops check fails on any.
alter table public.ops_status add column kev_not_pulled_in_bad_ids integer not null default 0;

-- 0022's definition plus kev_not_pulled_in_over_24h and kev_not_pulled_in_bad_ids. Nothing else changes.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h, alias_reconcile_last_ok_at, held_jobs, oldest_held_at, cvelist_data_lag_seconds,
                                 queue_depth, oldest_pending_at, stuck_running_jobs, kev_not_pulled_in_over_24h,
                                 kev_not_pulled_in_bad_ids)
  select 1, pg_catalog.now(),
    (select last_ok_at from public.ingest_state where source = 'cvelist'),
    (select last_ok_at from public.ingest_state where source = 'kev'),
    (select last_ok_at from public.ingest_state where source = 'epss'),
    (select count(*) from public.jobs
      where status = 'failed' and coalesce(dedup_key, '') not like 'anon-check-selftest-%'),
    (select count(*) from ops.function_failures()),
    (select count(*) from public.ingest_issues
      where kind = 'unmapped_product' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select last_ok_at from ops.alias_reconcile_state where id = 1),
    (select count(*) from public.jobs where status = 'pending' and kind not in (
       'renormalize_cve', 'publish_vendor', 'publish_signals', 'publish_catalog', 'publish_index',
       'publish_safe_versions', 'collect_old_files')),
    (select pg_catalog.min(created_at) from public.jobs where status = 'pending' and kind not in (
       'renormalize_cve', 'publish_vendor', 'publish_signals', 'publish_catalog', 'publish_index',
       'publish_safe_versions', 'collect_old_files')),
    (select case when r.lag ~ '^[0-9]{1,9}(\.[0-9]+)?$' then pg_catalog.round(r.lag::numeric)::integer end
       from (select case when pg_catalog.jsonb_typeof(stats->'lag_seconds') = 'number' then stats->>'lag_seconds' end as lag
               from public.ingest_runs
              where source = 'cvelist' and status = 'ok' and finished_at is not null and stats->>'backfill' is null
              order by finished_at desc, id desc
              limit 1) r),
    (select count(*) from public.jobs
      where status = 'pending' and coalesce(dedup_key, '') not like 'anon-check-selftest-%'),
    (select pg_catalog.min(created_at) from public.jobs
      where status = 'pending' and coalesce(dedup_key, '') not like 'anon-check-selftest-%'),
    (select count(*) from public.jobs
      where status = 'running' and locked_until < pg_catalog.now() - interval '1 hour'
        and coalesce(dedup_key, '') not like 'anon-check-selftest-%'),
    (select coalesce(pg_catalog.array_agg(k.cve_id order by k.cve_id), '{}')
       from (select distinct i.cve_id from public.ingest_issues i
              where i.kind = 'invalid_record' and i.resolved_at is null
                and i.first_seen_at < pg_catalog.now() - interval '24 hours'
                and pg_catalog.starts_with(i.raw_value, 'record names no catalog vendor in its CNA data; not pulled in')
                and i.cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
              order by i.cve_id
              limit 400) k),
    (select count(*) from public.ingest_issues i
      where i.kind = 'invalid_record' and i.resolved_at is null
        and i.first_seen_at < pg_catalog.now() - interval '24 hours'
        and pg_catalog.starts_with(i.raw_value, 'record names no catalog vendor in its CNA data; not pulled in')
        and i.cve_id !~ '^CVE-[0-9]{4}-[0-9]{4,}$')
  on conflict (id) do update set
    generated_at = excluded.generated_at, cvelist_last_ok_at = excluded.cvelist_last_ok_at,
    kev_last_ok_at = excluded.kev_last_ok_at, epss_last_ok_at = excluded.epss_last_ok_at,
    failed_jobs = excluded.failed_jobs, function_failures = excluded.function_failures,
    unmapped_over_24h = excluded.unmapped_over_24h,
    alias_reconcile_last_ok_at = excluded.alias_reconcile_last_ok_at,
    held_jobs = excluded.held_jobs, oldest_held_at = excluded.oldest_held_at,
    cvelist_data_lag_seconds = excluded.cvelist_data_lag_seconds,
    queue_depth = excluded.queue_depth, oldest_pending_at = excluded.oldest_pending_at,
    stuck_running_jobs = excluded.stuck_running_jobs,
    kev_not_pulled_in_over_24h = excluded.kev_not_pulled_in_over_24h,
    kev_not_pulled_in_bad_ids = excluded.kev_not_pulled_in_bad_ids;
$$;
-- create or replace keeps 0022's grants; restated so this file reads on its own.
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

-- ============================================================ renormalize_cve_descope
-- Called by the worker (worker/renormalize.ts) when a renormalize_cve job's re-parse is
-- out of scope. Checks and locks as renormalize_cve_apply (0012); the descope as
-- ingest_cvelist_apply's (0007): the record is kept (raw unchanged), never deleted.
-- Returns 1 when it descoped the record, 0 when there was nothing to do. p_kev_rev is the
-- rev of the attribution rows the job was parsed with (see "attribution rev check").
create function public.renormalize_cve_descope(
  p_job_id bigint, p_attempts integer, p_cve_id text, p_version text,
  p_raw_sha256 text, p_issues jsonb, p_kev_rev text)
returns integer
language plpgsql
set search_path = ''
as $$
declare
  v_lock    text := pg_catalog.current_setting('lock_timeout');
  v_payload jsonb;
  v_rec     record;
  v_locked  integer;
  v_total   integer;
  v_current integer;
  v_vendors bigint[];
begin
  -- ---------------------------------------------------------- arguments
  if p_version is null or p_version !~ '^[0-9]{1,9}$' then
    raise exception 'version must be an integer string' using errcode = '22023';
  end if;
  if coalesce(p_cve_id, '') !~ '^CVE-[0-9]{4}-[0-9]{4,}$' then
    raise exception 'invalid cve id' using errcode = '22023';
  end if;
  if coalesce(p_raw_sha256, '') !~ '^[0-9a-f]{64}$' then
    raise exception 'raw_sha256 must be 64 hex characters' using errcode = '22023';
  end if;
  if pg_catalog.jsonb_typeof(p_issues) is distinct from 'array' then
    raise exception 'issues must be an array' using errcode = '22023';
  end if;
  if exists (select 1 from pg_catalog.jsonb_array_elements(p_issues) j
              where pg_catalog.jsonb_typeof(j) is distinct from 'object'
                 or j->>'cve_id' is distinct from p_cve_id) then
    raise exception 'every issue must be an object for %', p_cve_id using errcode = '22023';
  end if;

  -- The attribution lock, shared, before any row is locked or written (see "attribution rev check").
  perform pg_catalog.pg_advisory_xact_lock_shared(24001);

  perform pg_catalog.set_config('lock_timeout', '100ms', true);

  -- ---------------------------------------------------------- job
  select j.payload into v_payload
    from public.jobs j
   where j.id = p_job_id and j.kind = 'renormalize_cve' and j.status = 'running'
     and j.attempts = p_attempts
     for update;
  if not found then
    raise exception 'job % is not a running renormalize_cve job with claim token %', p_job_id, p_attempts
      using errcode = '22023';
  end if;
  if v_payload->>'cve_id' is distinct from p_cve_id
     or v_payload->>'normalizer_version' is distinct from p_version then
    raise exception 'job % was queued for another cve or version', p_job_id using errcode = '22023';
  end if;

  -- ---------------------------------------------------------- record and entries
  select r.state, r.in_scope, r.raw_sha256 into v_rec
    from public.cve_records r where r.cve_id = p_cve_id for no key update skip locked;
  if not found then
    if exists (select 1 from public.cve_records r where r.cve_id = p_cve_id) then
      raise exception 'record % is held by another transaction', p_cve_id using errcode = '55P03';
    end if;
    raise exception 'record % does not exist', p_cve_id using errcode = '22023';
  end if;
  -- Withdrawn, rejected or already descoped: nothing to do.
  if v_rec.state <> 'published' or v_rec.in_scope = 'none' then
    perform pg_catalog.set_config('lock_timeout', v_lock, true);
    return 0;
  end if;

  select pg_catalog.count(*) into v_locked
    from (select e.id from public.affected_entries e
           where e.cve_id = p_cve_id
           order by e.id
             for update skip locked) l;
  select pg_catalog.count(*) into v_total from public.affected_entries e where e.cve_id = p_cve_id;
  if v_locked < v_total then
    raise exception 'entries of % are held by another transaction', p_cve_id using errcode = '55P03';
  end if;

  -- Ingest rewrote every entry at p_version or above since the job was queued: it found
  -- the record in scope with the same KEV set and catalog, so leave it.
  select pg_catalog.count(*) into v_current
    from public.affected_entries e
   where e.cve_id = p_cve_id and e.normalizer_version ~ '^[0-9]{1,9}$'
     and e.normalizer_version::bigint >= p_version::bigint;
  if v_current > 0 and v_current = v_total then
    perform pg_catalog.set_config('lock_timeout', v_lock, true);
    return 0;
  end if;

  if v_rec.raw_sha256 is distinct from p_raw_sha256 then
    raise exception 'record % changed since it was read', p_cve_id using errcode = '40001';
  end if;

  -- ---------------------------------------------------------- descope (as 0007)
  select coalesce(pg_catalog.array_agg(distinct e.vendor_id), '{}') into v_vendors
    from public.affected_entries e
   where e.cve_id = p_cve_id and e.container = 'cna' and e.vendor_id is not null;

  delete from public.affected_entries where cve_id = p_cve_id;
  update public.cve_records set in_scope = 'none', last_changed_at = pg_catalog.now() where cve_id = p_cve_id;

  -- ---------------------------------------------------------- issues (as 0012)
  insert into public.ingest_issues (kind, cve_id, vendor_raw, product_raw, raw_value)
  select distinct on (x.kind, x.cve_id, pg_catalog.lower(x.vendor_raw), pg_catalog.lower(x.product_raw), x.raw_value)
         x.kind, x.cve_id, x.vendor_raw, x.product_raw, x.raw_value
    from (select coalesce(j->>'kind', '') as kind,
                 pg_catalog.left(coalesce(j->>'cve_id', ''), 1000) as cve_id,
                 pg_catalog.left(coalesce(j->>'vendor_raw', ''), 1000) as vendor_raw,
                 pg_catalog.left(coalesce(j->>'product_raw', ''), 1000) as product_raw,
                 pg_catalog.left(coalesce(j->>'raw_value', ''), 1000) as raw_value
            from pg_catalog.jsonb_array_elements(p_issues) j) x
  on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
  do update set last_seen_at = pg_catalog.now();

  -- ---------------------------------------------------------- publish (as 0007), last
  insert into public.jobs (kind, payload, dedup_key)
  select 'publish_vendor', pg_catalog.jsonb_build_object('vendor', v.slug), 'vendor:' || v.slug
    from public.vendors v
   where v.id = any (v_vendors)
   order by v.id
  on conflict (dedup_key) where status = 'pending' do nothing;

  -- Last, under the shared lock taken first: a stale rev undoes all of the above.
  if p_kev_rev is null or p_kev_rev is distinct from public.catalog_kev()->>'rev' then
    raise exception 'the attribution rows changed since % was parsed', p_cve_id using errcode = '40001';
  end if;

  perform pg_catalog.set_config('lock_timeout', v_lock, true);
  return 1;
end;
$$;
revoke all on function public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text) from public, anon, authenticated;
grant execute on function public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text) to service_role;

-- ============================================================ attribution rev check
-- Review r3 S1: the worker, ingest-cves, ingest-kev and the backfill read the catalog once per
-- run, so a seed can change an attribution row between that read and a write built from it. The
-- seed marks the record's entries and queues a re-parse in its own transaction, but a write that
-- lands after it, parsed with the old rows, would clear the marker (or rewrite the entries at an
-- integer version) and the new row would never reach the record: a silent miss.
-- So catalog_kev() returns "rev", every such write sends it back, and the database refuses a
-- write whose rev is not current with 40001 and nothing written; the job or run is retried and
-- reads the new rows. Advisory lock 24001 orders the check against the seed:
-- - The worker's apply (the overload below) and descope take it shared before they lock or write
--   any row, and check the rev at the end. The seed takes it exclusively after its row writes and
--   before its marker update. So a writer in flight makes the seed wait until it commits (the
--   marker then sees its entries), and a writer that starts while the seed holds it waits and
--   then fails its check. The seed changes no row these writers lock before it takes the lock, so
--   the two never deadlock.
-- - ingest_cvelist_apply (0007) and ingest_kev_apply (0010) cannot be changed here, so they are
--   checked by a trigger on their last statement, the run's update to 'ok' with "kev_rev" in its
--   stats: the lock is taken at the end, after the batch's records and entries are locked. If a
--   seed then marks one of the same records, the seed and the batch can deadlock (40P01). One
--   side is aborted visibly: the ingest run fails and is retried by the next run, or seed.yml
--   fails and is re-run. Never silent.
-- A run whose stats carry no kev_rev read no catalog, so it wrote no entries; it is not checked.
-- A missing rev (null) is refused like a stale one by the worker's writes; the readers refuse a
-- catalog_kev() result without "rev" (parse.ts kevCatalogFrom), so ingest always sends one.
-- Not checked: the KEV id set. An ingest-cves batch whose catalog read came just before
-- ingest-kev pulled a record in can descope that record on an upstream update in the same
-- invocation; the next ingest-kev run (hourly) pulls it in again, as it does any held record
-- that is 'none'. A window of one invocation that heals itself, so the rev covers the rows only.
-- A seed that changes a row fails any ingest run in flight (function-failures shows it until it
-- ages out) and stops a running backfill, which is re-run (docs/ops/backfill-recovery.md).

-- 0012's renormalize_cve_apply with the rev: the worker calls this one. The 7-argument function
-- keeps its service_role grant on purpose: 0024 is applied before the functions are redeployed
-- (docs/ops/publish-release.md), and in between the old worker calls it; revoking it here would
-- fail every re-normalise job then, and again after any functions rollback. While it stays
-- granted, a worker older than this migration writes unchecked. Revoking it is a later
-- migration, once the new worker is deployed and a rollback past it is no longer planned (that
-- one must also make this wrapper security definer or inline the 7-argument body).
create function public.renormalize_cve_apply(
  p_job_id bigint, p_attempts integer, p_cve_id text, p_version text,
  p_raw_sha256 text, p_entries jsonb, p_issues jsonb, p_kev_rev text)
returns integer
language plpgsql
set search_path = ''
as $$
declare
  v_n integer;
begin
  perform pg_catalog.pg_advisory_xact_lock_shared(24001);
  v_n := public.renormalize_cve_apply(p_job_id, p_attempts, p_cve_id, p_version, p_raw_sha256, p_entries, p_issues);
  if p_kev_rev is null or p_kev_rev is distinct from public.catalog_kev()->>'rev' then
    raise exception 'the attribution rows changed since % was parsed', p_cve_id using errcode = '40001';
  end if;
  return v_n;
end;
$$;
revoke all on function public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb, text) from public, anon, authenticated;
grant execute on function public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb, text) to service_role;

create function ops.ingest_runs_kev_rev_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform pg_catalog.pg_advisory_xact_lock_shared(24001);
  if new.stats->>'kev_rev' is distinct from public.catalog_kev()->>'rev' then
    raise exception 'the attribution rows changed since ingest run % was parsed', new.id using errcode = '40001';
  end if;
  return new;
end;
$$;
revoke all on function ops.ingest_runs_kev_rev_trg() from public, anon, authenticated, service_role;

create trigger ingest_runs_kev_rev
  before update on public.ingest_runs
  for each row when (new.status = 'ok' and new.stats ? 'kev_rev')
  execute function ops.ingest_runs_kev_rev_trg();
