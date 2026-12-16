-- Per-CVE unverified overrides (U2.16; D-47 and D-48, 2026-12-16).
-- supabase/tests/unverified-overrides.sql is the spec.
--
-- Deploy order: this migration first, then ingest-cves, ingest-kev and the worker (they read the overrides
-- from catalog_kev()), then the seed (seed.yml), which queues a re-parse of each listed CVE. Merging a
-- catalog change starts seed.yml at once; hold that run until the functions are deployed. A seed before
-- them lets an old worker re-parse the listed records without the override rule; the drift check (run
-- by seed_catalog and by the 15-minute alias sweep) finds those entries and re-queues them once the old
-- worker's write is stored; running seed.yml again after the deploy does the same at once.
--
-- Some vendor-filed records leave out versions that the vendor's advisory calls affected, so those versions
-- read a clear not_affected. A hand-reviewed row in a vendor file (catalog/vendors/*.json
-- "unverified_overrides") names the CVE and the products of its file; ingest normalises every CNA entry of
-- that CVE on a listed product with the matcher's override option, which adds one unreadable rule, so every
-- clear verdict of those entries becomes unverified. CNA data still supplies every other rule.
--
-- 1. public.unverified_overrides: the catalog's rows, one per CVE, the products as ids of the row's vendor
--    file. Deny by default, as the other catalog tables: row-level security on with no policies, nothing for
--    anon or authenticated.
-- 2. public.catalog_kev(): 0024's function, now also returning "overrides" (cve_id and product_ids of every
--    row, no free text), and "rev" is the md5 of the attribution rows and the override rows. So 0024's rev
--    check (the worker's apply and descope, and the ingest runs' trigger) also refuses a write parsed with
--    override rows a seed has changed since. The name stays: it is what every reader calls. Applying this
--    migration changes rev once, so a write in flight that read the old rev fails once with 40001 and is
--    retried.
-- 3. seed_catalog: 0024's function with the vendor file's optional "unverified_overrides" added. The
--    backstop refuses what scripts/check-catalog.ts refuses: a malformed row, an unknown key, a product slug
--    that is not in the same vendor file or is listed twice in a row, and a CVE in two rows over all files.
--    catalog/ owns the rows (D-48): the table then holds exactly the rows sent; an absent key means none for
--    that file. The result shape is unchanged. A row inserted, changed or removed re-parses its stored
--    record as 0024 does for an attribution row: its entries get the stale marker version
--    'unverified_override' and a renormalize_cve job is queued, under the same advisory lock (24001), taken
--    after the row writes and before the markers. At the end, after the alias writes, it runs the drift
--    check (4).
-- 4. ops.override_drift_requeue(): marks and queues the same way (taking the same lock only when it finds
--    something) each published, in-scope record with a listed CVE whose current CNA entry on a listed
--    product lacks the override rule, or on another product carries it: an alias edit re-maps stored
--    entries without a re-parse, a write parsed before a seed's alias change can be stored after it, and a
--    worker older than 0026 re-parses without the rule. seed_catalog runs it, and so does the 15-minute
--    alias sweep (ops.alias_reconcile, 0024's function with one marked block added after its entry and
--    issue steps), so such drift is healed within one sweep without waiting for a seed. Internal: no API
--    role can call it.
-- Everything else in seed_catalog and alias_reconcile is 0024's text unchanged; the changed lines are
-- marked "0026".

-- ============================================================ table
create table public.unverified_overrides (
  cve_id      text primary key check (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
  vendor_id   bigint not null references public.vendors (id) on delete cascade,
  product_ids bigint[] not null check (pg_catalog.cardinality(product_ids) > 0),
  reason      text not null check (pg_catalog.btrim(reason, E' \t\r\n') <> ''),
  evidence    text not null check (pg_catalog.btrim(evidence, E' \t\r\n') <> ''),
  reviewed    date not null
);
alter table public.unverified_overrides enable row level security;
revoke all on public.unverified_overrides from public, anon, authenticated;

-- ============================================================ catalog_kev
-- 0024's function plus "overrides", folded into "rev". Read by ingest-cves, ingest-kev, the worker and the
-- backfill with the rest of the catalog; each refuses a result without "overrides" (parse.ts kevCatalogFrom).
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
                                  'cve_id', o.cve_id,
                                  'product_ids', pg_catalog.to_jsonb(o.product_ids)) order by o.cve_id)
                           from public.unverified_overrides o), '[]'::jsonb) as o) x
$$;
-- create or replace keeps 0024's grants; restated so this file reads on its own.
revoke all on function public.catalog_kev() from public, anon, authenticated;
grant execute on function public.catalog_kev() to service_role;

-- ============================================================ override drift check
-- The override rule is written into an entry's rules at parse time, by product. An alias change
-- (the alias trigger, or the sweep's step 1, re-maps stored entries in SQL with no re-parse), a
-- write parsed before a seed's alias change and stored after it, or a re-parse by a worker older
-- than 0026 can leave a listed CVE's current CNA entry on a listed product without the rule (a
-- clear verdict that should be unverified), or an entry on another product with it. Each such
-- record that is published and in scope is marked 'unverified_override' and queued for
-- renormalize_cve, as for a row change. Entries already marked stale are left to their queued
-- re-parse. The attribution lock (24001) is taken only when there is something to mark, so a run
-- with none takes no advisory lock. p_version is the job's version; null reads the highest stored
-- integer version. Called by seed_catalog and by ops.alias_reconcile (every 15 minutes).
create function ops.override_drift_requeue(p_version bigint default null)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_drift text[];
begin
  select coalesce(pg_catalog.array_agg(distinct e.cve_id), '{}') into v_drift
    from public.unverified_overrides o
    join public.affected_entries e on e.cve_id = o.cve_id
    join public.cve_records r on r.cve_id = e.cve_id and r.state = 'published' and r.in_scope <> 'none'
   where e.container = 'cna'
     and e.normalizer_version ~ '^[0-9]{1,9}$'
     and coalesce(e.product_id = any (o.product_ids), false)
         is distinct from (e.rules @> '[{"parser": "u2-16:override"}]'::jsonb);
  if pg_catalog.cardinality(v_drift) = 0 then
    return;
  end if;
  perform pg_catalog.pg_advisory_xact_lock(24001);
  if p_version is null then
    select pg_catalog.max(case when e.normalizer_version ~ '^[0-9]{1,9}$' then e.normalizer_version::bigint end)
      into p_version from public.affected_entries e;
  end if;
  with m as (
    update public.affected_entries e
       set normalizer_version = 'unverified_override'
      from public.cve_records r
     where r.cve_id = e.cve_id and e.cve_id = any (v_drift)
       and r.state = 'published' and r.in_scope <> 'none'
    returning e.cve_id)
  insert into public.jobs (kind, payload, dedup_key)
  select 'renormalize_cve', pg_catalog.jsonb_build_object('cve_id', c, 'normalizer_version', p_version::text), 'renormalize_cve:' || c
    from (select distinct cve_id as c from m) x
   where p_version is not null
   order by c
  on conflict (dedup_key) where status = 'pending' do nothing;
end;
$$;
revoke all on function ops.override_drift_requeue(bigint) from public, anon, authenticated, service_role;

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
  ov_changed       text[];  -- 0026
  ov_more          text[];  -- 0026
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
    if exists (select 1 from jsonb_object_keys(jf) k where k not in ('vendor', 'products', 'out_of_scope', 'kev_attributions', 'unverified_overrides')) then  -- 0026
      raise exception 'seed_catalog: %: only vendor, products, out_of_scope, kev_attributions and unverified_overrides are allowed', loc;  -- 0026
    end if;
    -- 0026: the override rows, refused as scripts/check-catalog.ts refuses them.
    if jf ? 'unverified_overrides' then
      if jsonb_typeof(jf->'unverified_overrides') is distinct from 'array' then
        raise exception 'seed_catalog: %.unverified_overrides: must be an array when present', loc;
      end if;
      for ja, aidx in select e.value, e.ordinality - 1 from jsonb_array_elements(jf->'unverified_overrides') with ordinality e loop
        if jsonb_typeof(ja) is distinct from 'object'
           or exists (select 1 from jsonb_object_keys(ja) k where k not in ('cve_id', 'products', 'reason', 'evidence', 'reviewed'))
           or jsonb_typeof(ja->'cve_id') is distinct from 'string'
           or jsonb_typeof(ja->'reason') is distinct from 'string'
           or jsonb_typeof(ja->'evidence') is distinct from 'string'
           or jsonb_typeof(ja->'reviewed') is distinct from 'string'
           or jsonb_typeof(ja->'products') is distinct from 'array' then
          raise exception 'seed_catalog: %.unverified_overrides[%]: needs string cve_id, reason, evidence and reviewed and an array products, and no other key', loc, aidx;
        end if;
        if ja->>'cve_id' !~ '^CVE-[0-9]{4}-[0-9]{4,}$'
           or btrim(ja->>'reason', E' \t\r\n') = ''
           or btrim(ja->>'evidence', E' \t\r\n') = ''
           or ja->>'reviewed' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
           or not pg_input_is_valid(ja->>'reviewed', 'date')
           or jsonb_array_length(ja->'products') = 0
           or exists (select 1 from jsonb_array_elements(ja->'products') e where jsonb_typeof(e) <> 'string')
           or (select count(distinct s) <> count(*) from jsonb_array_elements_text(ja->'products') s) then
          raise exception 'seed_catalog: %.unverified_overrides[%]: needs a CVE id, a non-empty reason and evidence, a YYYY-MM-DD reviewed and a non-empty array of distinct product slugs', loc, aidx;
        end if;
        select string_agg(s, ', ' order by s) into missing
          from jsonb_array_elements_text(ja->'products') s
         where not exists (select 1 from jsonb_array_elements(jf->'products') p where p->>'slug' = s);
        if missing is not null then
          raise exception 'seed_catalog: %.unverified_overrides[%]: products not in this vendor file: %', loc, aidx, missing;
        end if;
      end loop;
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

  -- 0026: one override row per CVE over all files
  select string_agg(c, ', ' order by c) into missing
    from (select r->>'cve_id' as c
            from jsonb_array_elements(p_catalog) f
           cross join lateral jsonb_array_elements(coalesce(f->'unverified_overrides', '[]'::jsonb)) r
           group by 1 having count(*) > 1) d;
  if missing is not null then
    raise exception 'seed_catalog: unverified_overrides list a CVE more than once: %', missing;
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

  -- 0026: unverified_overrides, as kev_attributions above: the table holds exactly the files'
  -- rows, product slugs resolved within the row's vendor, in row order. Writes only rows that
  -- differ, and collects the CVE ids of every row deleted, inserted or changed.
  with d as (
    delete from public.unverified_overrides o
     where not exists (
             select 1
               from jsonb_array_elements(p_catalog) f
              cross join lateral jsonb_array_elements(coalesce(f->'unverified_overrides', '[]'::jsonb)) r
              where r->>'cve_id' = o.cve_id)
    returning o.cve_id)
  select coalesce(array_agg(cve_id), '{}') into ov_changed from d;

  with w as (
  insert into public.unverified_overrides as t (cve_id, vendor_id, product_ids, reason, evidence, reviewed)
  select r->>'cve_id',
         ven.id,
         array(select pr.id
                 from jsonb_array_elements_text(r->'products') with ordinality s (slug, n)
                 join public.products pr on pr.vendor_id = ven.id and pr.slug = s.slug
                order by s.n),
         r->>'reason',
         r->>'evidence',
         (r->>'reviewed')::date
    from jsonb_array_elements(p_catalog) f
   cross join lateral jsonb_array_elements(coalesce(f->'unverified_overrides', '[]'::jsonb)) r
    join public.vendors ven on ven.slug = f->'vendor'->>'slug'
  on conflict (cve_id) do update
     set vendor_id = excluded.vendor_id,
         product_ids = excluded.product_ids,
         reason = excluded.reason,
         evidence = excluded.evidence,
         reviewed = excluded.reviewed
   where (t.vendor_id, t.product_ids, t.reason, t.evidence, t.reviewed)
         is distinct from (excluded.vendor_id, excluded.product_ids, excluded.reason, excluded.evidence, excluded.reviewed)
  returning t.cve_id)
  select coalesce(array_agg(cve_id), '{}') into ov_more from w;
  ov_changed := ov_changed || ov_more;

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
  -- 0026: an override row change does the same with the marker 'unverified_override', under
  -- the same lock (catalog_kev()'s rev covers both kinds of row).
  if cardinality(kev_changed) > 0 or cardinality(ov_changed) > 0 then  -- 0026
    -- The attribution lock (see "attribution rev check" in 0024), taken after the row writes and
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
    -- 0026: a CVE in both lists keeps the attribution marker set just above.
    with m as (
      update public.affected_entries e
         set normalizer_version = 'unverified_override'
        from public.cve_records r
       where r.cve_id = e.cve_id and e.cve_id = any (ov_changed) and not (e.cve_id = any (kev_changed))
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

  -- 0026: the drift check (ops.override_drift_requeue, above), after the alias writes, with the
  -- version read before this seed's markers. A worker apply that waits on an entry an alias
  -- write above locked gives up after its 100 ms lock_timeout and is retried, so the two cannot
  -- deadlock.
  perform ops.override_drift_requeue(kev_version);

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

-- ============================================================ alias_reconcile
-- The sweep: 0011's function and comment; steps 1 and 3 skip attributed entries,
-- step 2 never resolves a stale-attribution issue and does not count an attributed
-- entry as unaliased.
-- 0026: 0024's text unchanged except the marked lines, which run the override drift check
-- after the entry and issue steps and before the publish job inserts.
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

  -- 0026: the override drift check, after every entry and issue statement and before the
  -- publish job inserts. Step 1 can move an entry onto a listed product with no re-parse, and
  -- a write parsed before a seed's alias change can land after it; this marks and queues such
  -- records within one sweep. Each of its lock waits (the attribution lock, the entries it marks,
  -- a pending job row) gets 100 ms (a per-attempt lock_timeout, not a total budget); on a
  -- timeout it is undone and the next sweep runs it again.
  perform pg_catalog.set_config('lock_timeout', '100ms', true);  -- 0026
  begin  -- 0026
    perform ops.override_drift_requeue();  -- 0026
  exception when lock_not_available then  -- 0026
    null;  -- 0026
  end;  -- 0026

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

revoke all on function ops.alias_reconcile() from public, anon, authenticated, service_role;
