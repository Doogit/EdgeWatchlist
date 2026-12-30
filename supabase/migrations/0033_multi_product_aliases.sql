-- Multi-product aliases, database side (D-13, D-47, D-48; 2026-12-21 panel conditions 5, 6, 8, 9, 10;
-- 2026-12-29 panel issue-dedup invariant). supabase/tests/multi-product-aliases.sql is the spec.
--
-- Deploy order: this migration first (PR A); it is inert until ingest and worker read
-- catalog_kev()->'multi_product_aliases' (PR B) and catalog/ carries rows (PR C).
--
-- 1. public.multi_product_aliases: one row per (vendor_id, alias_key(cna_product)), product_ids
--    with cardinality >= 2. Deny by default: RLS on, no policies, nothing for anon or authenticated.
-- 2. public.catalog_kev(): 0031's function plus "multi_product_aliases" (vendor_id, cna_vendor,
--    cna_product, product_ids — no free text), folded into "rev" (Condition 6).
-- 3. ops.entry_attributed(): 0031's function, now also true when a multi_product_aliases row of the
--    entry's vendor matches ops.alias_key(product_raw) and lists product_id (Condition 5). A null
--    product_id (gate-failing entry) returns false, so triggers and sweep treat it as unmapped.
-- 4. ops.affected_entries_resolve_trg() and ops.ingest_issues_resolve_trg():
--    - Condition 9: when a multi-product alias copy is written, resolve open unmapped_product issues
--      for (cve_id, lower(vendor_raw), alias_key(product_raw)) except stale KEV attributions.
--    - Issue-dedup invariant: an unmapped entry never opens a blank '' issue if any open
--      unmapped_product issue already exists for that key, and inserting a 'multi-product alias%'
--      issue resolves any open blank '' issue for that key so unmapped_over_24h does not count it twice.
--      Removing a row can still leave both open for its key: the count is then one high until they resolve.
--      It also reopens a resolved row of the same issue, so a rewrite never leaves the string without one.
-- 5. Atomic seed (Q3): moves 0026's seed_catalog to ops.seed_catalog (internal) and wraps it with
--    ops.seed_multi_product_aliases in one public.seed_catalog transaction. Validates shape, slugs
--    in the same vendor file, cardinality >= 2, no duplicate keys, and no collision with plain or
--    out_of_scope CNA aliases (Condition 8); marks affected stored CVEs stale and queues
--    renormalize_cve under advisory lock 24001. As with kev_attributions, the table holds exactly the
--    payload's rows: a payload without the key removes them, and their CVEs go back to unmapped.
--
-- Applying this migration changes catalog_kev().rev once, so a write in flight fails once with 40001 and retries.

-- ============================================================ table
create table public.multi_product_aliases (
  id          bigserial primary key,
  vendor_id   bigint not null references public.vendors (id) on delete cascade,
  cna_vendor  text not null check (pg_catalog.btrim(cna_vendor, E' \t\r\n') <> ''),
  cna_product text not null check (pg_catalog.btrim(cna_product,
    E' \t\n\u000B\f\r\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000\uFEFF') <> ''),
  product_ids bigint[] not null check (pg_catalog.cardinality(product_ids) >= 2),
  evidence    text not null check (pg_catalog.btrim(evidence, E' \t\r\n') <> ''),
  reviewed    date not null
);

create unique index multi_product_aliases_vendor_product_key
  on public.multi_product_aliases (
    vendor_id,
    pg_catalog.lower(pg_catalog.btrim(cna_product,
      E' \t\n\u000B\f\r\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000\uFEFF'))
  );

alter table public.multi_product_aliases enable row level security;
revoke all on public.multi_product_aliases from public, anon, authenticated;
revoke all on sequence public.multi_product_aliases_id_seq from public, anon, authenticated;

-- ============================================================ catalog_kev
-- 0031's function plus "multi_product_aliases", folded into "rev" (Condition 6).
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
    'multi_product_aliases', x.m,
    'rev', pg_catalog.md5(x.a::text || x.o::text || x.m::text))
  from (select coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                  'vendor_id', a.vendor_id, 'cve_id', a.cve_id,
                                  'assigner_org_id', a.assigner_org_id::text,
                                  'cna_vendor', a.cna_vendor, 'cna_product', a.cna_product,
                                  'product_ids', pg_catalog.to_jsonb(a.product_ids)) order by a.cve_id)
                           from public.kev_attributions a), '[]'::jsonb) as a,
               coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                  'cve_id', o.cve_id, 'vendor_id', o.vendor_id,
                                  'product_ids', pg_catalog.to_jsonb(o.product_ids)) order by o.cve_id)
                           from public.unverified_overrides o), '[]'::jsonb) as o,
               coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                  'vendor_id', m.vendor_id,
                                  'cna_vendor', m.cna_vendor,
                                  'cna_product', m.cna_product,
                                  'product_ids', pg_catalog.to_jsonb(m.product_ids))
                                order by m.vendor_id, pg_catalog.lower(m.cna_product))
                           from public.multi_product_aliases m), '[]'::jsonb) as m) x
$$;
revoke all on function public.catalog_kev() from public, anon, authenticated;
grant execute on function public.catalog_kev() to service_role;

-- ============================================================ marker
-- 0031's function plus multi_product_aliases on (vendor_id, ops.alias_key(product_raw)) (Condition 5).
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
  or (p_vendor_raw = '' and p_product_raw = '' and exists (
    select 1 from public.unverified_overrides o
     where o.cve_id = p_cve_id and o.vendor_id = p_vendor_id
       and p_product_id = any (o.product_ids)))
  or (p_product_id is not null and p_product_raw <> '' and exists (
    select 1 from public.multi_product_aliases m
     where m.vendor_id = p_vendor_id
       and ops.alias_key(m.cna_product) = ops.alias_key(p_product_raw)
       and p_product_id = any (m.product_ids)))
$$;
revoke all on function ops.entry_attributed(text, bigint, text, text, bigint) from public, anon, authenticated, service_role;

-- ============================================================ triggers (Condition 9 & issue dedup)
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
  if ops.entry_attributed(new.cve_id, new.vendor_id, new.vendor_raw, new.product_raw, new.product_id) then
    -- 0033 (Condition 9): a mapped multi-product alias copy resolves open unmapped_product issues
    -- for its (cve, vendor, alias_key(product)), leaving stale KEV attribution issues untouched.
    if new.product_raw <> '' and exists (
      select 1 from public.multi_product_aliases m
       where m.vendor_id = new.vendor_id
         and ops.alias_key(m.cna_product) = ops.alias_key(new.product_raw)
         and new.product_id = any (m.product_ids)) then
      update public.ingest_issues i
         set resolved_at = pg_catalog.now()
       where i.kind = 'unmapped_product' and i.cve_id = new.cve_id and i.resolved_at is null
         and i.raw_value not like 'attribution no longer matches CNA data%'
         and pg_catalog.lower(i.vendor_raw) = pg_catalog.lower(pg_catalog.left(new.vendor_raw, 1000))
         and ops.alias_key(i.product_raw) = ops.alias_key(pg_catalog.left(new.product_raw, 1000));
    end if;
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
       and i.raw_value not like 'attribution no longer matches CNA data%'
       and pg_catalog.lower(i.vendor_raw) = pg_catalog.lower(new.vendor_raw)
       and ops.alias_key(i.product_raw) = v_key;
    return new;
  end if;

  -- No alias: never mapped from a stale snapshot, and never without an open issue.
  -- 0033 (issue-dedup invariant): skip opening a blank '' row if any open unmapped_product issue
  -- (such as 'multi-product alias%') already exists for the same key.
  new.product_id := null;
  insert into public.ingest_issues as t (kind, cve_id, vendor_raw, product_raw, raw_value)
  select 'unmapped_product', new.cve_id, pg_catalog.left(new.vendor_raw, 1000), pg_catalog.left(new.product_raw, 1000), ''
   where not exists (
           select 1 from public.ingest_issues o
            where o.kind = 'unmapped_product' and o.cve_id = new.cve_id and o.resolved_at is null
              and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(pg_catalog.left(new.vendor_raw, 1000))
              and ops.alias_key(o.product_raw) = ops.alias_key(pg_catalog.left(new.product_raw, 1000)))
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

  if new.raw_value not like 'attribution no longer matches CNA data%'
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
    return new;
  end if;

  -- 0033 (issue-dedup invariant): a specific inert multi-product alias issue supersedes any open
  -- blank '' unmapped_product row on the same key so unmapped_over_24h does not count the string twice.
  -- A resolved row of the same issue is reopened here: the writers' upsert only moves last_seen_at, so
  -- without this the string would have no open issue, and the publisher lists unmapped strings from open issues.
  -- One row per ops.alias_key: the open one, else the one resolved last. A row that is open, or that this
  -- transaction resolved (a record with a readable entry beside copies), keeps its age for unmapped_over_24h.
  if new.kind = 'unmapped_product' and new.raw_value like 'multi-product alias%' then
    update public.ingest_issues o
       set resolved_at = pg_catalog.now()
     where o.kind = 'unmapped_product' and o.cve_id = new.cve_id and o.raw_value = '' and o.resolved_at is null
       and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(new.vendor_raw)
       and ops.alias_key(o.product_raw) = ops.alias_key(new.product_raw);
    update public.ingest_issues o
       set resolved_at = null, last_seen_at = pg_catalog.now(),
           alerted_at = case when o.resolved_at < pg_catalog.now() then null else o.alerted_at end,
           first_seen_at = case when o.resolved_at < pg_catalog.now() then pg_catalog.now() else o.first_seen_at end
     where o.id = (select i.id from public.ingest_issues i
                    where i.kind = new.kind and i.cve_id = new.cve_id and i.raw_value = new.raw_value
                      and pg_catalog.lower(i.vendor_raw) = pg_catalog.lower(new.vendor_raw)
                      and ops.alias_key(i.product_raw) = ops.alias_key(new.product_raw)
                    order by i.resolved_at desc nulls first, i.id
                    limit 1);
    if found then
      return null;
    end if;
  end if;
  return new;
end;
$$;

-- ============================================================ atomic seed (Q3, Condition 8)
alter function public.seed_catalog(jsonb, text[]) set schema ops;
revoke all on function ops.seed_catalog(jsonb, text[]) from public, anon, authenticated, service_role;

create function ops.seed_multi_product_aliases(p_catalog jsonb, p_version bigint default null)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  jf        jsonb;
  ja        jsonb;
  fidx      bigint;
  aidx      bigint;
  loc       text;
  missing   text;
  v_vid     bigint;
  v_key     text;
  v_coll    text;
  v_cves    text[];
begin
  create temp table if not exists pg_temp._mpa_want (
    vendor_id   bigint not null,
    cna_vendor  text not null,
    cna_product text not null,
    akey        text not null,
    product_ids bigint[] not null,
    evidence    text not null,
    reviewed    date not null,
    primary key (vendor_id, akey)
  ) on commit drop;
  truncate pg_temp._mpa_want;

  for jf, fidx in select e.value, e.ordinality - 1 from pg_catalog.jsonb_array_elements(p_catalog) with ordinality e loop
    loc := pg_catalog.format('p_catalog[%s]', fidx);
    if not (jf ? 'multi_product_aliases') then
      continue;
    end if;
    if pg_catalog.jsonb_typeof(jf->'multi_product_aliases') is distinct from 'array' then
      raise exception 'seed_catalog: %.multi_product_aliases: must be an array when present', loc;
    end if;
    select v.id into v_vid from public.vendors v where v.slug = jf->'vendor'->>'slug';

    for ja, aidx in select e.value, e.ordinality - 1 from pg_catalog.jsonb_array_elements(jf->'multi_product_aliases') with ordinality e loop
      if pg_catalog.jsonb_typeof(ja) is distinct from 'object'
         or exists (select 1 from pg_catalog.jsonb_object_keys(ja) k
                     where k not in ('cna_vendor', 'cna_product', 'products', 'evidence', 'reviewed'))
         or pg_catalog.jsonb_typeof(ja->'cna_vendor') is distinct from 'string'
         or pg_catalog.jsonb_typeof(ja->'cna_product') is distinct from 'string'
         or pg_catalog.jsonb_typeof(ja->'evidence') is distinct from 'string'
         or pg_catalog.jsonb_typeof(ja->'reviewed') is distinct from 'string'
         or pg_catalog.jsonb_typeof(ja->'products') is distinct from 'array' then
        raise exception 'seed_catalog: %.multi_product_aliases[%]: needs string cna_vendor, cna_product, evidence, reviewed and array products, and no other key', loc, aidx;
      end if;

      v_key := ops.alias_key(ja->>'cna_product');
      if pg_catalog.btrim(ja->>'cna_vendor', E' \t\r\n') = ''
         or v_key = ''
         or pg_catalog.btrim(ja->>'evidence', E' \t\r\n') = ''
         or ja->>'reviewed' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
         or not pg_catalog.pg_input_is_valid(ja->>'reviewed', 'date')
         or pg_catalog.jsonb_array_length(ja->'products') < 2
         or exists (select 1 from pg_catalog.jsonb_array_elements(ja->'products') e where pg_catalog.jsonb_typeof(e) <> 'string')
         or (select pg_catalog.count(distinct s) <> pg_catalog.count(*) from pg_catalog.jsonb_array_elements_text(ja->'products') s) then
        raise exception 'seed_catalog: %.multi_product_aliases[%]: needs non-empty cna_vendor/cna_product/evidence, YYYY-MM-DD reviewed, and >= 2 distinct product slugs', loc, aidx;
      end if;

      select pg_catalog.string_agg(s, ', ' order by s) into missing
        from pg_catalog.jsonb_array_elements_text(ja->'products') s
       where not exists (select 1 from pg_catalog.jsonb_array_elements(jf->'products') p where p->>'slug' = s);
      if missing is not null then
        raise exception 'seed_catalog: %.multi_product_aliases[%]: products not in this vendor file: %', loc, aidx, missing;
      end if;

      if exists (select 1 from pg_temp._mpa_want w where w.vendor_id = v_vid and w.akey = v_key) then
        raise exception 'seed_catalog: %.multi_product_aliases[%]: duplicate cna_product "%"', loc, aidx, ja->>'cna_product';
      end if;

      -- Condition 8: refuse collision with any plain or out_of_scope CNA alias for this vendor.
      select a.product_string into v_coll
        from public.product_aliases a
       where a.source = 'cna' and a.vendor_id = v_vid
         and ops.alias_key(a.product_string) = v_key
       limit 1;
      if found then
        raise exception 'seed_catalog: %.multi_product_aliases[%]: collides with CNA alias "%"', loc, aidx, v_coll;
      end if;

      insert into pg_temp._mpa_want (vendor_id, cna_vendor, cna_product, akey, product_ids, evidence, reviewed)
      select v_vid, ja->>'cna_vendor', ja->>'cna_product', v_key,
             (select pg_catalog.array_agg(pr.id order by u.i)
                from pg_catalog.jsonb_array_elements_text(ja->'products') with ordinality u (slug, i)
                join public.products pr on pr.vendor_id = v_vid and pr.slug = u.slug),
             ja->>'evidence', (ja->>'reviewed')::date;
    end loop;
  end loop;

  create temp table if not exists pg_temp._mpa_changed (
    vendor_id bigint not null,
    akey      text not null
  ) on commit drop;
  truncate pg_temp._mpa_changed;

  -- Delete removed rows and record changed keys.
  with del as (
    delete from public.multi_product_aliases m
     where not exists (select 1 from pg_temp._mpa_want w
                        where w.vendor_id = m.vendor_id and w.akey = ops.alias_key(m.cna_product))
    returning m.vendor_id, ops.alias_key(m.cna_product) as akey)
  insert into pg_temp._mpa_changed select vendor_id, akey from del;

  -- Upsert added or modified rows and record changed keys.
  with ins as (
    insert into public.multi_product_aliases (vendor_id, cna_vendor, cna_product, product_ids, evidence, reviewed)
    select w.vendor_id, w.cna_vendor, w.cna_product, w.product_ids, w.evidence, w.reviewed
      from pg_temp._mpa_want w
    on conflict (vendor_id, pg_catalog.lower(pg_catalog.btrim(cna_product,
      E' \t\n\u000B\f\r\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000\uFEFF')))
    do update set
      cna_vendor  = excluded.cna_vendor,
      cna_product = excluded.cna_product,
      product_ids = excluded.product_ids,
      evidence    = excluded.evidence,
      reviewed    = excluded.reviewed
     where (multi_product_aliases.cna_vendor, multi_product_aliases.cna_product, multi_product_aliases.product_ids,
            multi_product_aliases.evidence, multi_product_aliases.reviewed)
           is distinct from
           (excluded.cna_vendor, excluded.cna_product, excluded.product_ids, excluded.evidence, excluded.reviewed)
    returning vendor_id, ops.alias_key(cna_product) as akey)
  insert into pg_temp._mpa_changed select vendor_id, akey from ins;

  if exists (select 1 from pg_temp._mpa_changed) then
    perform pg_catalog.pg_advisory_xact_lock(24001);
    if p_version is null then
      select pg_catalog.max(case when e.normalizer_version ~ '^[0-9]{1,9}$' then e.normalizer_version::bigint end)
        into p_version from public.affected_entries e;
    end if;
    select coalesce(pg_catalog.array_agg(distinct e.cve_id), '{}') into v_cves
      from public.affected_entries e
      join public.cve_records r on r.cve_id = e.cve_id and r.state = 'published' and r.in_scope <> 'none'
      join pg_temp._mpa_changed c on c.vendor_id = e.vendor_id and c.akey = ops.alias_key(e.product_raw)
     where e.container = 'cna';

    if pg_catalog.cardinality(v_cves) > 0 then
      with m as (
        update public.affected_entries e
           set normalizer_version = 'multi_product_alias'
         where e.cve_id = any (v_cves)
        returning e.cve_id)
      insert into public.jobs (kind, payload, dedup_key)
      select 'renormalize_cve', pg_catalog.jsonb_build_object('cve_id', c, 'normalizer_version', p_version::text), 'renormalize_cve:' || c
        from (select distinct cve_id as c from m) x
       where p_version is not null
       order by c
      on conflict (dedup_key) where status = 'pending' do nothing;
    end if;
  end if;
end;
$$;
revoke all on function ops.seed_multi_product_aliases(jsonb, bigint) from public, anon, authenticated, service_role;

create function public.seed_catalog(p_catalog jsonb, p_retire_vendors text[] default '{}')
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_base    jsonb;
  v_stats   jsonb;
  v_version bigint;
begin
  if p_catalog is not null and pg_catalog.jsonb_typeof(p_catalog) = 'array' then
    select coalesce(pg_catalog.jsonb_agg(
             case when pg_catalog.jsonb_typeof(e.value) = 'object'
                  then e.value - 'multi_product_aliases'
                  else e.value end
             order by e.ordinality), '[]'::jsonb)
      into v_base
      from pg_catalog.jsonb_array_elements(p_catalog) with ordinality e;
  else
    v_base := p_catalog;
  end if;

  select pg_catalog.max(case when e.normalizer_version ~ '^[0-9]{1,9}$' then e.normalizer_version::bigint end)
    into v_version from public.affected_entries e;

  v_stats := ops.seed_catalog(v_base, p_retire_vendors);
  perform ops.seed_multi_product_aliases(p_catalog, v_version);
  return v_stats;
end;
$$;
revoke all on function public.seed_catalog(jsonb, text[]) from public, anon, authenticated;
grant execute on function public.seed_catalog(jsonb, text[]) to service_role;
