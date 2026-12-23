-- Override reach, drift and no-effect issue (D-47 and rule 6, 2026-12-21).
-- supabase/tests/override-reach-drift.sql is the spec.
--
-- Deploy order: after 0031 and after the ingest-cves, ingest-kev and worker that build override-only
-- entries. Before them, a re-parse leaves the entry out and the sweep below queues the record again every
-- 15 minutes. The first run after this is applied (sweep or seed) queues every stored record whose
-- override-only entries are missing; no normalizer_version change is needed.
--
-- 1. ingest_issues takes the kind 'override_no_effect'. No trigger, sweep step or publish function reads
--    it (each names its own kinds), so it changes no published file; ops.refresh_status() counts it in
--    other_issues_over_24h.
-- 2. ops.entry_override_only(): true for the override-only entry that ingest builds
--    (supabase/functions/ingest-cves/parse.ts).
-- 3. ops.override_drift_requeue(): 0026's function, still run by seed_catalog and by the 15-minute alias
--    sweep, now also comparing each row's override-only entries with the ones a re-parse would build, and
--    opening and resolving the no-effect issues.
-- Same signature and grants; nothing new for anon, authenticated or service_role.

-- ============================================================ issue kind
alter table public.ingest_issues drop constraint ingest_issues_kind_check;
alter table public.ingest_issues add constraint ingest_issues_kind_check
  check (kind in ('unparsed_version', 'unmapped_product', 'vendor_near_miss', 'invalid_record', 'invalid_signal',
                  'record_fetch_failed', 'override_no_effect'));

-- ============================================================ override-only entry
-- No vendor or product string and the override rule as the only rule. A real CNA entry always has a rule
-- of its own before the override rule, whatever its strings. Never null. For container 'cna' only.
create function ops.entry_override_only(p_vendor_raw text, p_product_raw text, p_rules jsonb)
returns boolean
language sql
immutable
as $$
  select p_vendor_raw = '' and p_product_raw = '' and (p_rules->1) is null
     and (p_rules->0->>'parser') is not distinct from 'u2-16:override'
$$;
revoke all on function ops.entry_override_only(text, text, jsonb) from public, anon, authenticated, service_role;

-- ============================================================ override drift check
-- 0026's checks (a listed product's CNA entry without the override rule, or another product's with it),
-- plus, per row: parse gives a listed product one override-only entry when some real CNA entry of the
-- record carries the row's vendor and no real CNA entry is on that product, and none otherwise. A record
-- whose stored override-only entries differ from that is marked and queued. The two tests must stay the
-- same, or a record would be queued again on every sweep. A record with any stale-marked CNA entry is
-- left to its re-parse, so one whose job is pending or ended failed is not marked or queued again.
--
-- Then the no-effect issues, on every run (also when nothing drifted): one open override_no_effect issue
-- per row whose CVE has no published, in-scope record (never stored, out of scope or withdrawn) or whose
-- record has no real CNA entry of the row's vendor. An open issue that no longer matches is resolved
-- (the row took effect, was removed, or has the other reason); a resolved one that matches again is
-- opened again with a new age. Unchanged issues are not written.
create or replace function ops.override_drift_requeue(p_version bigint default null)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_drift text[];
begin
  select coalesce(pg_catalog.array_agg(distinct d.cve_id), '{}') into v_drift
    from (
      select e.cve_id
        from public.unverified_overrides o
        join public.affected_entries e on e.cve_id = o.cve_id
        join public.cve_records r on r.cve_id = e.cve_id and r.state = 'published' and r.in_scope <> 'none'
       where e.container = 'cna'
         and e.normalizer_version ~ '^[0-9]{1,9}$'
         and coalesce(e.product_id = any (o.product_ids), false)
             is distinct from (e.rules @> '[{"parser": "u2-16:override"}]'::jsonb)
      union all
      select o.cve_id
        from public.unverified_overrides o
        join public.cve_records r on r.cve_id = o.cve_id and r.state = 'published' and r.in_scope <> 'none'
       cross join lateral (
             select pg_catalog.bool_and(e.normalizer_version ~ '^[0-9]{1,9}$') as is_current,
                    pg_catalog.bool_or(not x.only and e.vendor_id is not distinct from o.vendor_id) as has_vendor,
                    pg_catalog.array_agg(e.product_id) filter (where not x.only) as real_ids,
                    pg_catalog.array_agg(e.product_id) filter (where x.only and e.vendor_id = o.vendor_id) as only_ids
               from public.affected_entries e
              cross join lateral (select ops.entry_override_only(e.vendor_raw, e.product_raw, e.rules) as only) x
              where e.cve_id = o.cve_id and e.container = 'cna') s
       where s.is_current
         and exists (
               select 1 from pg_catalog.unnest(o.product_ids) as p (id)
                where (s.has_vendor and not coalesce(p.id = any (s.real_ids), false))
                      is distinct from coalesce(p.id = any (s.only_ids), false))) d;

  if pg_catalog.cardinality(v_drift) > 0 then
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
  end if;

  -- In the alias sweep the whole function runs in one exception block (0026), so a lock timeout here also
  -- undoes the marks and jobs above; the next sweep does all of it again.
  -- The two writes touch different rows: one the issues not wanted, the other the wanted ones.
  with want as materialized (
    select o.cve_id, v.slug,
           pg_catalog.left('unverified override has no effect: '
             || case when r.cve_id is null then 'no in-scope record' else 'no CNA entry of the vendor' end || ': '
             || (select pg_catalog.string_agg(coalesce(p.slug, u.id::text), ', ' order by u.i)
                   from pg_catalog.unnest(o.product_ids) with ordinality as u (id, i)
                   left join public.products p on p.id = u.id), 1000) as raw_value
      from public.unverified_overrides o
      join public.vendors v on v.id = o.vendor_id
      left join public.cve_records r on r.cve_id = o.cve_id and r.state = 'published' and r.in_scope <> 'none'
     where r.cve_id is null
        or not exists (select 1 from public.affected_entries e
                        where e.cve_id = o.cve_id and e.container = 'cna' and e.vendor_id = o.vendor_id
                          and not ops.entry_override_only(e.vendor_raw, e.product_raw, e.rules))
  ), resolved as (
    update public.ingest_issues i
       set resolved_at = pg_catalog.now()
     where i.kind = 'override_no_effect' and i.resolved_at is null
       and not exists (select 1 from want w
                        where w.cve_id = i.cve_id and w.raw_value = i.raw_value
                          and pg_catalog.lower(w.slug) = pg_catalog.lower(i.vendor_raw))
  )
  insert into public.ingest_issues as t (kind, cve_id, vendor_raw, product_raw, raw_value)
  select 'override_no_effect', w.cve_id, w.slug, '', w.raw_value from want w order by w.cve_id
  on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
  do update set resolved_at = null, alerted_at = null,
                first_seen_at = pg_catalog.now(), last_seen_at = pg_catalog.now()
   where t.resolved_at is not null;
end;
$$;
-- create or replace keeps 0026's grants; restated so this file reads on its own.
revoke all on function ops.override_drift_requeue(bigint) from public, anon, authenticated, service_role;
