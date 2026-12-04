-- U2.1 alias resolution (D-13). supabase/tests/alias-resolution.sql is the spec.
--
-- affected_entries.product_id is resolved through product_aliases by ingest's
-- rule (supabase/functions/ingest-cves/parse.ts): alias.source = 'cna',
-- entry.container = 'cna', entry.vendor_id = alias.vendor_id and
-- lower(btrim(entry.product_raw)) = lower(btrim(alias.product_string)); the
-- first such alias by id decides. Ingest resolves at parse time from a catalog
-- snapshot; the database keeps it right when the catalog moves:
--
--   * An alias insert, update or delete recomputes every CNA entry of its old
--     and new (vendor, string) key: product_id follows the current alias (null
--     for an out-of-scope alias or none), their open unmapped_product issues are
--     resolved while an alias exists, and an entry left with no alias gets an
--     open unmapped_product issue (a resolved one is reopened, its 24 hours
--     starting again). When any entry matched, publish_vendor is queued for the
--     vendor as 0007 does. Console, csv and manual aliases change nothing.
--   * Resolve at write: a CNA entry inserted with product_id null while a
--     matching alias exists takes that alias's product_id, and an
--     unmapped_product issue for such an entry is stored resolved. This covers
--     ingest writing with a snapshot fetched before the alias was added.
--
-- Other issue kinds are never touched. The functions live in ops, are security
-- definer (they run from service_role's writes: ingest and seed_catalog) and
-- nobody may execute them directly.
--
-- ops_status gains unmapped_over_24h: open unmapped_product issues first seen
-- more than 24 hours ago (the ops check fails when it is above 0).

-- Lookups by the matching key (the write path's alias lookup, and the alias
-- triggers' entry scan), so neither scans a table.
create index product_aliases_cna_key
  on public.product_aliases (vendor_id, lower(btrim(product_string))) where source = 'cna';
create index affected_entries_cna_key
  on public.affected_entries (vendor_id, lower(btrim(product_raw))) where container = 'cna';

-- Recomputes the CNA entries of one (vendor, lower(btrim(string))) key from the
-- current aliases.
create function ops.alias_resolve_key(p_vendor_id bigint, p_key text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_found   boolean;
  v_product bigint;
begin
  if not exists (
       select 1 from public.affected_entries e
        where e.container = 'cna' and e.vendor_id = p_vendor_id
          and pg_catalog.lower(pg_catalog.btrim(e.product_raw)) = p_key) then
    return;
  end if;

  select true, a.product_id into v_found, v_product
    from public.product_aliases a
   where a.source = 'cna' and a.vendor_id = p_vendor_id
     and pg_catalog.lower(pg_catalog.btrim(a.product_string)) = p_key
   order by a.id
   limit 1;
  v_found := coalesce(v_found, false);

  update public.affected_entries e
     set product_id = v_product
   where e.container = 'cna' and e.vendor_id = p_vendor_id
     and pg_catalog.lower(pg_catalog.btrim(e.product_raw)) = p_key
     and e.product_id is distinct from v_product;

  if v_found then
    update public.ingest_issues i
       set resolved_at = pg_catalog.now()
      from public.affected_entries e
     where e.container = 'cna' and e.vendor_id = p_vendor_id
       and pg_catalog.lower(pg_catalog.btrim(e.product_raw)) = p_key
       and i.kind = 'unmapped_product' and i.resolved_at is null
       and i.cve_id = e.cve_id
       and pg_catalog.lower(i.vendor_raw) = pg_catalog.lower(e.vendor_raw)
       and pg_catalog.lower(pg_catalog.btrim(i.product_raw)) = p_key;
  else
    -- Never silently mapped to a gone alias: each entry has an open issue.
    insert into public.ingest_issues as t (kind, cve_id, vendor_raw, product_raw, raw_value)
    select distinct on (e.cve_id, pg_catalog.lower(e.vendor_raw), pg_catalog.lower(e.product_raw))
           'unmapped_product', e.cve_id, e.vendor_raw, e.product_raw, ''
      from public.affected_entries e
     where e.container = 'cna' and e.vendor_id = p_vendor_id
       and pg_catalog.lower(pg_catalog.btrim(e.product_raw)) = p_key
     order by e.cve_id, pg_catalog.lower(e.vendor_raw), pg_catalog.lower(e.product_raw), e.id
    on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
    do update set resolved_at = null, alerted_at = null,
                  first_seen_at = pg_catalog.now(), last_seen_at = pg_catalog.now()
     where t.resolved_at is not null;
  end if;

  insert into public.jobs (kind, payload, dedup_key)
  select 'publish_vendor', pg_catalog.jsonb_build_object('vendor', v.slug), 'vendor:' || v.slug
    from public.vendors v
   where v.id = p_vendor_id
  on conflict (dedup_key) where status = 'pending' do nothing;
end;
$$;

create function ops.product_aliases_resolve_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op in ('UPDATE', 'DELETE') and old.source = 'cna' then
    perform ops.alias_resolve_key(old.vendor_id, pg_catalog.lower(pg_catalog.btrim(old.product_string)));
  end if;
  if tg_op in ('INSERT', 'UPDATE') and new.source = 'cna'
     and (tg_op = 'INSERT' or old.source <> 'cna' or old.vendor_id <> new.vendor_id
          or pg_catalog.lower(pg_catalog.btrim(old.product_string)) <> pg_catalog.lower(pg_catalog.btrim(new.product_string))) then
    perform ops.alias_resolve_key(new.vendor_id, pg_catalog.lower(pg_catalog.btrim(new.product_string)));
  end if;
  return null;
end;
$$;

create trigger product_aliases_resolve_ins
  after insert on public.product_aliases
  for each row execute function ops.product_aliases_resolve_trg();
create trigger product_aliases_resolve_del
  after delete on public.product_aliases
  for each row execute function ops.product_aliases_resolve_trg();
-- seed_catalog's upsert writes only when a value differs; reviewed and
-- vendor_string do not decide a match.
create trigger product_aliases_resolve_upd
  after update on public.product_aliases
  for each row
  when ((old.source, old.vendor_id, old.product_id, old.out_of_scope_reason, old.product_string)
        is distinct from (new.source, new.vendor_id, new.product_id, new.out_of_scope_reason, new.product_string))
  execute function ops.product_aliases_resolve_trg();

-- Resolve at write: an unresolved CNA entry of a catalog vendor.
create function ops.affected_entries_resolve_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_key     text := pg_catalog.lower(pg_catalog.btrim(new.product_raw));
  v_product bigint;
begin
  select a.product_id into v_product
    from public.product_aliases a
   where a.source = 'cna' and a.vendor_id = new.vendor_id
     and pg_catalog.lower(pg_catalog.btrim(a.product_string)) = v_key
   order by a.id
   limit 1;
  if not found then
    return new;
  end if;
  new.product_id := v_product;
  update public.ingest_issues i
     set resolved_at = pg_catalog.now()
   where i.kind = 'unmapped_product' and i.cve_id = new.cve_id and i.resolved_at is null
     and pg_catalog.lower(i.vendor_raw) = pg_catalog.lower(new.vendor_raw)
     and pg_catalog.lower(pg_catalog.btrim(i.product_raw)) = v_key;
  return new;
end;
$$;

create trigger affected_entries_resolve
  before insert on public.affected_entries
  for each row
  when (new.container = 'cna' and new.vendor_id is not null and new.product_id is null)
  execute function ops.affected_entries_resolve_trg();

-- Resolve at write: ingest's apply writes a record's entries before its issues,
-- so an unmapped_product issue whose entry has a matching alias is stored
-- resolved (an existing row is left to the writer's upsert).
create function ops.ingest_issues_resolve_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if exists (
       select 1
         from public.affected_entries e
         join public.product_aliases a
           on a.source = 'cna' and a.vendor_id = e.vendor_id
          and pg_catalog.lower(pg_catalog.btrim(a.product_string)) = pg_catalog.lower(pg_catalog.btrim(e.product_raw))
        where e.cve_id = new.cve_id and e.container = 'cna'
          and pg_catalog.lower(e.vendor_raw) = pg_catalog.lower(new.vendor_raw)
          and pg_catalog.lower(pg_catalog.btrim(e.product_raw)) = pg_catalog.lower(pg_catalog.btrim(new.product_raw))) then
    new.resolved_at := pg_catalog.now();
  end if;
  return new;
end;
$$;

create trigger ingest_issues_resolve
  before insert on public.ingest_issues
  for each row
  when (new.kind = 'unmapped_product' and new.resolved_at is null)
  execute function ops.ingest_issues_resolve_trg();

revoke all on function ops.alias_resolve_key(bigint, text) from public, anon, authenticated, service_role;
revoke all on function ops.product_aliases_resolve_trg() from public, anon, authenticated, service_role;
revoke all on function ops.affected_entries_resolve_trg() from public, anon, authenticated, service_role;
revoke all on function ops.ingest_issues_resolve_trg() from public, anon, authenticated, service_role;

-- ============================================================ ops_status
-- Add only (the snapshot is a data contract). The default fills an existing row
-- until the next refresh, and keeps a direct insert that names only the 0009
-- columns failing on its own check rather than on this column.
alter table public.ops_status add column unmapped_over_24h integer not null default 0;

-- 0009's definition with unmapped_over_24h added; nothing else changes.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h)
  select 1, pg_catalog.now(),
    (select last_ok_at from public.ingest_state where source = 'cvelist'),
    (select last_ok_at from public.ingest_state where source = 'kev'),
    (select last_ok_at from public.ingest_state where source = 'epss'),
    (select count(*) from public.jobs where status = 'failed'),
    (select count(*) from ops.function_failures()),
    (select count(*) from public.ingest_issues
      where kind = 'unmapped_product' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours')
  on conflict (id) do update set
    generated_at = excluded.generated_at, cvelist_last_ok_at = excluded.cvelist_last_ok_at,
    kev_last_ok_at = excluded.kev_last_ok_at, epss_last_ok_at = excluded.epss_last_ok_at,
    failed_jobs = excluded.failed_jobs, function_failures = excluded.function_failures,
    unmapped_over_24h = excluded.unmapped_over_24h;
$$;
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;
