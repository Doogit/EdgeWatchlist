-- U3.12 vendor parts (`vendor-part`; D-53 and D-47, 2026-12-16; ARCHITECTURE 3.5, 4.1).
-- supabase/tests/publish.sql (P14 to P21) and access.sql (U3.12) are the spec.
--
-- Deploy order: this migration first, then the worker. The worker before this deploy still calls
-- publish_vendor_source(p_vendor) and publish_file_set with six named arguments; both still resolve.
--
-- A vendor whose one file would pass 70% of the 10 MiB bucket limit is published as N part files, each fetched
-- whole. The worker holds N (publish.ts VENDOR_PARTS); the database decides which part a CVE is in, here only.
--
-- 1. ops.vendor_part(cve_id, parts): 1 + (CVE number mod parts). numeric, so a CVE number of any length works.
-- 2. jobs.kind and publish_queue gain publish_vendor_part; ops.refresh_status() (0024's text) counts it as handled.
-- 3. ops.publish_files gains `parts`: set (2 to 64) on a vendor-part row and on no other; a vendor-part row's name is
--    <slug>.p<n> with n at most parts, and its path v1/vendor-parts/<name>.<sha16>.json. Other kinds as 0019.
-- 4. publish_file_set takes p_parts (default null); publish_files() returns parts.
-- 5. publish_vendor_source(p_vendor, p_part default 1, p_parts default 1): the records of one part. With the
--    defaults, every CVE (the worker writes the same vendor file as before). Entries are the part's ids' entries
--    without other vendors' CNA entries; the vendor's CNA entries with no product keep their row with rules [], so
--    the worker's ADP-note match (vendorFileBody) sees exactly the vendor strings it saw before.

-- -------------------------------------------------------------------- 1. part key
create function ops.vendor_part(p_cve_id text, p_parts integer) returns integer
language sql immutable set search_path = '' as $$
  select 1 + (pg_catalog.split_part(p_cve_id, '-', 3)::numeric % p_parts)::integer
$$;
revoke all on function ops.vendor_part(text, integer) from public, anon, authenticated, service_role;

-- -------------------------------------------------------------------- 2. jobs kind and queue
alter table public.jobs drop constraint jobs_kind_check;
alter table public.jobs add constraint jobs_kind_check check (kind in (
  'renormalize_cve', 'publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog', 'publish_index',
  'publish_safe_versions', 'collect_old_files'));

-- 0019's definition with publish_vendor_part added. create or replace keeps its grants.
create or replace function public.publish_queue(p_kind text, p_payload jsonb, p_dedup_key text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if p_kind is null or p_kind not in ('publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog',
                                      'publish_index', 'publish_safe_versions', 'collect_old_files') then
    raise exception 'publish_queue: % is not a publish kind', coalesce(p_kind, '<null>') using errcode = '22023';
  end if;
  if p_dedup_key is null or p_dedup_key = '' then
    raise exception 'publish_queue: a dedup key is required' using errcode = '22023';
  end if;
  insert into public.jobs (kind, payload, dedup_key)
  values (p_kind, coalesce(p_payload, '{}'::jsonb), p_dedup_key)
  on conflict (dedup_key) where status = 'pending' do nothing;
end;
$$;

-- 0024's definition with publish_vendor_part added to both handled-kind lists. Nothing else changes.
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
       'renormalize_cve', 'publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog', 'publish_index',
       'publish_safe_versions', 'collect_old_files')),
    (select pg_catalog.min(created_at) from public.jobs where status = 'pending' and kind not in (
       'renormalize_cve', 'publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog', 'publish_index',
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
-- create or replace keeps the grants; restated so this file reads on its own.
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

-- -------------------------------------------------------------------- 3. ops.publish_files
-- 0019's checks are unnamed; these are their generated names (path alone: <table>_<column>_check; kind, name and
-- path together: <table>_check). Dropped without "if exists", so a wrong name fails the migration.
alter table ops.publish_files add column parts integer;
alter table ops.publish_files drop constraint publish_files_path_check;
alter table ops.publish_files drop constraint publish_files_check;
alter table ops.publish_files add constraint publish_files_path_form check (
  path ~ '^v1/(vendors/[a-z0-9-]+|vendor-parts/[a-z0-9-]+\.p[1-9][0-9]?|catalog|signals|safe-versions)\.[0-9a-f]{16}\.json$');
-- The path is the one writeData builds from kind, name and sha256 (the CLI refuses an index whose path and sha256
-- disagree). coalesce: a null anywhere (parts on a vendor-part row, say) refuses the row rather than passing it.
alter table ops.publish_files add constraint publish_files_kind_name_path check (coalesce(
  case when kind = 'vendor-part' then
         parts between 2 and 64
         and name ~ '^[a-z0-9-]+\.p[1-9][0-9]?$'
         and pg_catalog.substring(name, '\.p([1-9][0-9]?)$')::integer <= parts
         and path = 'v1/vendor-parts/' || name || '.' || pg_catalog.left(sha256, 16) || '.json'
       else parts is null
         and (kind = 'vendor' or name = kind)
         and path = 'v1/' || case when kind = 'vendor' then 'vendors/' || name else kind end
                    || '.' || pg_catalog.left(sha256, 16) || '.json'
  end, false));

-- -------------------------------------------------------------------- 4. files
-- 0019's definition plus parts (null on every kind but vendor-part). create or replace keeps its grants.
create or replace function public.publish_files() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
           'kind', f.kind, 'name', f.name, 'path', f.path, 'sha256', f.sha256, 'bytes', f.bytes, 'parts', f.parts)
           order by f.kind, f.name), '[]'::jsonb)
    from ops.publish_files f
$$;

-- 0019's compare-and-set plus p_parts. A call with the six named arguments of 0019 still resolves (p_parts null).
drop function public.publish_file_set(text, text, text, text, integer, text);
create function public.publish_file_set(p_kind text, p_name text, p_path text, p_sha256 text, p_bytes integer,
                                        p_expected_sha256 text, p_parts integer default null) returns void
language plpgsql security definer set search_path = '' as $$
declare
  n integer;
begin
  insert into ops.publish_files as f (kind, name, path, sha256, bytes, parts)
  values (p_kind, p_name, p_path, p_sha256, p_bytes, p_parts)
  on conflict (kind, name) do update
    set path = excluded.path, sha256 = excluded.sha256, bytes = excluded.bytes, parts = excluded.parts,
        written_at = pg_catalog.now()
    where f.sha256 = p_expected_sha256 or f.sha256 = excluded.sha256;
  get diagnostics n = row_count;
  if n <> 1 then
    raise exception 'publish_file_set: % % changed since it was read', p_kind, p_name using errcode = '40001';
  end if;
end;
$$;

-- -------------------------------------------------------------------- 5. vendor source
-- 0019's source restricted to one part: ids are in-scope records with a CNA entry of the vendor (mapped or not)
-- whose part key is p_part. Entries of those ids: the vendor's CNA entries (one with no product_id has rules [],
-- since the worker reads only its vendor string), and every non-CNA entry (the worker keeps the ADP notes whose
-- vendor string one of the vendor's CNA entries uses). Other vendors' CNA entries are left out; the vendor's
-- products are not joined, so an entry naming a product of another vendor still fails the worker's job.
drop function public.publish_vendor_source(text);
create function public.publish_vendor_source(p_vendor text, p_part integer default 1, p_parts integer default 1)
returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare
  v public.vendors;
  r jsonb;
begin
  if p_parts is null or p_parts < 1 or p_parts > 64 or p_part is null or p_part < 1 or p_part > p_parts then
    raise exception 'publish_vendor_source: part % of % is not a part', coalesce(p_part::text, '<null>'),
      coalesce(p_parts::text, '<null>') using errcode = '22023';
  end if;
  select * into v from public.vendors where slug = p_vendor;
  if not found then
    return null;
  end if;
  with ids as (
    select distinct e.cve_id
      from public.affected_entries e
      join public.cve_records c on c.cve_id = e.cve_id and c.in_scope <> 'none'
     where e.vendor_id = v.id and e.container = 'cna' and ops.vendor_part(e.cve_id, p_parts) = p_part)
  select pg_catalog.jsonb_build_object(
    'vendor', pg_catalog.jsonb_build_object('id', v.id, 'slug', v.slug, 'own_filer_org_ids', pg_catalog.to_jsonb(v.own_filer_org_ids)),
    'products', coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                   'id', p.id, 'slug', p.slug, 'retired', p.retired_at is not null) order by p.id)
                            from public.products p where p.vendor_id = v.id), '[]'::jsonb),
    'records', coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                 'cve_id', c.cve_id, 'state', c.state, 'withdrawn_at', ops.publish_iso(c.withdrawn_at),
                                 'title', c.title, 'published_at', ops.publish_iso(c.published_at),
                                 'record_updated_at', ops.publish_iso(c.record_updated_at), 'filed_by', c.filed_by,
                                 'filed_by_org_id', c.filed_by_org_id, 'cvss_version', c.cvss_version,
                                 'cvss_score', c.cvss_score, 'cvss_severity', c.cvss_severity, 'cvss_vector', c.cvss_vector,
                                 'cvss_source', c.cvss_source, 'refs', c.refs, 'raw', ops.publish_metrics(c.raw))
                               order by c.cve_id)
                           from public.cve_records c join ids on ids.cve_id = c.cve_id), '[]'::jsonb),
    'entries', coalesce((select pg_catalog.jsonb_agg(
                                  case when e.container = 'cna' and e.product_id is null
                                       then ops.publish_entry(e) || pg_catalog.jsonb_build_object('rules', '[]'::jsonb)
                                       else ops.publish_entry(e) end
                                  order by e.id)
                           from public.affected_entries e join ids on ids.cve_id = e.cve_id
                          where e.container <> 'cna' or e.vendor_id = v.id), '[]'::jsonb),
    'unmapped', coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('product_raw', u.product_raw, 'cve_id', u.cve_id) order by u.id)
                            from ops.publish_unmapped(v.id) u
                           where ops.vendor_part(u.cve_id, p_parts) = p_part), '[]'::jsonb),
    'log_ids', coalesce((select pg_catalog.jsonb_agg(l.id order by l.id)
                           from public.publish_log l join ids on ids.cve_id = l.cve_id
                          where l.published_at is null), '[]'::jsonb))
    into r;
  return r;
end;
$$;

-- -------------------------------------------------------------------- privileges
revoke all on function
  public.publish_vendor_source(text, integer, integer),
  public.publish_file_set(text, text, text, text, integer, text, integer)
  from public, anon, authenticated;
grant execute on function
  public.publish_vendor_source(text, integer, integer),
  public.publish_file_set(text, text, text, text, integer, text, integer)
  to service_role;
