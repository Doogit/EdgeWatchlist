-- U6.11 publish CVE text file (`v1/texts.<sha16>.json`; D-47, D-53, D-72; ARCHITECTURE 3.5, 4.1).
-- supabase/tests/publish.sql (T1 to T6) and access.sql (U6.11) are the spec.
--
-- Deploy order: this migration first, then the worker. Existing workers keep working unchanged after 0029 applies;
-- this migration does not directly queue `publish_texts` (ops.publish_bootstrap() gains it for fresh bootstraps).

-- -------------------------------------------------------------------- 1. jobs kind and queue
alter table public.jobs drop constraint jobs_kind_check;
alter table public.jobs add constraint jobs_kind_check check (kind in (
  'renormalize_cve', 'publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog', 'publish_index',
  'publish_safe_versions', 'publish_texts', 'collect_old_files'));

create or replace function public.publish_queue(p_kind text, p_payload jsonb, p_dedup_key text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if p_kind is null or p_kind not in ('publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog',
                                      'publish_index', 'publish_safe_versions', 'publish_texts', 'collect_old_files') then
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

-- -------------------------------------------------------------------- 2. ops.refresh_status()
-- 0028's exact 27-column definition with publish_texts added to both handled-kind lists.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h, alias_reconcile_last_ok_at, held_jobs, oldest_held_at, cvelist_data_lag_seconds,
                                 queue_depth, oldest_pending_at, stuck_running_jobs, kev_not_pulled_in_over_24h,
                                 kev_not_pulled_in_bad_ids, oldest_unpublished_at, index_last_at, unparsed_version_over_24h,
                                 vendor_near_miss_over_24h, invalid_record_over_24h, invalid_signal_over_24h,
                                 record_fetch_failed_over_24h, other_issues_over_24h, database_bytes, wal_bytes)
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
       'publish_safe_versions', 'publish_texts', 'collect_old_files')),
    (select pg_catalog.min(created_at) from public.jobs where status = 'pending' and kind not in (
       'renormalize_cve', 'publish_vendor', 'publish_vendor_part', 'publish_signals', 'publish_catalog', 'publish_index',
       'publish_safe_versions', 'publish_texts', 'collect_old_files')),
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
        and i.cve_id !~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    (select pg_catalog.min(r.last_changed_at)
       from public.publish_log l
       join public.cve_records r on r.cve_id = l.cve_id
      where l.published_at is null
        and l.ingested_at <= r.last_changed_at
        and r.in_scope <> 'none'
        and exists (select 1 from public.affected_entries e
                      join public.vendors v on v.id = e.vendor_id
                     where e.cve_id = l.cve_id and e.container = 'cna'
                       and not exists (select 1 from public.jobs j
                                        where j.kind in ('publish_vendor', 'publish_vendor_part') and j.status = 'pending'
                                          and j.payload->>'vendor' = v.slug
                                          and j.run_after > pg_catalog.now() + interval '24 hours'))),
    (select pg_catalog.max(x.at) from ops.publish_indexes x),
    (select count(*) from public.ingest_issues
      where kind = 'unparsed_version' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select count(*) from public.ingest_issues
      where kind = 'vendor_near_miss' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select count(*) from public.ingest_issues i
      where i.kind = 'invalid_record' and i.resolved_at is null
        and i.first_seen_at < pg_catalog.now() - interval '24 hours'
        and not pg_catalog.starts_with(i.raw_value, 'record names no catalog vendor in its CNA data; not pulled in')),
    (select count(*) from public.ingest_issues
      where kind = 'invalid_signal' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select count(*) from public.ingest_issues i
      where i.kind = 'record_fetch_failed' and i.resolved_at is null
        and i.first_seen_at < pg_catalog.now() - interval '24 hours'
        and not exists (select 1 from public.ingest_issues q
                         where q.cve_id = i.cve_id and q.kind = 'invalid_record' and q.last_seen_at > i.last_seen_at)
        and not exists (select 1 from public.cve_records c
                         where c.cve_id = i.cve_id and c.in_scope <> 'none')),
    (select count(*) from public.ingest_issues
      where kind not in ('unparsed_version', 'unmapped_product', 'vendor_near_miss', 'invalid_record', 'invalid_signal',
                         'record_fetch_failed')
        and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select pg_catalog.sum(pg_catalog.pg_database_size(d.oid))::bigint from pg_catalog.pg_database d),
    (select coalesce(pg_catalog.sum(w.size), 0)::bigint from pg_catalog.pg_ls_waldir() w)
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
    kev_not_pulled_in_bad_ids = excluded.kev_not_pulled_in_bad_ids,
    oldest_unpublished_at = excluded.oldest_unpublished_at,
    index_last_at = excluded.index_last_at,
    unparsed_version_over_24h = excluded.unparsed_version_over_24h,
    vendor_near_miss_over_24h = excluded.vendor_near_miss_over_24h,
    invalid_record_over_24h = excluded.invalid_record_over_24h,
    invalid_signal_over_24h = excluded.invalid_signal_over_24h,
    record_fetch_failed_over_24h = excluded.record_fetch_failed_over_24h,
    other_issues_over_24h = excluded.other_issues_over_24h,
    database_bytes = excluded.database_bytes,
    wal_bytes = excluded.wal_bytes;
$$;
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

-- -------------------------------------------------------------------- 3. ops.publish_files
-- publish_files_kind_name_path (0025) already accepts kind = 'texts', name = 'texts', parts is null, path v1/texts.<sha16>.json.
alter table ops.publish_files drop constraint publish_files_path_form;
alter table ops.publish_files add constraint publish_files_path_form check (
  path ~ '^v1/(vendors/[a-z0-9-]+|vendor-parts/[a-z0-9-]+\.p[1-9][0-9]?|catalog|signals|safe-versions|texts)\.[0-9a-f]{16}\.json$');

-- -------------------------------------------------------------------- 4. texts source
-- Single TOAST detoast per row: strips supportingMedia and extra keys, clips value transfer at cap + 2 (10002 / 4098)
-- so hostile 1 MiB strings never cross PostgREST while TS's > cap check still triggers reliably, and stops at 1001
-- elements (emitting null for malformed items so overflow count is never masked).
create function ops.publish_cna_text_list(arr jsonb, p_cap integer) returns jsonb
language sql immutable set search_path = '' as $$
  select case
    when pg_catalog.jsonb_typeof(arr) is distinct from 'array' then '[]'::jsonb
    else coalesce((
      select pg_catalog.jsonb_agg(
        case
          when pg_catalog.jsonb_typeof(s.x) is distinct from 'object'
            or pg_catalog.jsonb_typeof(s.x -> 'value') is distinct from 'string'
            then 'null'::jsonb
          else pg_catalog.jsonb_build_object(
            'lang', case
              when not (s.x ? 'lang') or pg_catalog.jsonb_typeof(s.x -> 'lang') = 'null' then 'null'::jsonb
              when pg_catalog.jsonb_typeof(s.x -> 'lang') = 'string'
                then pg_catalog.to_jsonb(pg_catalog.left(pg_catalog.btrim(s.x ->> 'lang', E' \t\r\n\f\v\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff'), 64))
              else 'false'::jsonb
            end,
            'value', case
              when pg_catalog.btrim(s.x ->> 'value', E' \t\r\n\f\v\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff') = '' then ''
              when pg_catalog.length(s.x ->> 'value') <= p_cap + 2 then s.x ->> 'value'
              when pg_catalog.btrim(pg_catalog.left(s.x ->> 'value', p_cap + 2), E' \t\r\n\f\v\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff') <> ''
                then pg_catalog.left(s.x ->> 'value', p_cap + 2)
              else pg_catalog.left(s.x ->> 'value', p_cap) || 'xx'
            end)
        end order by s.ord)
      from (select t.elem as x, t.ord
              from pg_catalog.jsonb_array_elements(arr) with ordinality as t(elem, ord)
             limit 1001) s), '[]'::jsonb)
  end
$$;
revoke all on function ops.publish_cna_text_list(jsonb, integer) from public, anon, authenticated, service_role;

create function ops.publish_cna_texts(raw jsonb) returns jsonb
language sql immutable set search_path = '' as $$
  with r as materialized (select raw #> '{containers,cna}' as cna),
       c as (select case when pg_catalog.jsonb_typeof(r.cna) = 'object' then r.cna else '{}'::jsonb end as cna from r)
  select pg_catalog.jsonb_build_object(
    'descriptions', ops.publish_cna_text_list(c.cna -> 'descriptions', 10000),
    'solutions', ops.publish_cna_text_list(c.cna -> 'solutions', 4096),
    'workarounds', ops.publish_cna_text_list(c.cna -> 'workarounds', 4096),
    'configurations', ops.publish_cna_text_list(c.cna -> 'configurations', 4096))
    from c
$$;
revoke all on function ops.publish_cna_texts(jsonb) from public, anon, authenticated, service_role;

create function public.publish_texts_source(p_after text default null, p_limit integer default null) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if p_limit is not null and (p_limit < 1 or p_limit > 5000) then
    raise exception 'publish_texts_source: p_limit must be 1 to 5000, got %', p_limit using errcode = '22023';
  end if;
  return (
    select coalesce(pg_catalog.jsonb_agg(
      pg_catalog.jsonb_build_object('cve_id', q.cve_id, 'cna', ops.publish_cna_texts(q.raw))
      order by q.cve_id), '[]'::jsonb)
      from (select c.cve_id, c.raw
              from public.cve_records c
             where c.in_scope <> 'none'
               and c.state = 'published'
               and (p_after is null or c.cve_id > p_after)
               and exists (select 1 from public.affected_entries e
                            where e.cve_id = c.cve_id and e.container = 'cna' and e.vendor_id is not null)
             order by c.cve_id
             limit p_limit) q
  );
end;
$$;
revoke all on function public.publish_texts_source(text, integer) from public, anon, authenticated;
grant execute on function public.publish_texts_source(text, integer) to service_role;

-- -------------------------------------------------------------------- 5. bootstrap and status refresh
create or replace function ops.publish_bootstrap() returns void
language sql security definer set search_path = '' as $$
  insert into public.jobs (kind, payload, dedup_key)
  select 'publish_vendor', pg_catalog.jsonb_build_object('vendor', v.slug), 'vendor:' || v.slug
    from public.vendors v
   where exists (select 1 from public.products p where p.vendor_id = v.id and p.retired_at is null)
   order by v.slug
  on conflict (dedup_key) where status = 'pending' do nothing;
  insert into public.jobs (kind, payload, dedup_key)
  values ('publish_signals', '{}'::jsonb, 'signals'),
         ('publish_catalog', '{}'::jsonb, 'catalog'),
         ('publish_texts', '{}'::jsonb, 'texts')
  on conflict (dedup_key) where status = 'pending' do nothing;
$$;
revoke all on function ops.publish_bootstrap() from public, anon, authenticated, service_role;

select ops.refresh_status();
