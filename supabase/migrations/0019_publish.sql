-- U3.5: publish jobs (ARCHITECTURE 3.5, 4.1, 4.2; D-47, D-50, D-53). The worker's publish handlers
-- (supabase/functions/worker/publish.ts) read and write through the service_role RPCs below; every one returns
-- a single jsonb value, so PostgREST's row limit never truncates a vendor's records.
--
-- 1. jobs.kind gains publish_catalog: v1/catalog.<sha>.json is written by a job of its own (one file per job).
-- 2. Publisher state, internal in schema ops (closed to anon, authenticated and service_role):
--    ops.publish_files      the newest uploaded file per (kind, name); the next index names exactly these
--    ops.publish_indexes    every recorded index (seq, at, paths), for collect_old_files; pruned after 30 days
--    ops.safe_version_rows  one product's safe-version rows (ARCHITECTURE 4.2), so one table build per job
-- 3. The RPCs, SECURITY DEFINER with an empty search_path, execute for service_role only.
-- Timestamps leave as ISO 8601 UTC with milliseconds (ops.publish_iso), as ingest's parser writes them.

-- -------------------------------------------------------------------- jobs kind
alter table public.jobs drop constraint jobs_kind_check;
alter table public.jobs add constraint jobs_kind_check check (kind in (
  'renormalize_cve', 'publish_vendor', 'publish_signals', 'publish_catalog', 'publish_index',
  'publish_safe_versions', 'collect_old_files'));

-- -------------------------------------------------------------------- state
create table ops.publish_files (
  kind        text not null,
  name        text not null,
  path        text not null check (path ~ '^v1/(vendors/[a-z0-9-]+|catalog|signals|safe-versions)\.[0-9a-f]{16}\.json$'),
  sha256      text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  bytes       integer not null check (bytes >= 0),
  written_at  timestamptz not null default pg_catalog.now(),
  primary key (kind, name),
  -- The path is the one writeData builds from kind, name and sha256: the CLI refuses an index whose path and sha256
  -- disagree (review r5).
  check ((kind = 'vendor' or name = kind)
         and path = 'v1/' || case when kind = 'vendor' then 'vendors/' || name else kind end
                    || '.' || left(sha256, 16) || '.json')
);

create table ops.publish_indexes (
  seq    bigint primary key,
  at     timestamptz not null,
  paths  text[] not null
);
create index publish_indexes_at on ops.publish_indexes (at);

create table ops.safe_version_rows (
  product_id  bigint primary key references public.products (id),
  rows        jsonb not null check (pg_catalog.jsonb_typeof(rows) = 'array'),
  updated_at  timestamptz not null default pg_catalog.now()
);

alter table ops.publish_files enable row level security;
alter table ops.publish_indexes enable row level security;
alter table ops.safe_version_rows enable row level security;
revoke all on ops.publish_files, ops.publish_indexes, ops.safe_version_rows from public, anon, authenticated, service_role;

-- -------------------------------------------------------------------- helpers (internal)
create function ops.publish_iso(t timestamptz) returns text
language sql stable set search_path = '' as $$
  select pg_catalog.to_char(t at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
$$;

-- Only what the vendor file reads from raw (D-54): the CNA metrics and the CISA-ADP container's metrics.
create function ops.publish_metrics(raw jsonb) returns jsonb
language sql immutable set search_path = '' as $$
  select pg_catalog.jsonb_build_object('containers', pg_catalog.jsonb_build_object(
    'cna', pg_catalog.jsonb_build_object('metrics', coalesce(raw #> '{containers,cna,metrics}', 'null'::jsonb)),
    'adp', coalesce((
      select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
               'providerMetadata', pg_catalog.jsonb_build_object('shortName', a #> '{providerMetadata,shortName}'),
               'metrics', coalesce(a -> 'metrics', 'null'::jsonb)))
        from pg_catalog.jsonb_array_elements(
               case when pg_catalog.jsonb_typeof(raw #> '{containers,adp}') = 'array' then raw #> '{containers,adp}' else '[]'::jsonb end) a
       where a #>> '{providerMetadata,shortName}' = 'CISA-ADP'), '[]'::jsonb)))
$$;

-- Open unmapped_product issues of one vendor: the issue's vendor string is one of the vendor's entries in that
-- record (an issue row names no vendor id), and the record is in scope and not withdrawn (a withdrawn record
-- decides no verdict, so it needs no alias).
create function ops.publish_unmapped(p_vendor_id bigint) returns table (id bigint, product_raw text, cve_id text)
language sql stable set search_path = '' as $$
  select i.id, i.product_raw, i.cve_id
    from public.ingest_issues i
    join public.cve_records c on c.cve_id = i.cve_id and c.in_scope <> 'none' and c.state = 'published'
   where i.kind = 'unmapped_product' and i.resolved_at is null
     and exists (select 1 from public.affected_entries e
                  where e.cve_id = i.cve_id and e.vendor_id = p_vendor_id and e.container = 'cna'
                    and pg_catalog.lower(e.vendor_raw) = pg_catalog.lower(i.vendor_raw))
$$;

create function ops.publish_entry(e public.affected_entries) returns jsonb
language sql immutable set search_path = '' as $$
  select pg_catalog.jsonb_build_object(
    'id', e.id, 'cve_id', e.cve_id, 'container', e.container, 'vendor_raw', e.vendor_raw,
    'product_raw', e.product_raw, 'vendor_id', e.vendor_id, 'product_id', e.product_id,
    'default_status', e.default_status, 'platforms', pg_catalog.to_jsonb(e.platforms), 'rules', e.rules,
    'has_unparsed', e.has_unparsed, 'exact_only', e.exact_only)
$$;

revoke all on function ops.publish_iso(timestamptz), ops.publish_metrics(jsonb), ops.publish_unmapped(bigint),
  ops.publish_entry(public.affected_entries) from public, anon, authenticated, service_role;

-- -------------------------------------------------------------------- sources
-- A vendor's file: every in-scope record with a CNA entry of the vendor (withdrawn records keep their entries,
-- so they stay, D-47), all entries of those records, and the vendor's open unmapped issues. null: no such vendor.
-- products carry a retired flag (the handler queues no safe-versions job for a retired one). log_ids are the
-- unstamped publish_log rows of these records, read in the same statement (one snapshot) as the records, so the
-- handler stamps after the upload only the changes the file holds. vendors.status is not read: every catalog
-- vendor is published, paused included (ARCHITECTURE 4.1; status has no publishing meaning in 1.0, review r2).
create function public.publish_vendor_source(p_vendor text) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare
  v public.vendors;
  r jsonb;
begin
  select * into v from public.vendors where slug = p_vendor;
  if not found then
    return null;
  end if;
  with ids as (
    select distinct e.cve_id
      from public.affected_entries e
      join public.cve_records c on c.cve_id = e.cve_id and c.in_scope <> 'none'
     where e.vendor_id = v.id and e.container = 'cna')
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
    'entries', coalesce((select pg_catalog.jsonb_agg(ops.publish_entry(e) order by e.id)
                           from public.affected_entries e join ids on ids.cve_id = e.cve_id), '[]'::jsonb),
    'unmapped', coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('product_raw', u.product_raw, 'cve_id', u.cve_id) order by u.id)
                            from ops.publish_unmapped(v.id) u), '[]'::jsonb),
    'log_ids', coalesce((select pg_catalog.jsonb_agg(l.id order by l.id)
                           from public.publish_log l join ids on ids.cve_id = l.cve_id
                          where l.published_at is null), '[]'::jsonb))
    into r;
  return r;
end;
$$;

-- KEV, EPSS and SSVC of the CVEs some vendor file holds (D-54): in scope, with a CNA entry of a catalog vendor.
create function public.publish_signals_source() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
           'cve_id', s.cve_id, 'kev_added', s.kev_added, 'kev_due', s.kev_due, 'kev_ransomware', s.kev_ransomware,
           'epss', s.epss, 'epss_percentile', s.epss_percentile, 'epss_date', s.epss_date,
           'ssvc_exploitation', s.ssvc_exploitation, 'ssvc_automatable', s.ssvc_automatable,
           'ssvc_technical_impact', s.ssvc_technical_impact) order by s.cve_id), '[]'::jsonb)
    from public.cve_signals s
    join public.cve_records c on c.cve_id = s.cve_id and c.in_scope <> 'none'
   where exists (select 1 from public.affected_entries e
                  where e.cve_id = s.cve_id and e.container = 'cna' and e.vendor_id is not null)
$$;

-- The catalog file's vendors (ARCHITECTURE 4.1): products not retired, their aliases, and out-of-scope strings.
create function public.publish_catalog_source() returns jsonb
language sql stable security definer set search_path = '' as $$
  select pg_catalog.jsonb_build_object('vendors', coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
    'slug', v.slug, 'name', v.name, 'profile', v.profile,
    'products', coalesce((
      select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
               'slug', p.slug, 'name', p.name, 'kind', p.kind, 'version_pattern', p.version_pattern,
               'platforms', pg_catalog.to_jsonb(p.platforms),
               'aliases', coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                                             'source', a.source, 'vendor', a.vendor_string, 'product', a.product_string) order by a.id)
                                      from public.product_aliases a where a.product_id = p.id), '[]'::jsonb))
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
-- unmapped product strings (D-13), known trains (none until the catalog's lifecycle rows, U3.10) and the data
-- date: the newest change to one of the product's records, else the product row's own. null: no such product.
create function public.publish_safe_versions_source(p_product text) returns jsonb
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
  select pr.id, pr.slug, pr.version_pattern, pr.updated_at, v.id as vendor_id, v.slug as vendor_slug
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
    'as_of', ops.publish_iso(coalesce((select pg_catalog.max(x.last_changed_at) from per_cve x), p.updated_at)))
    into r;
  return r;
end;
$$;

-- -------------------------------------------------------------------- safe-version rows
create function public.publish_safe_versions_save(p_product text, p_rows jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare
  n integer;
begin
  if pg_catalog.jsonb_typeof(p_rows) is distinct from 'array' then
    raise exception 'p_rows must be a json array' using errcode = '22023';
  end if;
  insert into ops.safe_version_rows (product_id, rows)
  select pr.id, p_rows from public.products pr where pr.slug = p_product
  on conflict (product_id) do update set rows = excluded.rows, updated_at = pg_catalog.now();
  get diagnostics n = row_count;
  if n <> 1 then
    raise exception 'product slug % matched % products', p_product, n using errcode = '22023';
  end if;
end;
$$;

-- Every stored row of every product that is not retired.
create function public.publish_safe_versions_rows() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(pg_catalog.jsonb_agg(x.r order by pr.slug, x.ord), '[]'::jsonb)
    from ops.safe_version_rows s
    join public.products pr on pr.id = s.product_id and pr.retired_at is null
    cross join lateral pg_catalog.jsonb_array_elements(s.rows) with ordinality as x (r, ord)
$$;

-- -------------------------------------------------------------------- files and indexes
create function public.publish_files() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
           'kind', f.kind, 'name', f.name, 'path', f.path, 'sha256', f.sha256, 'bytes', f.bytes) order by f.kind, f.name), '[]'::jsonb)
    from ops.publish_files f
$$;

-- Called only after the upload succeeded, so an index never names a file that is not there. A compare-and-set:
-- p_expected_sha256 is the current sha the job read before its source (null: there was none). When another job made
-- a different file current since (two safe-versions jobs for different products overlap, say), the stale file is
-- not made current: 40001, and the job's retry rebuilds from fresh data (review r3). The same bytes count as written.
create function public.publish_file_set(p_kind text, p_name text, p_path text, p_sha256 text, p_bytes integer,
                                        p_expected_sha256 text) returns void
language plpgsql security definer set search_path = '' as $$
declare
  n integer;
begin
  insert into ops.publish_files as f (kind, name, path, sha256, bytes)
  values (p_kind, p_name, p_path, p_sha256, p_bytes)
  on conflict (kind, name) do update
    set path = excluded.path, sha256 = excluded.sha256, bytes = excluded.bytes, written_at = pg_catalog.now()
    where f.sha256 = p_expected_sha256 or f.sha256 = excluded.sha256;
  get diagnostics n = row_count;
  if n <> 1 then
    raise exception 'publish_file_set: % % changed since it was read', p_kind, p_name using errcode = '40001';
  end if;
end;
$$;

-- index.json's seq: a new, higher value on every publish (D-59).
create function public.publish_next_seq() returns bigint
language sql security definer set search_path = '' as $$
  select pg_catalog.nextval('public.publish_seq')
$$;

-- Records an index; drops records older than 30 days (collect_old_files reads 7 days and the live one).
-- Three clocks meet here: p_at is the worker's, the prune uses the database's now(), and collect_old_files compares
-- against Storage's created_at. Minutes of skew do not matter against the 7- and 30-day margins (review r2).
create function public.publish_index_record(p_seq bigint, p_at timestamptz, p_paths text[]) returns void
language plpgsql security definer set search_path = '' as $$
begin
  insert into ops.publish_indexes (seq, at, paths) values (p_seq, p_at, coalesce(p_paths, '{}'));
  delete from ops.publish_indexes where at < pg_catalog.now() - interval '30 days' and seq < p_seq;
end;
$$;

-- live: the index with the highest seq (the last recorded). since: one record whose paths are every path named
-- by an index with at >= p_since (null when there is none); collect_old_files reads only the paths.
create function public.publish_indexes(p_since timestamptz) returns jsonb
language sql stable security definer set search_path = '' as $$
  select pg_catalog.jsonb_build_object(
    'live', (select pg_catalog.jsonb_build_object('seq', i.seq, 'at', ops.publish_iso(i.at), 'paths', pg_catalog.to_jsonb(i.paths))
               from ops.publish_indexes i order by i.seq desc limit 1),
    'since', (select pg_catalog.jsonb_build_object(
                       'seq', pg_catalog.max(i.seq), 'at', ops.publish_iso(pg_catalog.max(i.at)),
                       'paths', coalesce(pg_catalog.jsonb_agg(distinct p.path) filter (where p.path is not null), '[]'::jsonb))
                from ops.publish_indexes i
                left join lateral pg_catalog.unnest(i.paths) as p (path) on true
               where p_since is not null and i.at >= p_since
              having pg_catalog.count(*) > 0))
$$;

-- index.json's status: the last successful cvelist ingest, and the data lag in minutes from the newest
-- successful live run (as 0017 reads it), else the minutes since that ingest.
create function public.publish_ingest_status() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare
  v_ok timestamptz;
  v_lag numeric;
begin
  select last_ok_at into v_ok from public.ingest_state where source = 'cvelist';
  if v_ok is null then
    raise exception 'no successful cvelist ingest yet' using errcode = '55000';
  end if;
  select case when pg_catalog.jsonb_typeof(stats->'lag_seconds') = 'number' then (stats->>'lag_seconds')::numeric end
    into v_lag
    from public.ingest_runs
   where source = 'cvelist' and status = 'ok' and finished_at is not null and stats->>'backfill' is null
   order by finished_at desc, id desc
   limit 1;
  return pg_catalog.jsonb_build_object(
    'last_ingest_at', ops.publish_iso(v_ok),
    'ingest_lag_minutes', pg_catalog.greatest(0, pg_catalog.round(coalesce(v_lag,
                            extract(epoch from pg_catalog.now() - v_ok)) / 60))::integer);
end;
$$;

-- publish_log.published_at for these rows, where not yet stamped (D-11). The ids are the vendor source's
-- log_ids, read in the same snapshot as the records the uploaded file holds, so a change ingested after that
-- read is never stamped by this upload. Returns the rows stamped.
create function public.publish_stamp(p_log_ids bigint[], p_at timestamptz) returns integer
language plpgsql security definer set search_path = '' as $$
declare
  n integer;
begin
  update public.publish_log set published_at = p_at
   where published_at is null and id = any (coalesce(p_log_ids, '{}'));
  get diagnostics n = row_count;
  return n;
end;
$$;

-- Queues a publish job, deduplicated on a pending row with the same key (as ingest queues publish_vendor).
create function public.publish_queue(p_kind text, p_payload jsonb, p_dedup_key text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if p_kind is null or p_kind not in ('publish_vendor', 'publish_signals', 'publish_catalog', 'publish_index',
                                      'publish_safe_versions', 'collect_old_files') then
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

-- -------------------------------------------------------------------- privileges
revoke all on function
  public.publish_vendor_source(text), public.publish_signals_source(), public.publish_catalog_source(),
  public.publish_safe_versions_source(text), public.publish_safe_versions_save(text, jsonb),
  public.publish_safe_versions_rows(), public.publish_files(),
  public.publish_file_set(text, text, text, text, integer, text), public.publish_next_seq(),
  public.publish_index_record(bigint, timestamptz, text[]), public.publish_indexes(timestamptz),
  public.publish_ingest_status(), public.publish_stamp(bigint[], timestamptz), public.publish_queue(text, jsonb, text)
  from public, anon, authenticated;
grant execute on function
  public.publish_vendor_source(text), public.publish_signals_source(), public.publish_catalog_source(),
  public.publish_safe_versions_source(text), public.publish_safe_versions_save(text, jsonb),
  public.publish_safe_versions_rows(), public.publish_files(),
  public.publish_file_set(text, text, text, text, integer, text), public.publish_next_seq(),
  public.publish_index_record(bigint, timestamptz, text[]), public.publish_indexes(timestamptz),
  public.publish_ingest_status(), public.publish_stamp(bigint[], timestamptz), public.publish_queue(text, jsonb, text)
  to service_role;

-- -------------------------------------------------------------------- schedules
-- Registered disabled, as postgres (as 0009 and 0011); U3.7 enables them. They only queue a job (no HTTP, so no
-- Vault secret); the worker runs it. publish-index re-publishes index.json hourly so status.last_ingest_at stays
-- fresh when no data file changed (the CLI calls data older than 24 hours stale); key 'index' as the handlers queue
-- it. collect-old-files runs daily (ARCHITECTURE 3.5).
select cron.schedule('publish-index', '7 * * * *', $c$select public.publish_queue('publish_index', '{}'::jsonb, 'index')$c$);
select cron.alter_job((select jobid from cron.job where jobname = 'publish-index'), active := false);
select cron.schedule('collect-old-files', '37 3 * * *', $c$select public.publish_queue('collect_old_files', '{}'::jsonb, 'collect_old_files')$c$);
select cron.alter_job((select jobid from cron.job where jobname = 'collect-old-files'), active := false);
