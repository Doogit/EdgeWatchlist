-- U1.4: ingest-cves database side. supabase/tests/ingest-cves.sql is the spec.
--
-- The Edge Function calls these over PostgREST RPC as service_role, so they
-- live in public with EXECUTE for service_role only (rule 4). None of them may
-- touch net or cron (access.sql checks exposed functions for that).
--
--   ingest_cvelist_start() -> jsonb
--     Takes ingest_state('cvelist').locked_until (now() + 160 s) unless another
--     run holds it, inserts an ingest_runs row (source cvelist, running) and
--     returns {"run_id": <id>, "cursor": <ingest_state.cursor or null>}.
--     Returns SQL null, and inserts nothing, while the lock is held. Taking the
--     lock first marks any cvelist run still 'running' as failed: its lease
--     expired, so the function was killed or timed out (R6).
--
--   ingest_cvelist_apply(p_run_id, p_cursor_from, p_cursor_to, p_records,
--                        p_issues, p_changes, p_stats, p_descoped) -> jsonb
--     One call, one transaction (review C9): record upserts, affected_entries
--     replacement, descopes, publish_vendor jobs, ingest_issues, publish_log,
--     the cursor move and the run's end (ok, stats, finished_at; lock cleared,
--     last_ok_at). p_descoped lists the batch's out-of-scope records as
--     {cve_id, date_updated, raw_sha256}: a stored one loses its
--     affected_entries, gets in_scope 'none' and queues its previous CNA
--     vendors' publish jobs; one not stored changes nothing (R4).
--     Refuses (40001) when ingest_state.cursor is neither p_cursor_from nor
--     p_cursor_to; a cursor already at p_cursor_to is a replay and must leave
--     every table as it was. Shapes: supabase/functions/ingest-cves/parse.ts
--     (RecordRow, IssueRow, Change) and handler.ts (RunStats).
--
--   ingest_cvelist_fail(p_run_id, p_error, p_stats) -> void
--     Marks the run failed with p_error (clipped to 4000 chars) and p_stats,
--     clears the lock, and leaves the cursor and last_ok_at alone (0005).
--
-- The schedule is registered at the end, disabled; it is enabled after deploy.

-- A fetched record that fails validation is logged, not dropped (rule 2, rule 5).
alter table ingest_issues drop constraint ingest_issues_kind_check;
alter table ingest_issues add constraint ingest_issues_kind_check
  check (kind in ('unparsed_version', 'unmapped_product', 'vendor_near_miss', 'invalid_record'));

-- A stored CVE whose newer version names no catalog vendor any more is kept
-- (D-47: never deleted) but marked 'none', with no affected_entries (R4).
alter table cve_records drop constraint cve_records_in_scope_check;
alter table cve_records add constraint cve_records_in_scope_check
  check (in_scope in ('since_2024', 'kev', 'none'));

-- All three run as the caller (service_role). They set timezone = 'UTC', so a
-- timestamp text without a zone is read as UTC whatever the session says.

create function public.ingest_cvelist_start()
returns jsonb
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
declare
  v_cursor text;
  v_run    bigint;
begin
  insert into public.ingest_state (source) values ('cvelist') on conflict (source) do nothing;

  -- Under READ COMMITTED a concurrent start waits on the row, then re-checks
  -- the condition, so only one of them takes the lock.
  update public.ingest_state
     set locked_until = pg_catalog.now() + interval '160 seconds'
   where source = 'cvelist'
     and (locked_until is null or locked_until <= pg_catalog.now())
  returning ingest_state.cursor into v_cursor;
  if not found then
    return null;
  end if;

  -- The lock is ours, so any run still marked running lost its lease.
  update public.ingest_runs
     set status = 'failed', error = 'lease expired (function killed or timed out)', finished_at = pg_catalog.now()
   where source = 'cvelist' and status = 'running';

  insert into public.ingest_runs (source, status) values ('cvelist', 'running')
  returning id into v_run;
  return pg_catalog.jsonb_build_object('run_id', v_run, 'cursor', v_cursor);
end;
$$;

create function public.ingest_cvelist_apply(
  p_run_id bigint, p_cursor_from text, p_cursor_to text,
  p_records jsonb, p_issues jsonb, p_changes jsonb, p_stats jsonb,
  p_descoped jsonb default '[]')
returns jsonb
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
declare
  v_stored   text;
  v_rec      jsonb;
  v_id       text;
  v_exists   boolean;
  v_same     boolean;
  v_vendors  bigint[];
  v_written  integer := 0;
  v_skipped  integer := 0;
begin
  -- ---------------------------------------------------------- arguments
  if p_cursor_to is null or p_cursor_to = '' then
    raise exception 'cursor_to is required' using errcode = '22023';
  end if;
  if pg_catalog.jsonb_typeof(p_records) is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_issues) is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_changes) is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_stats) is distinct from 'object'
     or pg_catalog.jsonb_typeof(p_descoped) is distinct from 'array' then
    raise exception 'records, issues, changes and descoped must be arrays and stats an object' using errcode = '22023';
  end if;

  perform 1 from public.ingest_runs
   where id = p_run_id and source = 'cvelist' and status = 'running'
     for update;
  if not found then
    raise exception 'run % is not a running cvelist run', p_run_id using errcode = '22023';
  end if;

  -- Every record is checked before anything is written.
  for v_rec in select r from pg_catalog.jsonb_array_elements(p_records) r loop
    if pg_catalog.jsonb_typeof(v_rec) is distinct from 'object'
       or coalesce(v_rec->>'cve_id', '') !~ '^CVE-[0-9]{4}-[0-9]{4,}$'
       or coalesce(v_rec->>'state', '') not in ('published', 'withdrawn')
       or coalesce(v_rec->>'window', '') not in ('since_2024', 'before_2024')
       or (v_rec->>'state' = 'withdrawn' and v_rec->>'withdrawn_at' is null)
       or pg_catalog.jsonb_typeof(v_rec->'raw') is distinct from 'object'
       or coalesce(v_rec->>'raw_sha256', '') !~ '^[0-9a-f]{64}$'
       or pg_catalog.jsonb_typeof(v_rec->'entries') is distinct from 'array' then
      raise exception 'invalid record in batch: %', pg_catalog.left(coalesce(v_rec->>'cve_id', '<none>'), 100)
        using errcode = '22023';
    end if;
  end loop;
  for v_rec in select r from pg_catalog.jsonb_array_elements(p_descoped) r loop
    if pg_catalog.jsonb_typeof(v_rec) is distinct from 'object'
       or coalesce(v_rec->>'cve_id', '') !~ '^CVE-[0-9]{4}-[0-9]{4,}$'
       or coalesce(v_rec->>'raw_sha256', '') !~ '^[0-9a-f]{64}$'
       or pg_catalog.jsonb_typeof(v_rec->'date_updated') is distinct from 'string' then
      raise exception 'invalid descoped item in batch: %', pg_catalog.left(coalesce(v_rec->>'cve_id', '<none>'), 100)
        using errcode = '22023';
    end if;
  end loop;

  -- ---------------------------------------------------------- cursor
  -- The stored cursor must be where this batch starts; one already at its end
  -- means the batch was applied before (a replay), which changes nothing.
  select s.cursor into v_stored from public.ingest_state s where s.source = 'cvelist' for update;
  if v_stored is distinct from p_cursor_from then
    if v_stored is not distinct from p_cursor_to then
      update public.ingest_runs
         set status = 'ok', stats = p_stats || '{"replay": true}'::jsonb, finished_at = pg_catalog.now()
       where id = p_run_id;
      update public.ingest_state
         set locked_until = null, last_ok_at = pg_catalog.now()
       where source = 'cvelist';
      return pg_catalog.jsonb_build_object('replay', true, 'written', 0, 'skipped', 0);
    end if;
    raise exception 'stale cursor: stored %, batch from % to %',
      coalesce(v_stored, '<null>'), coalesce(p_cursor_from, '<null>'), p_cursor_to
      using errcode = '40001';
  end if;

  -- ---------------------------------------------------------- records
  for v_rec in select r from pg_catalog.jsonb_array_elements(p_records) r loop
    v_id := v_rec->>'cve_id';
    perform 1 from public.cve_records r where r.cve_id = v_id for update;
    v_exists := found;

    -- Vendors the record named before this change (CNA entries only).
    select coalesce(pg_catalog.array_agg(distinct e.vendor_id), '{}') into v_vendors
      from public.affected_entries e
     where e.cve_id = v_id and e.container = 'cna' and e.vendor_id is not null;

    if v_rec->>'state' = 'withdrawn' then
      -- A withdrawn record that was never stored is not ours (S7). A stored one
      -- is kept, with its entries, and marked withdrawn (D-47: never deleted).
      if not v_exists then
        v_skipped := v_skipped + 1;
        continue;
      end if;
      update public.cve_records
         set state = 'withdrawn',
             withdrawn_at = (v_rec->>'withdrawn_at')::timestamptz,
             record_updated_at = (v_rec->>'record_updated_at')::timestamptz,
             raw = v_rec->'raw',
             raw_sha256 = v_rec->>'raw_sha256',
             last_changed_at = pg_catalog.now()
       where cve_id = v_id
         and (state <> 'withdrawn' or raw_sha256 <> v_rec->>'raw_sha256');
      if not found then
        continue; -- already withdrawn with this content
      end if;
    else
      -- Before the coverage window: only a record already stored (as kev) is kept.
      if v_rec->>'window' = 'before_2024' and not v_exists then
        v_skipped := v_skipped + 1;
        continue;
      end if;

      -- Unchanged record and entries: leave every row (and its id) alone.
      select exists (
               select 1 from public.cve_records r
                where r.cve_id = v_id and r.state = 'published' and r.raw_sha256 = v_rec->>'raw_sha256')
         and (select coalesce(pg_catalog.string_agg(
                       e.container || ':' || e.entry_sha256 || ':' || e.normalizer_version, ','
                       order by e.container, e.entry_sha256, e.normalizer_version), '')
                from public.affected_entries e where e.cve_id = v_id)
           = (select coalesce(pg_catalog.string_agg(
                       (x->>'container') || ':' || (x->>'entry_sha256') || ':' || (x->>'normalizer_version'), ','
                       order by x->>'container', x->>'entry_sha256', x->>'normalizer_version'), '')
                from pg_catalog.jsonb_array_elements(v_rec->'entries') x)
        into v_same;
      if v_same then
        continue;
      end if;

      insert into public.cve_records (
        cve_id, state, withdrawn_at, in_scope, filed_by, filed_by_org_id, title, description,
        published_at, record_updated_at, cvss_version, cvss_score, cvss_severity, cvss_vector,
        cvss_source, refs, raw, raw_sha256)
      values (
        v_id, 'published', null, 'since_2024', v_rec->>'filed_by', (v_rec->>'filed_by_org_id')::uuid,
        v_rec->>'title', v_rec->>'description',
        (v_rec->>'published_at')::timestamptz, (v_rec->>'record_updated_at')::timestamptz,
        v_rec->>'cvss_version', (v_rec->>'cvss_score')::numeric, v_rec->>'cvss_severity',
        v_rec->>'cvss_vector', v_rec->>'cvss_source', coalesce(v_rec->'refs', '[]'),
        v_rec->'raw', v_rec->>'raw_sha256')
      on conflict (cve_id) do update set
        -- in_scope is kept: a kev-window record stays kev (S8). A descoped
        -- record ('none') that matches the catalog again returns to its window:
        -- one from before 2024 was only ever stored as kev (see above), so it
        -- returns as kev.
        in_scope = case when cve_records.in_scope <> 'none' then cve_records.in_scope
                        when v_rec->>'window' = 'before_2024' then 'kev'
                        else 'since_2024' end,
        state = 'published', withdrawn_at = null,
        filed_by = excluded.filed_by, filed_by_org_id = excluded.filed_by_org_id,
        title = excluded.title, description = excluded.description,
        published_at = excluded.published_at, record_updated_at = excluded.record_updated_at,
        cvss_version = excluded.cvss_version, cvss_score = excluded.cvss_score,
        cvss_severity = excluded.cvss_severity, cvss_vector = excluded.cvss_vector,
        cvss_source = excluded.cvss_source, refs = excluded.refs,
        raw = excluded.raw, raw_sha256 = excluded.raw_sha256,
        last_changed_at = pg_catalog.now();

      delete from public.affected_entries where cve_id = v_id;
      insert into public.affected_entries (
        cve_id, container, vendor_raw, product_raw, vendor_id, product_id, default_status,
        platforms, rules, has_unparsed, exact_only, normalizer_version, entry_sha256)
      select v_id, x->>'container', coalesce(x->>'vendor_raw', ''), coalesce(x->>'product_raw', ''),
             (x->>'vendor_id')::bigint, (x->>'product_id')::bigint, x->>'default_status',
             coalesce((select pg_catalog.array_agg(p) from pg_catalog.jsonb_array_elements_text(
                         case when pg_catalog.jsonb_typeof(x->'platforms') = 'array' then x->'platforms' else '[]' end) p),
                      '{}'),
             x->'rules', (x->>'has_unparsed')::boolean, (x->>'exact_only')::boolean,
             x->>'normalizer_version', x->>'entry_sha256'
        from pg_catalog.jsonb_array_elements(v_rec->'entries') x;

      -- Vendors the record names after the change (CNA entries only; ADP never decides).
      select v_vendors || coalesce(pg_catalog.array_agg(distinct (x->>'vendor_id')::bigint), '{}')
        into v_vendors
        from pg_catalog.jsonb_array_elements(v_rec->'entries') x
       where x->>'container' = 'cna' and x->>'vendor_id' is not null;
    end if;

    v_written := v_written + 1;
    insert into public.jobs (kind, payload, dedup_key)
    select 'publish_vendor', pg_catalog.jsonb_build_object('vendor', v.slug), 'vendor:' || v.slug
      from public.vendors v
     where v.id = any (v_vendors)
    on conflict (dedup_key) where status = 'pending' do nothing;
  end loop;

  -- ---------------------------------------------------------- descoped
  -- Out-of-scope records of the batch. Only a stored one that is not already
  -- marked 'none' changes: its entries go, it is marked, and the vendors it
  -- named before get the same publish job as any change (R4). The stored raw
  -- stays the last in-scope version; raw_sha256 and record_updated_at are
  -- those of the version that took it out of scope (so raw_sha256 is not the
  -- hash of raw for a 'none' row). Later out-of-scope versions change nothing.
  for v_rec in select r from pg_catalog.jsonb_array_elements(p_descoped) r loop
    v_id := v_rec->>'cve_id';
    perform 1 from public.cve_records r where r.cve_id = v_id and r.in_scope <> 'none' for update;
    if not found then
      continue;
    end if;

    select coalesce(pg_catalog.array_agg(distinct e.vendor_id), '{}') into v_vendors
      from public.affected_entries e
     where e.cve_id = v_id and e.container = 'cna' and e.vendor_id is not null;

    delete from public.affected_entries where cve_id = v_id;
    update public.cve_records
       set in_scope = 'none', state = 'published', withdrawn_at = null,
           record_updated_at = (v_rec->>'date_updated')::timestamptz,
           raw_sha256 = v_rec->>'raw_sha256',
           last_changed_at = pg_catalog.now()
     where cve_id = v_id;

    v_written := v_written + 1;
    insert into public.jobs (kind, payload, dedup_key)
    select 'publish_vendor', pg_catalog.jsonb_build_object('vendor', v.slug), 'vendor:' || v.slug
      from public.vendors v
     where v.id = any (v_vendors)
    on conflict (dedup_key) where status = 'pending' do nothing;
  end loop;

  -- ---------------------------------------------------------- issues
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

  -- ---------------------------------------------------------- publish_log
  -- One row per (cve_id, upstream_at) change of a stored record (0005).
  insert into public.publish_log (cve_id, upstream_at, ingested_at)
  select c.cve_id, c.upstream_at::timestamptz, pg_catalog.now()
    from pg_catalog.jsonb_to_recordset(p_changes) as c (cve_id text, upstream_at text)
   where exists (select 1 from public.cve_records r where r.cve_id = c.cve_id)
  on conflict (cve_id, upstream_at) do nothing;

  -- ---------------------------------------------------------- cursor and run
  update public.ingest_state
     set cursor = p_cursor_to, locked_until = null, last_ok_at = pg_catalog.now()
   where source = 'cvelist';
  if not found then
    insert into public.ingest_state (source, cursor, last_ok_at)
    values ('cvelist', p_cursor_to, pg_catalog.now());
  end if;
  update public.ingest_runs
     set status = 'ok', stats = p_stats, finished_at = pg_catalog.now()
   where id = p_run_id;

  return pg_catalog.jsonb_build_object('replay', false, 'written', v_written, 'skipped', v_skipped);
end;
$$;

create function public.ingest_cvelist_fail(p_run_id bigint, p_error text, p_stats jsonb)
returns void
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
begin
  update public.ingest_runs
     set status = 'failed',
         error = pg_catalog.left(coalesce(p_error, ''), 4000),
         stats = coalesce(p_stats, '{}'),
         finished_at = pg_catalog.now()
   where id = p_run_id and source = 'cvelist' and status = 'running';
  -- Only the run that is still running clears the lock; the cursor and
  -- last_ok_at are left alone.
  if found then
    update public.ingest_state set locked_until = null where source = 'cvelist';
  end if;
end;
$$;

revoke all on function public.ingest_cvelist_start() from public, anon, authenticated;
revoke all on function public.ingest_cvelist_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb) from public, anon, authenticated;
revoke all on function public.ingest_cvelist_fail(bigint, text, jsonb) from public, anon, authenticated;
grant execute on function public.ingest_cvelist_start() to service_role;
grant execute on function public.ingest_cvelist_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb) to service_role;
grant execute on function public.ingest_cvelist_fail(bigint, text, jsonb) to service_role;

-- Every 15 minutes, disabled until the function is deployed (0004: cron.job
-- holds only `select ops.call_function('ingest-cves')`).
select ops.register_schedule('ingest-cves', '*/15 * * * *', 'ingest-cves');
