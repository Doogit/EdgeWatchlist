-- U1.6: ingest-kev and ingest-epss database side, and SSVC from the CISA ADP
-- container. supabase/tests/ingest-signals.sql is the spec.
--
-- The Edge Functions call the RPCs over PostgREST as service_role, so they live
-- in public, are SECURITY INVOKER and have EXECUTE for service_role only (rule
-- 4). None of them touches net or cron. Their shapes are in
-- supabase/functions/ingest-kev/handler.ts and ingest-epss/handler.ts.
--
--   ingest_kev_start() / ingest_epss_start() -> jsonb {"run_id", "cursor"}
--     Take ingest_state(source).locked_until (now() + 160 s) unless another run
--     holds it, insert a running ingest_runs row and return the stored cursor.
--     SQL null, and no row, while the lock is held. A stale running run of the
--     same source is marked failed (lease expired), as in 0007.
--   ingest_kev_held(p_cve_ids) -> jsonb [{"cve_id", "in_scope"[, "tried": true][, "flaky_at"]}]
--   ingest_epss_held_ids(p_after, p_limit) -> jsonb ["CVE-...", ...]
--   ingest_kev_apply(...) -> jsonb {"replay", "signals_changed", "cleared", "pulled", "pull_skipped"}
--     One transaction: pulled-in records (as 0007's apply, in_scope 'kev' for a
--     pre-2024 record; never over a held or newer record), KEV fields of every
--     held record listed, KEV fields cleared on held records no longer listed
--     (more than 10 in one call is refused), issues, publish jobs, the cursor
--     and the run's end. A cursor already at p_cursor_to is a replay.
--   ingest_epss_apply(...) -> jsonb {"replay", "changed"}
--   ingest_signals_skip(p_source, p_run_id, p_stats) / ingest_signals_fail(...)
--
-- SSVC (Exploitation, Automatable, Technical Impact) is derived from
-- cve_records.raw by a trigger, so every writer of cve_records (ingest-cves,
-- backfill, the KEV pull-in) gets it without touching their code. The helpers
-- live in schema ops, closed to service_role. 0010 ends with a backfill and the
-- two schedules (disabled until the functions are deployed).

-- A KEV, EPSS or SSVC value that fails validation is logged, not dropped (rule 2).
-- A KEV pull-in whose record fetch failed transiently (5xx after retries, 403,
-- timeout) is 'record_fetch_failed': retried later, not counted as tried.
alter table ingest_issues drop constraint ingest_issues_kind_check;
alter table ingest_issues add constraint ingest_issues_kind_check
  check (kind in ('unparsed_version', 'unmapped_product', 'vendor_near_miss', 'invalid_record', 'invalid_signal',
                  'record_fetch_failed'));

-- ======================================================================= SSVC

-- Recomputes the three SSVC fields of one stored record from its raw JSON.
-- The source is the containers.adp[] entry whose providerMetadata.shortName is
-- exactly 'CISA-ADP', its metrics[] element with other.type = 'ssvc' and the
-- content.options[] objects named Exploitation, Automatable and Technical
-- Impact. Values are stored lower case; a value that is not a string, or not
-- one of the known ones, is stored null and logged (invalid_signal). A missing
-- option, an unknown option name or no CISA block is silent null. The row of
-- cve_signals is created only when a value is non-null or the row exists, and
-- written only when a field differs (so updated_at is not bumped and no job is
-- queued); the insert is an upsert, so a row another writer created first is
-- merged. KEV and EPSS columns are never touched. Returns true if it changed.
create function ops.ssvc_refresh(p_cve_id text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_raw     jsonb;
  v_opts    jsonb;
  v_item    jsonb;
  v_key     text;
  v_val     jsonb;
  v_text    text;
  v_expl    text;
  v_auto    text;
  v_impact  text;
  v_seen_e  boolean := false;
  v_seen_a  boolean := false;
  v_seen_t  boolean := false;
  v_changed boolean := false;
begin
  select r.raw into v_raw from public.cve_records r where r.cve_id = p_cve_id;
  if not found then
    return false;
  end if;

  select m.metric #> '{other,content,options}'
    into v_opts
    from pg_catalog.jsonb_array_elements(
           case when pg_catalog.jsonb_typeof(v_raw #> '{containers,adp}') = 'array' then v_raw #> '{containers,adp}' else '[]'::jsonb end
         ) with ordinality as a (adp, a_ord)
   cross join lateral pg_catalog.jsonb_array_elements(
           case when pg_catalog.jsonb_typeof(a.adp -> 'metrics') = 'array' then a.adp -> 'metrics' else '[]'::jsonb end
         ) with ordinality as m (metric, m_ord)
   where a.adp -> 'providerMetadata' ->> 'shortName' = 'CISA-ADP'
     and m.metric -> 'other' ->> 'type' = 'ssvc'
     and pg_catalog.jsonb_typeof(m.metric #> '{other,content,options}') = 'array'
   order by a.a_ord, m.m_ord
   limit 1;

  if v_opts is not null then
    for v_item in select o from pg_catalog.jsonb_array_elements(v_opts) o loop
      if pg_catalog.jsonb_typeof(v_item) is distinct from 'object' then
        continue;
      end if;
      for v_key, v_val in select k.key, k.value from pg_catalog.jsonb_each(v_item) k loop
        if v_key not in ('Exploitation', 'Automatable', 'Technical Impact') then
          continue;
        end if;
        -- The first occurrence of an option decides.
        if (v_key = 'Exploitation' and v_seen_e) or (v_key = 'Automatable' and v_seen_a) or (v_key = 'Technical Impact' and v_seen_t) then
          continue;
        end if;
        if v_key = 'Exploitation' then v_seen_e := true;
        elsif v_key = 'Automatable' then v_seen_a := true;
        else v_seen_t := true;
        end if;

        v_text := case when pg_catalog.jsonb_typeof(v_val) = 'string' then pg_catalog.lower(v_val #>> '{}') else null end;
        if (v_key = 'Exploitation' and v_text in ('none', 'poc', 'active'))
           or (v_key = 'Automatable' and v_text in ('yes', 'no'))
           or (v_key = 'Technical Impact' and v_text in ('partial', 'total')) then
          if v_key = 'Exploitation' then v_expl := v_text;
          elsif v_key = 'Automatable' then v_auto := v_text;
          else v_impact := v_text;
          end if;
        else
          insert into public.ingest_issues (kind, cve_id, raw_value)
          values ('invalid_signal', p_cve_id,
                  pg_catalog.left(v_key || '=' || case when pg_catalog.jsonb_typeof(v_val) = 'string' then v_val #>> '{}' else v_val::text end, 200))
          on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
          do update set last_seen_at = pg_catalog.now();
        end if;
      end loop;
    end loop;
  end if;

  if v_expl is null and v_auto is null and v_impact is null then
    update public.cve_signals s
       set ssvc_exploitation = null, ssvc_automatable = null, ssvc_technical_impact = null,
           updated_at = pg_catalog.now()
     where s.cve_id = p_cve_id
       and (s.ssvc_exploitation is not null or s.ssvc_automatable is not null or s.ssvc_technical_impact is not null);
    v_changed := found;
  else
    -- Upsert (K5): insert, or merge into a row another writer inserted first
    -- (its columns kept). Two statements, not ON CONFLICT DO UPDATE: the
    -- update's fresh snapshot also sees a row inserted earlier in this
    -- transaction by a later command, which DO UPDATE refuses (21000).
    insert into public.cve_signals (cve_id, ssvc_exploitation, ssvc_automatable, ssvc_technical_impact)
    values (p_cve_id, v_expl, v_auto, v_impact)
    on conflict (cve_id) do nothing;
    v_changed := found;
    if not v_changed then
      update public.cve_signals s
         set ssvc_exploitation = v_expl, ssvc_automatable = v_auto, ssvc_technical_impact = v_impact,
             updated_at = pg_catalog.now()
       where s.cve_id = p_cve_id
         and (s.ssvc_exploitation is distinct from v_expl
              or s.ssvc_automatable is distinct from v_auto
              or s.ssvc_technical_impact is distinct from v_impact);
      v_changed := found;
    end if;
  end if;

  if v_changed then
    insert into public.jobs (kind, payload, dedup_key)
    values ('publish_signals', '{}', 'signals')
    on conflict (dedup_key) where status = 'pending' do nothing;
  end if;
  return v_changed;
end;
$$;

create function ops.cve_records_ssvc_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform ops.ssvc_refresh(new.cve_id);
  return null;
end;
$$;

create trigger cve_records_ssvc
  after insert or update of raw on public.cve_records
  for each row execute function ops.cve_records_ssvc_trg();

-- Backfill and repair: refreshes every stored record; returns the rows changed.
create function ops.ssvc_refresh_all()
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_id text;
  v_n  integer := 0;
begin
  for v_id in select r.cve_id from public.cve_records r order by r.cve_id loop
    if ops.ssvc_refresh(v_id) then
      v_n := v_n + 1;
    end if;
  end loop;
  return v_n;
end;
$$;

revoke all on function ops.ssvc_refresh(text) from public, anon, authenticated, service_role;
revoke all on function ops.cve_records_ssvc_trg() from public, anon, authenticated, service_role;
revoke all on function ops.ssvc_refresh_all() from public, anon, authenticated, service_role;

-- ============================================================ issue reopening
-- c-11 (ingest_kev_apply) resolves open invalid_record and record_fetch_failed
-- issues of a CVE it stores, whichever writer logged them. A sighting of such a
-- resolved issue from any writer (0007's upsert only bumps last_seen_at) must
-- open it again, or a later failure of the stored record is hidden (r6 SF-1).
-- A reopened record_fetch_failed starts its 7 days again; other kinds keep the
-- writers' rule (a new sighting only bumps last_seen_at).
create function ops.ingest_issues_reopen_trg()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.resolved_at := null;
  if new.kind = 'record_fetch_failed' then
    new.first_seen_at := pg_catalog.now();
  end if;
  return new;
end;
$$;

create trigger ingest_issues_reopen
  before update on public.ingest_issues
  for each row
  when (old.resolved_at is not null
        and new.last_seen_at > old.last_seen_at
        and new.kind in ('invalid_record', 'record_fetch_failed'))
  execute function ops.ingest_issues_reopen_trg();

revoke all on function ops.ingest_issues_reopen_trg() from public, anon, authenticated, service_role;

-- ======================================================================= RPCs
-- All run as the caller (service_role). They set timezone = 'UTC'.

create function public.ingest_kev_start()
returns jsonb
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
declare
  v_cursor text;
  v_run    bigint;
begin
  insert into public.ingest_state (source) values ('kev') on conflict (source) do nothing;

  -- Under READ COMMITTED a concurrent start waits on the row, then re-checks
  -- the condition, so only one of them takes the lock.
  update public.ingest_state
     set locked_until = pg_catalog.now() + interval '160 seconds'
   where source = 'kev'
     and (locked_until is null or locked_until <= pg_catalog.now())
  returning ingest_state.cursor into v_cursor;
  if not found then
    return null;
  end if;

  -- The lock is ours, so any run still marked running lost its lease.
  update public.ingest_runs
     set status = 'failed', error = 'lease expired (function killed or timed out)', finished_at = pg_catalog.now()
   where source = 'kev' and status = 'running';

  insert into public.ingest_runs (source, status) values ('kev', 'running')
  returning id into v_run;
  return pg_catalog.jsonb_build_object('run_id', v_run, 'cursor', v_cursor);
end;
$$;

create function public.ingest_epss_start()
returns jsonb
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
declare
  v_cursor text;
  v_run    bigint;
begin
  insert into public.ingest_state (source) values ('epss') on conflict (source) do nothing;

  update public.ingest_state
     set locked_until = pg_catalog.now() + interval '160 seconds'
   where source = 'epss'
     and (locked_until is null or locked_until <= pg_catalog.now())
  returning ingest_state.cursor into v_cursor;
  if not found then
    return null;
  end if;

  update public.ingest_runs
     set status = 'failed', error = 'lease expired (function killed or timed out)', finished_at = pg_catalog.now()
   where source = 'epss' and status = 'running';

  insert into public.ingest_runs (source, status) values ('epss', 'running')
  returning id into v_run;
  return pg_catalog.jsonb_build_object('run_id', v_run, 'cursor', v_cursor);
end;
$$;

-- The stored ones among the given ids, with their in_scope, ordered by id.
create function public.ingest_kev_held(p_cve_ids text[])
returns jsonb
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
begin
  if p_cve_ids is null
     or exists (select 1 from pg_catalog.unnest(p_cve_ids) x where x is null or x !~ '^CVE-[0-9]{4}-[0-9]{4,}$') then
    raise exception 'p_cve_ids must be a list of CVE ids' using errcode = '22023';
  end if;
  -- "tried": the id has an open invalid_record issue seen within the last 7
  -- days (a pull-in that failed: no catalog vendor, 404, withdrawn). The
  -- handler skips such candidates so they cannot take every pull-in slot; after
  -- 7 days without a new sighting they are tried again.
  -- "flaky_at": the last sighting of an open record_fetch_failed issue within
  -- the last 7 days (a transient fetch failure). Not tried: the handler retries
  -- such ids after fresh candidates, oldest flaky_at first. One that has kept
  -- failing for over 7 days (first seen before then, last seen within them)
  -- counts as tried; its issue stays open.
  return coalesce(
    (select pg_catalog.jsonb_agg(
              pg_catalog.jsonb_build_object('cve_id', x.cve_id, 'in_scope', x.in_scope)
              || case when x.tried then '{"tried": true}'::jsonb else '{}'::jsonb end
              || case when x.flaky_at is not null then pg_catalog.jsonb_build_object('flaky_at', x.flaky_at) else '{}'::jsonb end
              order by x.cve_id)
       from (select i.cve_id,
                    r.in_scope,
                    exists (select 1 from public.ingest_issues q
                             where q.cve_id = i.cve_id and q.resolved_at is null
                               and q.last_seen_at > pg_catalog.now() - interval '7 days'
                               and (q.kind = 'invalid_record'
                                    or (q.kind = 'record_fetch_failed'
                                        and q.first_seen_at <= pg_catalog.now() - interval '7 days'))) as tried,
                    (select pg_catalog.max(q.last_seen_at) from public.ingest_issues q
                      where q.kind = 'record_fetch_failed' and q.cve_id = i.cve_id and q.resolved_at is null
                        and q.last_seen_at > pg_catalog.now() - interval '7 days') as flaky_at
               from (select distinct u as cve_id from pg_catalog.unnest(p_cve_ids) u) i
               left join public.cve_records r on r.cve_id = i.cve_id) x
      where x.in_scope is not null or x.tried or x.flaky_at is not null),
    '[]'::jsonb);
end;
$$;

-- Keyset page of the records EPSS is kept for: stored, in_scope <> 'none'.
create function public.ingest_epss_held_ids(p_after text, p_limit integer)
returns jsonb
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
begin
  if p_after is null or (p_after <> '' and p_after !~ '^CVE-[0-9]{4}-[0-9]{4,}$') then
    raise exception 'p_after must be empty or a CVE id' using errcode = '22023';
  end if;
  if p_limit is null or p_limit < 1 or p_limit > 10000 then
    raise exception 'p_limit must be 1 to 10000' using errcode = '22023';
  end if;
  return coalesce(
    (select pg_catalog.jsonb_agg(s.cve_id order by s.cve_id)
       from (select r.cve_id
               from public.cve_records r
              where r.in_scope <> 'none' and r.cve_id > p_after
              order by r.cve_id
              limit p_limit) s),
    '[]'::jsonb);
end;
$$;

create function public.ingest_kev_apply(
  p_run_id bigint, p_cursor_from text, p_cursor_to text,
  p_entries jsonb, p_pulled jsonb, p_issues jsonb, p_stats jsonb, p_keep jsonb)
returns jsonb
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
declare
  v_stored  text;
  v_rec     jsonb;
  v_id      text;
  v_updated timestamptz;
  v_bad     boolean;
  v_vendors bigint[];
  v_pulled  integer := 0;
  v_skipped integer := 0;
  v_n       integer;
  v_changed integer := 0;
  v_cleared integer := 0;
begin
  -- ---------------------------------------------------------- arguments
  if p_cursor_to is null or p_cursor_to = '' then
    raise exception 'cursor_to is required' using errcode = '22023';
  end if;
  if pg_catalog.jsonb_typeof(p_entries) is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_pulled) is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_issues) is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_stats) is distinct from 'object' then
    raise exception 'entries, pulled and issues must be arrays and stats an object' using errcode = '22023';
  end if;
  -- p_keep: ids of KEV rows that were rejected but name a CVE. Their KEV fields
  -- are neither written nor cleared (a rejected row says nothing about whether
  -- the CVE is still listed). "*" means a rejected row could not be tied to a
  -- CVE id: no record's KEV fields are cleared this run.
  if pg_catalog.jsonb_typeof(p_keep) is distinct from 'array'
     or exists (select 1 from pg_catalog.jsonb_array_elements(p_keep) k
                 where pg_catalog.jsonb_typeof(k) is distinct from 'string'
                    or ((k #>> '{}') !~ '^CVE-[0-9]{4}-[0-9]{4,}$' and (k #>> '{}') <> '*')) then
    raise exception 'keep must be an array of CVE ids or "*"' using errcode = '22023';
  end if;

  perform 1 from public.ingest_runs
   where id = p_run_id and source = 'kev' and status = 'running'
     for update;
  if not found then
    raise exception 'run % is not a running kev run', p_run_id using errcode = '22023';
  end if;

  -- Everything is checked before anything is written. cve_id and date_added
  -- are required; due_date and ransomware may be absent ("unknown": a new row
  -- gets null, a stored value is kept), but a present one must be valid (K3).
  for v_rec in select e from pg_catalog.jsonb_array_elements(p_entries) e loop
    v_bad := pg_catalog.jsonb_typeof(v_rec) is distinct from 'object'
      or coalesce(v_rec->>'cve_id', '') !~ '^CVE-[0-9]{4}-[0-9]{4,}$'
      or coalesce(v_rec->>'date_added', '') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
      or (v_rec ? 'due_date' and coalesce(v_rec->>'due_date', '') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
      or (v_rec ? 'ransomware' and pg_catalog.jsonb_typeof(v_rec->'ransomware') is distinct from 'boolean');
    if not v_bad then
      begin
        perform (v_rec->>'date_added')::date, (v_rec->>'due_date')::date;
      exception when others then
        v_bad := true;
      end;
    end if;
    if v_bad then
      raise exception 'invalid KEV entry in batch: %', pg_catalog.left(coalesce(v_rec->>'cve_id', '<none>'), 100)
        using errcode = '22023';
    end if;
  end loop;
  for v_rec in select r from pg_catalog.jsonb_array_elements(p_pulled) r loop
    if pg_catalog.jsonb_typeof(v_rec) is distinct from 'object'
       or coalesce(v_rec->>'cve_id', '') !~ '^CVE-[0-9]{4}-[0-9]{4,}$'
       or coalesce(v_rec->>'state', '') <> 'published'
       or coalesce(v_rec->>'window', '') not in ('since_2024', 'before_2024')
       or pg_catalog.jsonb_typeof(v_rec->'raw') is distinct from 'object'
       or coalesce(v_rec->>'raw_sha256', '') !~ '^[0-9a-f]{64}$'
       or pg_catalog.jsonb_typeof(v_rec->'entries') is distinct from 'array' then
      raise exception 'invalid pulled record in batch: %', pg_catalog.left(coalesce(v_rec->>'cve_id', '<none>'), 100)
        using errcode = '22023';
    end if;
  end loop;

  -- ---------------------------------------------------------- cursor
  select s.cursor into v_stored from public.ingest_state s where s.source = 'kev' for update;
  if v_stored is distinct from p_cursor_from then
    if v_stored is not distinct from p_cursor_to then
      update public.ingest_runs
         set status = 'ok', stats = p_stats || '{"replay": true}'::jsonb, finished_at = pg_catalog.now()
       where id = p_run_id;
      update public.ingest_state
         set locked_until = null, last_ok_at = pg_catalog.now()
       where source = 'kev';
      return pg_catalog.jsonb_build_object('replay', true, 'signals_changed', 0, 'cleared', 0, 'pulled', 0, 'pull_skipped', 0);
    end if;
    raise exception 'stale cursor: stored %, batch from % to %',
      coalesce(v_stored, '<null>'), coalesce(p_cursor_from, '<null>'), p_cursor_to
      using errcode = '40001';
  end if;

  -- ---------------------------------------------------------- clear bound (K2)
  -- Defence in depth beside the handler's older/shrunken feed check: a feed
  -- that keeps its count but swaps rows would otherwise clear many listings.
  -- More than 10 held records losing their KEV fields in one call is refused;
  -- the run fails every hour until a maintainer checks the feed (handler.ts).
  select pg_catalog.count(*) into v_cleared
    from public.cve_signals s
   where s.kev_added is not null
     and not (p_keep @> '["*"]'::jsonb)
     and not exists (select 1 from pg_catalog.jsonb_array_elements(p_entries) x where x->>'cve_id' = s.cve_id)
     and not exists (select 1 from pg_catalog.jsonb_array_elements_text(p_keep) k where k = s.cve_id);
  if v_cleared > 10 then
    raise exception 'KEV batch would clear the KEV fields of % held records (more than 10); refused', v_cleared
      using errcode = '22023';
  end if;

  -- ---------------------------------------------------------- pulled records
  -- As 0007's apply. A new row gets 'kev' for a pre-2024 record; a stored row
  -- 'none' comes back as kev or since_2024. A pull never overwrites a record
  -- ingest-cves owns (in_scope <> 'none') or one whose stored
  -- record_updated_at is newer than the pulled one (a stored null loses; a
  -- pulled null against a stored date does not win). Skipped pulls are counted
  -- in pull_skipped and write nothing else (K4).
  -- The guard is the WHERE of the update, not a check before it: a row that
  -- another writer (ingest-cves, the backfill) inserts while this one runs is
  -- waited for by the insert (do nothing), and the update then re-checks the
  -- committed row (r5-security-data-1). Two statements rather than ON CONFLICT
  -- DO UPDATE ... WHERE, for the reason given at the KEV fields below (21000).
  for v_rec in select r from pg_catalog.jsonb_array_elements(p_pulled) r loop
    v_id := v_rec->>'cve_id';
    v_updated := (v_rec->>'record_updated_at')::timestamptz;

    select coalesce(pg_catalog.array_agg(distinct e.vendor_id), '{}') into v_vendors
      from public.affected_entries e
     where e.cve_id = v_id and e.container = 'cna' and e.vendor_id is not null;

    insert into public.cve_records (
      cve_id, state, withdrawn_at, in_scope, filed_by, filed_by_org_id, title, description,
      published_at, record_updated_at, cvss_version, cvss_score, cvss_severity, cvss_vector,
      cvss_source, refs, raw, raw_sha256)
    values (
      v_id, 'published', null,
      case when v_rec->>'window' = 'before_2024' then 'kev' else 'since_2024' end,
      v_rec->>'filed_by', (v_rec->>'filed_by_org_id')::uuid,
      v_rec->>'title', v_rec->>'description',
      (v_rec->>'published_at')::timestamptz, (v_rec->>'record_updated_at')::timestamptz,
      v_rec->>'cvss_version', (v_rec->>'cvss_score')::numeric, v_rec->>'cvss_severity',
      v_rec->>'cvss_vector', v_rec->>'cvss_source', coalesce(v_rec->'refs', '[]'),
      v_rec->'raw', v_rec->>'raw_sha256')
    on conflict (cve_id) do nothing;
    if not found then
      update public.cve_records r set
        in_scope = case when v_rec->>'window' = 'before_2024' then 'kev' else 'since_2024' end,
        state = 'published', withdrawn_at = null,
        filed_by = v_rec->>'filed_by', filed_by_org_id = (v_rec->>'filed_by_org_id')::uuid,
        title = v_rec->>'title', description = v_rec->>'description',
        published_at = (v_rec->>'published_at')::timestamptz, record_updated_at = v_updated,
        cvss_version = v_rec->>'cvss_version', cvss_score = (v_rec->>'cvss_score')::numeric,
        cvss_severity = v_rec->>'cvss_severity', cvss_vector = v_rec->>'cvss_vector',
        cvss_source = v_rec->>'cvss_source', refs = coalesce(v_rec->'refs', '[]'),
        raw = v_rec->'raw', raw_sha256 = v_rec->>'raw_sha256',
        last_changed_at = pg_catalog.now()
       where r.cve_id = v_id
         and r.in_scope = 'none'
         and (r.record_updated_at is null or (v_updated is not null and r.record_updated_at <= v_updated));
      if not found then
        v_skipped := v_skipped + 1;
        continue;
      end if;
    end if;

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

    select v_vendors || coalesce(pg_catalog.array_agg(distinct (x->>'vendor_id')::bigint), '{}')
      into v_vendors
      from pg_catalog.jsonb_array_elements(v_rec->'entries') x
     where x->>'container' = 'cna' and x->>'vendor_id' is not null;

    -- The record is stored: its open pull-in failures are resolved (c-11).
    update public.ingest_issues
       set resolved_at = pg_catalog.now()
     where cve_id = v_id and kind in ('record_fetch_failed', 'invalid_record') and resolved_at is null;

    v_pulled := v_pulled + 1;
    insert into public.jobs (kind, payload, dedup_key)
    select 'publish_vendor', pg_catalog.jsonb_build_object('vendor', v.slug), 'vendor:' || v.slug
      from public.vendors v
     where v.id = any (v_vendors)
    on conflict (dedup_key) where status = 'pending' do nothing;
  end loop;

  -- ---------------------------------------------------------- KEV fields
  -- Every held record listed gets its KEV fields, upserted (K5: a row another
  -- writer inserted first is merged, its columns kept): insert the missing
  -- rows (on conflict do nothing), then update the rows whose values differ.
  -- Two statements, not ON CONFLICT DO UPDATE: the update's fresh snapshot
  -- also sees a row inserted earlier in this transaction by a later command,
  -- which DO UPDATE refuses (21000). An absent due_date or ransomware is null
  -- in a new row and keeps the stored value (a present one is never null).
  -- The pull-ins above are held by now.
  with e as (
    select distinct on (x->>'cve_id')
           x->>'cve_id' as cve_id, (x->>'date_added')::date as added,
           (x->>'due_date')::date as due, (x->>'ransomware')::boolean as ransom
      from pg_catalog.jsonb_array_elements(p_entries) x
     where exists (select 1 from public.cve_records r where r.cve_id = x->>'cve_id')
     order by x->>'cve_id'
  ), ins as (
    insert into public.cve_signals (cve_id, kev_added, kev_due, kev_ransomware)
    select e.cve_id, e.added, e.due, e.ransom from e
    on conflict (cve_id) do nothing
    returning 1
  )
  select pg_catalog.count(*) from ins into v_changed;

  with e as (
    select distinct on (x->>'cve_id')
           x->>'cve_id' as cve_id, (x->>'date_added')::date as added,
           (x->>'due_date')::date as due, (x->>'ransomware')::boolean as ransom
      from pg_catalog.jsonb_array_elements(p_entries) x
     order by x->>'cve_id'
  )
  update public.cve_signals s
     set kev_added = e.added,
         kev_due = coalesce(e.due, s.kev_due),
         kev_ransomware = coalesce(e.ransom, s.kev_ransomware),
         updated_at = pg_catalog.now()
    from e
   where s.cve_id = e.cve_id
     and (s.kev_added is distinct from e.added
          or s.kev_due is distinct from coalesce(e.due, s.kev_due)
          or s.kev_ransomware is distinct from coalesce(e.ransom, s.kev_ransomware));
  get diagnostics v_n = row_count;
  v_changed := v_changed + v_n;

  -- A held record that left the catalog loses its KEV fields (the row stays),
  -- unless its KEV row was rejected for another reason (p_keep), or p_keep
  -- holds "*" (a rejected row with no usable id: nothing is cleared).
  update public.cve_signals s
     set kev_added = null, kev_due = null, kev_ransomware = null, updated_at = pg_catalog.now()
   where s.kev_added is not null
     and not (p_keep @> '["*"]'::jsonb)
     and not exists (select 1 from pg_catalog.jsonb_array_elements(p_entries) x where x->>'cve_id' = s.cve_id)
     and not exists (select 1 from pg_catalog.jsonb_array_elements_text(p_keep) k where k = s.cve_id);
  get diagnostics v_cleared = row_count;

  if v_changed + v_cleared > 0 then
    insert into public.jobs (kind, payload, dedup_key)
    values ('publish_signals', '{}', 'signals')
    on conflict (dedup_key) where status = 'pending' do nothing;
  end if;

  -- ---------------------------------------------------------- issues
  -- A resolved invalid_record or record_fetch_failed that comes back is reopened
  -- by the ingest_issues_reopen trigger (r5 SF-1, r6 SF-1), for every writer.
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

  -- ---------------------------------------------------------- cursor and run
  update public.ingest_state
     set cursor = p_cursor_to, locked_until = null, last_ok_at = pg_catalog.now()
   where source = 'kev';
  -- The stored stats carry the apply's own counts: pulled is what was stored,
  -- pull_skipped what K4 kept out (r5-security-data-3).
  update public.ingest_runs
     set status = 'ok', stats = p_stats || pg_catalog.jsonb_build_object('pulled', v_pulled, 'pull_skipped', v_skipped),
         finished_at = pg_catalog.now()
   where id = p_run_id;

  return pg_catalog.jsonb_build_object('replay', false, 'signals_changed', v_changed, 'cleared', v_cleared, 'pulled', v_pulled,
                                       'pull_skipped', v_skipped);
end;
$$;

create function public.ingest_epss_apply(
  p_run_id bigint, p_cursor_from text, p_cursor_to text,
  p_scores jsonb, p_issues jsonb, p_stats jsonb)
returns jsonb
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
declare
  v_stored  text;
  v_rec     jsonb;
  v_bad     boolean;
  v_changed integer := 0;
  v_n       integer;
begin
  -- ---------------------------------------------------------- arguments
  if p_cursor_to is null or p_cursor_to = '' then
    raise exception 'cursor_to is required' using errcode = '22023';
  end if;
  if pg_catalog.jsonb_typeof(p_scores) is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_issues) is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_stats) is distinct from 'object' then
    raise exception 'scores and issues must be arrays and stats an object' using errcode = '22023';
  end if;

  perform 1 from public.ingest_runs
   where id = p_run_id and source = 'epss' and status = 'running'
     for update;
  if not found then
    raise exception 'run % is not a running epss run', p_run_id using errcode = '22023';
  end if;

  for v_rec in select s from pg_catalog.jsonb_array_elements(p_scores) s loop
    v_bad := pg_catalog.jsonb_typeof(v_rec) is distinct from 'object'
      or coalesce(v_rec->>'cve_id', '') !~ '^CVE-[0-9]{4}-[0-9]{4,}$'
      or pg_catalog.jsonb_typeof(v_rec->'epss') is distinct from 'number'
      or pg_catalog.jsonb_typeof(v_rec->'percentile') is distinct from 'number'
      or coalesce(v_rec->>'date', '') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$';
    if not v_bad then
      v_bad := (v_rec->>'epss')::numeric < 0 or (v_rec->>'epss')::numeric > 1
            or (v_rec->>'percentile')::numeric < 0 or (v_rec->>'percentile')::numeric > 1;
    end if;
    if not v_bad then
      begin
        perform (v_rec->>'date')::date;
      exception when others then
        v_bad := true;
      end;
    end if;
    if v_bad then
      raise exception 'invalid EPSS score in batch: %', pg_catalog.left(coalesce(v_rec->>'cve_id', '<none>'), 100)
        using errcode = '22023';
    end if;
  end loop;

  -- ---------------------------------------------------------- cursor
  select s.cursor into v_stored from public.ingest_state s where s.source = 'epss' for update;
  if v_stored is distinct from p_cursor_from then
    if v_stored is not distinct from p_cursor_to then
      update public.ingest_runs
         set status = 'ok', stats = p_stats || '{"replay": true}'::jsonb, finished_at = pg_catalog.now()
       where id = p_run_id;
      update public.ingest_state
         set locked_until = null, last_ok_at = pg_catalog.now()
       where source = 'epss';
      return pg_catalog.jsonb_build_object('replay', true, 'changed', 0);
    end if;
    raise exception 'stale cursor: stored %, batch from % to %',
      coalesce(v_stored, '<null>'), coalesce(p_cursor_from, '<null>'), p_cursor_to
      using errcode = '40001';
  end if;

  -- ---------------------------------------------------------- scores
  -- Only held records with in_scope <> 'none'; upserted as in ingest_kev_apply
  -- (K5: insert the missing rows, on conflict do nothing, then update the rows
  -- that differ, so a row another writer inserted first is merged and its
  -- columns kept). A stored score is replaced only by one whose date is not
  -- older (sd-7). KEV and SSVC columns are never touched.
  with s as (
    select distinct on (x->>'cve_id')
           x->>'cve_id' as cve_id, (x->>'epss')::numeric(6, 5) as epss,
           (x->>'percentile')::numeric(6, 5) as pct, (x->>'date')::date as d
      from pg_catalog.jsonb_array_elements(p_scores) x
      join public.cve_records r on r.cve_id = x->>'cve_id' and r.in_scope <> 'none'
     order by x->>'cve_id'
  ), ins as (
    insert into public.cve_signals (cve_id, epss, epss_percentile, epss_date)
    select s.cve_id, s.epss, s.pct, s.d from s
    on conflict (cve_id) do nothing
    returning 1
  )
  select pg_catalog.count(*) from ins into v_changed;

  with s as (
    select distinct on (x->>'cve_id')
           x->>'cve_id' as cve_id, (x->>'epss')::numeric(6, 5) as epss,
           (x->>'percentile')::numeric(6, 5) as pct, (x->>'date')::date as d
      from pg_catalog.jsonb_array_elements(p_scores) x
     order by x->>'cve_id'
  )
  update public.cve_signals c
     set epss = s.epss, epss_percentile = s.pct, epss_date = s.d, updated_at = pg_catalog.now()
    from s
   where c.cve_id = s.cve_id
     and (c.epss_date is null or s.d >= c.epss_date)
     and (c.epss is distinct from s.epss or c.epss_percentile is distinct from s.pct or c.epss_date is distinct from s.d)
     and exists (select 1 from public.cve_records r where r.cve_id = s.cve_id and r.in_scope <> 'none');
  get diagnostics v_n = row_count;
  v_changed := v_changed + v_n;

  if v_changed > 0 then
    insert into public.jobs (kind, payload, dedup_key)
    values ('publish_signals', '{}', 'signals')
    on conflict (dedup_key) where status = 'pending' do nothing;
  end if;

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

  -- ---------------------------------------------------------- cursor and run
  update public.ingest_state
     set cursor = p_cursor_to, locked_until = null, last_ok_at = pg_catalog.now()
   where source = 'epss';
  update public.ingest_runs
     set status = 'ok', stats = p_stats, finished_at = pg_catalog.now()
   where id = p_run_id;

  return pg_catalog.jsonb_build_object('replay', false, 'changed', v_changed);
end;
$$;

-- Closes a run that had nothing to do: ok, stats kept, lock cleared, cursor left alone.
create function public.ingest_signals_skip(p_source text, p_run_id bigint, p_stats jsonb)
returns void
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
begin
  if p_source is null or p_source not in ('kev', 'epss') then
    raise exception 'source must be kev or epss' using errcode = '22023';
  end if;
  update public.ingest_runs
     set status = 'ok', stats = coalesce(p_stats, '{}'), finished_at = pg_catalog.now()
   where id = p_run_id and source = p_source and status = 'running';
  if found then
    update public.ingest_state set locked_until = null, last_ok_at = pg_catalog.now() where source = p_source;
  end if;
end;
$$;

create function public.ingest_signals_fail(p_source text, p_run_id bigint, p_error text, p_stats jsonb)
returns void
language plpgsql
set search_path = ''
set timezone = 'UTC'
as $$
begin
  if p_source is null or p_source not in ('kev', 'epss') then
    raise exception 'source must be kev or epss' using errcode = '22023';
  end if;
  update public.ingest_runs
     set status = 'failed',
         error = pg_catalog.left(coalesce(p_error, ''), 4000),
         stats = coalesce(p_stats, '{}'),
         finished_at = pg_catalog.now()
   where id = p_run_id and source = p_source and status = 'running';
  -- Only the run that is still running clears the lock; the cursor and
  -- last_ok_at are left alone.
  if found then
    update public.ingest_state set locked_until = null where source = p_source;
  end if;
end;
$$;

revoke all on function public.ingest_kev_start() from public, anon, authenticated;
revoke all on function public.ingest_kev_held(text[]) from public, anon, authenticated;
revoke all on function public.ingest_kev_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb) from public, anon, authenticated;
revoke all on function public.ingest_epss_start() from public, anon, authenticated;
revoke all on function public.ingest_epss_held_ids(text, integer) from public, anon, authenticated;
revoke all on function public.ingest_epss_apply(bigint, text, text, jsonb, jsonb, jsonb) from public, anon, authenticated;
revoke all on function public.ingest_signals_skip(text, bigint, jsonb) from public, anon, authenticated;
revoke all on function public.ingest_signals_fail(text, bigint, text, jsonb) from public, anon, authenticated;
grant execute on function public.ingest_kev_start() to service_role;
grant execute on function public.ingest_kev_held(text[]) to service_role;
grant execute on function public.ingest_kev_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb, jsonb) to service_role;
grant execute on function public.ingest_epss_start() to service_role;
grant execute on function public.ingest_epss_held_ids(text, integer) to service_role;
grant execute on function public.ingest_epss_apply(bigint, text, text, jsonb, jsonb, jsonb) to service_role;
grant execute on function public.ingest_signals_skip(text, bigint, jsonb) to service_role;
grant execute on function public.ingest_signals_fail(text, bigint, text, jsonb) to service_role;

-- ================================================================== schedules
-- Disabled until the functions are deployed (0004: cron.job holds only
-- `select ops.call_function('<name>')`).
--  ingest-kev: hourly at minute 7 UTC, off the */15 minutes of ingest-cves
--    (D-11: KEV on the same schedule as cvelistV5). Every run applies the whole
--    feed; an unchanged feed writes nothing.
--  ingest-epss: hourly 14:00-17:00 UTC. FIRST's dated file is posted about
--    13:30 UTC (Last-Modified of the 2026-12-01..03 files, primary-source check
--    2026-12-04). A finished day costs one request and ends as a skip; a pass
--    that does not fit one run resumes from its cursor on the next hour.
select ops.register_schedule('ingest-kev', '7 * * * *', 'ingest-kev');
select ops.register_schedule('ingest-epss', '0 14-17 * * *', 'ingest-epss');

-- Backfill: SSVC for the records already stored.
select ops.ssvc_refresh_all();
