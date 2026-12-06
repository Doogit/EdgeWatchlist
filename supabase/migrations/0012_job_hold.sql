-- U2.12: job hold, claim_jobs p_kinds, renormalize_cve. supabase/tests/job-hold.sql
-- and job-hold-concurrency.sh are the spec.
--
--   claim_jobs(p_batch, p_lease, p_kinds text[])
--     Replaces 0001's two-argument form. p_kinds is required, with no default:
--     a caller that does not name its kinds (an older worker bundle, or a
--     rollback to one) gets "function not found" and claims nothing, instead
--     of claiming and failing held jobs it has no handler for (review r1). A
--     null p_kinds raises 22023. It claims only those kinds (an empty array
--     claims nothing). A job of another
--     kind is "held": never claimed, failed or purged, and it does not shrink a
--     batch. The worker passes the kinds it has handlers for, so publish jobs
--     wait (one pending row per dedup key) until U3.5 adds their handlers.
--     Every 0001 rule stays: an expired lease on the last attempt fails (only
--     for the kinds asked for), a pending job waits while its dedup key runs,
--     order by run_after, FOR UPDATE SKIP LOCKED.
--
--   queue_renormalize(p_version, p_limit) -> integer
--     The worker calls it each run with its NORMALIZER_VERSION. Queues one
--     renormalize_cve job (key renormalize_cve:<cve_id>, payload {cve_id,
--     normalizer_version}) per published CVE with an entry whose version is an
--     integer string below p_version or not an integer string, at most p_limit,
--     in cve_id order. Never for entries newer than p_version (a rolled-back
--     worker queues nothing for them). Skips a CVE that has a pending or running
--     renormalize_cve job, or a failed one for this version (the ops check
--     already alerts on it; requeueing it would churn) unless that job failed
--     only because a worker of another version refused it, and a CVE whose record
--     another transaction holds (FOR NO KEY UPDATE SKIP LOCKED: ingest is
--     rewriting it). Withdrawn records keep their old entries (D-47) and their
--     stored raw has no affected list, so they are not queued. Returns how many
--     it queued; the next call resumes, as queued CVEs are skipped.
--
--   renormalize_cve_apply(p_job_id, p_attempts, p_cve_id, p_version,
--                         p_raw_sha256, p_entries, p_issues) -> integer
--     Replaces the CVE's affected_entries with p_entries (EntryRow objects from
--     ingest-cves/parse.ts) and upserts p_issues, as ingest_cvelist_apply does;
--     the 0011 triggers resolve aliases and open unmapped_product issues exactly
--     as on ingest. Queues publish_vendor for the vendors named before and
--     after, as ingest does. Raises, changing nothing, unless the job is a
--     running renormalize_cve job with claim token p_attempts whose payload
--     names this CVE and p_version, and every entry carries p_version.
--     Returns 0 and changes nothing when there is nothing to do, which is
--     normal operation, not a fault (ingest got there first, review r1): the
--     record is no longer published and in scope, or every stored entry is
--     already at p_version or above. Some entries at or above p_version and
--     some below raises (no writer leaves that). p_raw_sha256 is the
--     cve_records.raw_sha256 of the raw the entries were parsed from; if ingest
--     has since stored another raw it raises 40001, and the retried job parses
--     the new one (no entries from an old raw stamped current, review r1).
--     Locks: job row, record, entries, in the order ingest uses (record
--     then entries). The record and entries are taken with SKIP LOCKED; one held
--     by another transaction raises 55P03 (the job is retried later), so apply
--     never waits on ingest or the alias sweep. Other waits (issue keys, a
--     pending publish_vendor another writer holds) get lock_timeout 100 ms, as
--     in 0011, well below deadlock_timeout.
--
--   affected_entries_version_floor (review r3): an insert whose integer
--     normalizer_version is below the highest stored one raises 22023, so a
--     function bundle built before a normalizer bump cannot write old-version
--     entries next to newer ones (see the section below).
--
--   ops_status.held_jobs / oldest_held_at: pending jobs whose kind has no worker
--   handler (today every kind but renormalize_cve; U3.5 redefines this when it
--   adds handlers). Information only: the ops check does not alert on them.
--
--   The worker schedule is registered disabled; it is enabled after deploy.

-- ============================================================ claim_jobs
drop function public.claim_jobs(integer, interval);

create function public.claim_jobs(p_batch integer, p_lease interval, p_kinds text[])
returns setof public.jobs
language plpgsql as $$
begin
  if p_kinds is null then
    raise exception 'p_kinds must name the kinds to claim' using errcode = '22023';
  end if;

  update public.jobs
     set status = 'failed',
         finished_at = now(),
         last_error = coalesce(last_error, 'lease expired on last attempt')
   where status = 'running' and locked_until < now() and attempts >= max_attempts
     and kind = any (p_kinds);

  return query
  update public.jobs j
     set status = 'running',
         attempts = j.attempts + 1,
         started_at = now(),
         locked_until = now() + p_lease
   where j.id in (
     select c.id from public.jobs c
      where c.attempts < c.max_attempts
        and c.kind = any (p_kinds)
        and ((c.status = 'pending' and c.run_after <= now())
          or (c.status = 'running' and c.locked_until < now()))
        and not exists (
          select 1 from public.jobs r
           where c.dedup_key is not null
             and r.dedup_key = c.dedup_key
             and r.id <> c.id
             and r.status = 'running')
      order by c.run_after
      limit p_batch
      for update skip locked
   )
  returning j.*;
end;
$$;

revoke all on function public.claim_jobs(integer, interval, text[]) from public, anon, authenticated;
grant execute on function public.claim_jobs(integer, interval, text[]) to service_role;

-- ============================================================ queue_renormalize
create function public.queue_renormalize(p_version text, p_limit integer)
returns integer
language plpgsql
set search_path = ''
as $$
declare
  v_lock text := pg_catalog.current_setting('lock_timeout');
  v_cves text[];
  v_n    integer;
begin
  if p_version is null or p_version !~ '^[0-9]{1,9}$' then
    raise exception 'version must be an integer string' using errcode = '22023';
  end if;
  if p_limit is null or p_limit < 1 or p_limit > 1000 then
    raise exception 'limit must be between 1 and 1000' using errcode = '22023';
  end if;
  perform pg_catalog.set_config('lock_timeout', '100ms', true);

  select pg_catalog.array_agg(l.cve_id order by l.cve_id) into v_cves
    from (select r.cve_id from public.cve_records r
           where r.state = 'published' and r.in_scope <> 'none'
             and exists (
                   select 1 from public.affected_entries e
                    where e.cve_id = r.cve_id
                      and (e.normalizer_version !~ '^[0-9]{1,9}$'
                           or (case when e.normalizer_version ~ '^[0-9]{1,9}$'
                                    then e.normalizer_version::bigint end) < p_version::bigint))
             and not exists (
                   select 1 from public.jobs j
                    where j.dedup_key = 'renormalize_cve:' || r.cve_id
                      and (j.status in ('pending', 'running')
                           or (j.status = 'failed' and j.payload->>'normalizer_version' = p_version
                               -- A job a worker of another version refused (worker/renormalize.ts
                               -- throws this text) never ran: it does not block (review r3 A2).
                               and coalesce(j.last_error, '') not like 'renormalize_cve job for normalizer version %')))
           order by r.cve_id
           limit p_limit
             for no key update of r skip locked) l;

  if v_cves is null then
    perform pg_catalog.set_config('lock_timeout', v_lock, true);
    return 0;
  end if;

  insert into public.jobs (kind, payload, dedup_key)
  select 'renormalize_cve',
         pg_catalog.jsonb_build_object('cve_id', c, 'normalizer_version', p_version),
         'renormalize_cve:' || c
    from pg_catalog.unnest(v_cves) c
  on conflict (dedup_key) where status = 'pending' do nothing;
  get diagnostics v_n = row_count;

  perform pg_catalog.set_config('lock_timeout', v_lock, true);
  return v_n;
end;
$$;

-- ============================================================ renormalize_cve_apply
create function public.renormalize_cve_apply(
  p_job_id bigint, p_attempts integer, p_cve_id text, p_version text,
  p_raw_sha256 text, p_entries jsonb, p_issues jsonb)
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
  v_n       integer;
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
  if pg_catalog.jsonb_typeof(p_entries) is distinct from 'array'
     or pg_catalog.jsonb_typeof(p_issues) is distinct from 'array' then
    raise exception 'entries and issues must be arrays' using errcode = '22023';
  end if;
  if exists (select 1 from pg_catalog.jsonb_array_elements(p_entries) x
              where pg_catalog.jsonb_typeof(x) is distinct from 'object'
                 or x->>'normalizer_version' is distinct from p_version
                 or coalesce(x->>'entry_sha256', '') !~ '^[0-9a-f]{64}$'
                 or pg_catalog.jsonb_typeof(x->'rules') is distinct from 'array') then
    raise exception 'every entry must be an object carrying normalizer_version %', p_version using errcode = '22023';
  end if;
  if exists (select 1 from pg_catalog.jsonb_array_elements(p_issues) j
              where pg_catalog.jsonb_typeof(j) is distinct from 'object'
                 or j->>'cve_id' is distinct from p_cve_id) then
    raise exception 'every issue must be an object for %', p_cve_id using errcode = '22023';
  end if;

  -- No wait below lasts longer than this (see the file comment).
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
  -- Withdrawn, rejected or descoped since the job was queued: nothing to do.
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

  -- Never stamp twice, never go down. Every entry already at p_version or
  -- above (ingest rewrote them since the job was queued): nothing to do.
  select pg_catalog.count(*) into v_current
    from public.affected_entries e
   where e.cve_id = p_cve_id and e.normalizer_version ~ '^[0-9]{1,9}$'
     and e.normalizer_version::bigint >= p_version::bigint;
  if v_current > 0 and v_current = v_total then
    perform pg_catalog.set_config('lock_timeout', v_lock, true);
    return 0;
  end if;
  if v_current > 0 then
    raise exception 'entries of % are partly at version % or above', p_cve_id, p_version using errcode = '22023';
  end if;

  -- The entries must come from the raw stored now, not one ingest replaced.
  if v_rec.raw_sha256 is distinct from p_raw_sha256 then
    raise exception 'record % changed since it was read', p_cve_id using errcode = '40001';
  end if;

  -- ---------------------------------------------------------- replace (as 0007)
  select coalesce(pg_catalog.array_agg(distinct e.vendor_id), '{}') into v_vendors
    from public.affected_entries e
   where e.cve_id = p_cve_id and e.container = 'cna' and e.vendor_id is not null;

  delete from public.affected_entries where cve_id = p_cve_id;
  insert into public.affected_entries (
    cve_id, container, vendor_raw, product_raw, vendor_id, product_id, default_status,
    platforms, rules, has_unparsed, exact_only, normalizer_version, entry_sha256)
  select p_cve_id, x->>'container', coalesce(x->>'vendor_raw', ''), coalesce(x->>'product_raw', ''),
         (x->>'vendor_id')::bigint, (x->>'product_id')::bigint, x->>'default_status',
         coalesce((select pg_catalog.array_agg(p) from pg_catalog.jsonb_array_elements_text(
                     case when pg_catalog.jsonb_typeof(x->'platforms') = 'array' then x->'platforms' else '[]' end) p),
                  '{}'),
         x->'rules', (x->>'has_unparsed')::boolean, (x->>'exact_only')::boolean,
         x->>'normalizer_version', x->>'entry_sha256'
    from pg_catalog.jsonb_array_elements(p_entries) x;
  get diagnostics v_n = row_count;

  select v_vendors || coalesce(pg_catalog.array_agg(distinct (x->>'vendor_id')::bigint), '{}')
    into v_vendors
    from pg_catalog.jsonb_array_elements(p_entries) x
   where x->>'container' = 'cna' and x->>'vendor_id' is not null;

  -- ---------------------------------------------------------- issues (as 0007)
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

  perform pg_catalog.set_config('lock_timeout', v_lock, true);
  return v_n;
end;
$$;

revoke all on function public.queue_renormalize(text, integer) from public, anon, authenticated;
revoke all on function public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb) from public, anon, authenticated;
grant execute on function public.queue_renormalize(text, integer) to service_role;
grant execute on function public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb) to service_role;

-- ============================================================ version floor
-- Review r3 C1. No insert into affected_entries may carry an integer
-- normalizer_version below the highest one stored. A function bundle built
-- before a normalizer bump (ingest-cves, ingest-kev or the worker) then fails
-- its write loudly (the run or job fails, the cursor stays, nothing is lost)
-- instead of rewriting entries with the old normalizer while a newer worker
-- re-stamps them, back and forth. Deploy every function that imports
-- NORMALIZER_VERSION from one commit; never roll the version back (roll
-- forward with a new number). Non-integer versions are ignored here
-- (queue_renormalize treats them as stale). One statement-level check per
-- insert statement; the expression index makes the max one index lookup.
create index affected_entries_int_version
  on public.affected_entries ((case when normalizer_version ~ '^[0-9]{1,9}$' then normalizer_version::bigint end));

create function ops.affected_entries_version_floor_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_new bigint;
  v_max bigint;
begin
  select pg_catalog.min(case when n.normalizer_version ~ '^[0-9]{1,9}$' then n.normalizer_version::bigint end)
    into v_new from new_rows n;
  if v_new is null then
    return null;
  end if;
  select pg_catalog.max(case when e.normalizer_version ~ '^[0-9]{1,9}$' then e.normalizer_version::bigint end)
    into v_max from public.affected_entries e;
  if v_max > v_new then
    raise exception 'normalizer_version % is older than stored version %: deploy every function that imports NORMALIZER_VERSION from one commit',
      v_new, v_max using errcode = '22023';
  end if;
  return null;
end;
$$;
revoke all on function ops.affected_entries_version_floor_trg() from public, anon, authenticated, service_role;

create trigger affected_entries_version_floor
  after insert on public.affected_entries
  referencing new table as new_rows
  for each statement
  execute function ops.affected_entries_version_floor_trg();

-- ============================================================ ops_status
-- Add only (the snapshot is a data contract).
alter table public.ops_status add column held_jobs integer not null default 0;
alter table public.ops_status add column oldest_held_at timestamptz;

-- 0011's definition with held_jobs and oldest_held_at added; nothing else
-- changes. "Held" = pending with no worker handler: every kind but
-- renormalize_cve until U3.5 redefines this with its handlers.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h, alias_reconcile_last_ok_at, held_jobs, oldest_held_at)
  select 1, pg_catalog.now(),
    (select last_ok_at from public.ingest_state where source = 'cvelist'),
    (select last_ok_at from public.ingest_state where source = 'kev'),
    (select last_ok_at from public.ingest_state where source = 'epss'),
    (select count(*) from public.jobs where status = 'failed'),
    (select count(*) from ops.function_failures()),
    (select count(*) from public.ingest_issues
      where kind = 'unmapped_product' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select last_ok_at from ops.alias_reconcile_state where id = 1),
    (select count(*) from public.jobs where status = 'pending' and kind <> 'renormalize_cve'),
    (select pg_catalog.min(created_at) from public.jobs where status = 'pending' and kind <> 'renormalize_cve')
  on conflict (id) do update set
    generated_at = excluded.generated_at, cvelist_last_ok_at = excluded.cvelist_last_ok_at,
    kev_last_ok_at = excluded.kev_last_ok_at, epss_last_ok_at = excluded.epss_last_ok_at,
    failed_jobs = excluded.failed_jobs, function_failures = excluded.function_failures,
    unmapped_over_24h = excluded.unmapped_over_24h,
    alias_reconcile_last_ok_at = excluded.alias_reconcile_last_ok_at,
    held_jobs = excluded.held_jobs, oldest_held_at = excluded.oldest_held_at;
$$;
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

select ops.refresh_status();

-- ============================================================ schedule
-- Every minute (ARCHITECTURE), disabled until the worker is deployed (0004).
select ops.register_schedule('worker', '* * * * *', 'worker');
