-- U2.1 alias resolution (D-13). supabase/tests/alias-resolution.sql is the spec.
--
-- affected_entries.product_id is resolved through product_aliases by ingest's
-- rule (supabase/functions/ingest-cves/parse.ts): alias.source = 'cna',
-- entry.container = 'cna', entry.vendor_id = alias.vendor_id and
-- ops.alias_key(entry.product_raw) = ops.alias_key(alias.product_string), the
-- key being JS trim().toLowerCase(); the first such alias by id decides. Ingest
-- resolves at parse time from a catalog snapshot; the database is authoritative:
--
--   * An alias insert, update or delete recomputes every CNA entry of its old
--     and new (vendor, key): product_id follows the current alias (null for an
--     out-of-scope alias or none), their open unmapped_product issues are
--     resolved while an alias exists, and an entry left with no alias gets an
--     open unmapped_product issue (a resolved one is reopened, its 24 hours
--     starting again). When any entry matched, the vendor is appended to
--     ops.alias_publish_queue and the next ops.alias_reconcile() sweep queues
--     publish_vendor for it as 0007 does (within 15 minutes, not at once).
--     Console, csv and manual aliases change nothing.
--   * Resolve at write: every CNA entry inserted with a vendor_id gets its
--     product_id from the current aliases, whatever the writer sent. With an
--     alias, the entry's open unmapped_product issues are resolved; with none,
--     product_id is null and the entry has an open unmapped_product issue.
--   * An unmapped_product issue inserted while its entry has an alias is stored
--     resolved; one inserted while the same issue is already open only touches
--     last_seen_at (as ingest's upsert does), so a writer that sends the issue
--     the entry write already opened does not fail or duplicate it.
--
-- The triggers take no global lock (one deadlocked seed against ingest and
-- ingest against ingest), and an alias change skips entries another
-- transaction holds (FOR UPDATE SKIP LOCKED) rather than wait on them, so an
-- alias change and an entry write committing at the same moment can each
-- decide from a snapshot the other is about to change.
-- ops.alias_reconcile() corrects that: one set-based pass that puts every CNA
-- entry and unmapped_product issue back in line with the current aliases, then
-- drains ops.alias_publish_queue into publish_vendor jobs (last, so it never
-- holds a pending job while it locks an entry or issue). It skips rows another
-- transaction holds and gives its other waits a 100 ms budget per step, so it
-- does not wait long on seed or ingest (see its comment for the rare case
-- that can exceed it). pg_cron runs
-- it every 15 minutes (job alias-reconcile), so a wrong mapping lasts at most
-- that long and is never permanent; the republish it queues follows once the
-- worker drains the job.
--
-- Other issue kinds are never touched. The functions live in ops, are security
-- definer (they run from service_role's writes: ingest and seed_catalog) and
-- nobody may execute them directly.
--
-- ops_status gains unmapped_over_24h: open unmapped_product issues first seen
-- more than 24 hours ago (the ops check fails when it is above 0), and
-- alias_reconcile_last_ok_at: when ops.alias_reconcile() last succeeded (the
-- ops check fails when it is null or more than an hour old, so a sweep that is
-- disabled or failing is not silent).

-- The matching key: String.prototype.trim (WhiteSpace and LineTerminator) then
-- lower-case. Plain SQL, so the planner inlines it in every lookup and can
-- match the indexes below.
create function ops.alias_key(s text)
returns text
language sql
immutable
strict
parallel safe
as $$
  select pg_catalog.lower(pg_catalog.btrim(s,
    E' \t\n\u000B\f\r                 　﻿'))
$$;

-- Lookups by the matching key (the write path's alias lookup, and the alias
-- triggers' entry scan), so neither scans a table. The index expression is
-- ops.alias_key's body, written out: an index is evaluated as the inserting
-- role (service_role), which may execute nothing in ops; ops.alias_key(x) in
-- the triggers inlines to this same expression and so uses these indexes.
-- Keep the two identical.
create index product_aliases_cna_key
  on public.product_aliases (vendor_id, pg_catalog.lower(pg_catalog.btrim(product_string,
    E' \t\n\u000B\f\r                 　﻿')))
  where source = 'cna';
create index affected_entries_cna_key
  on public.affected_entries (vendor_id, pg_catalog.lower(pg_catalog.btrim(product_raw,
    E' \t\n\u000B\f\r                 　﻿')))
  where container = 'cna';

-- Vendors whose published files an alias change or a sweep fix made stale.
-- A plain append-only table with no unique index, so an insert never waits on
-- another transaction; ops.alias_reconcile() drains it into publish_vendor jobs.
-- Internal: ops is not usable by anon, authenticated or service_role.
create table ops.alias_publish_queue (
  id        bigserial primary key,
  vendor_id bigint not null,
  queued_at timestamptz not null default pg_catalog.now()
);
alter table ops.alias_publish_queue enable row level security;
revoke all on ops.alias_publish_queue from public, anon, authenticated, service_role;
revoke all on sequence ops.alias_publish_queue_id_seq from public, anon, authenticated, service_role;

-- Recomputes the CNA entries of one (vendor, ops.alias_key(string)) key from
-- the current aliases.
--
-- It never waits on an entry row another transaction holds (an ingest batch
-- rewriting a record of the key): it locks the key's entries with
-- FOR UPDATE SKIP LOCKED in id order and writes only those entries and their
-- issues. A skipped entry is being rewritten; the writer's own resolve-at-write
-- trigger decides it from the aliases it sees, and ops.alias_reconcile() fixes
-- any stale result. So seed and ingest cannot deadlock on entry or job rows.
-- Its issue insert can still wait on an issue key a concurrent writer holds (a
-- rare cycle on issue rows alone, when ingest reports a key whose alias seed is
-- removing). It never inserts into jobs (an insert there waits on a
-- concurrent writer's pending job for the same vendor, and seed against
-- ingest deadlocked on two vendors' pending jobs): it appends the vendor to
-- ops.alias_publish_queue, which nothing can make it wait on, and
-- ops.alias_reconcile() turns the queue into publish_vendor jobs.
create function ops.alias_resolve_key(p_vendor_id bigint, p_key text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_found   boolean;
  v_product bigint;
  v_ids     bigint[];
begin
  if not exists (
       select 1 from public.affected_entries e
        where e.container = 'cna' and e.vendor_id = p_vendor_id
          and ops.alias_key(e.product_raw) = p_key) then
    return;
  end if;

  insert into ops.alias_publish_queue (vendor_id) values (p_vendor_id);

  select pg_catalog.array_agg(l.id order by l.id) into v_ids
    from (select e.id from public.affected_entries e
           where e.container = 'cna' and e.vendor_id = p_vendor_id
             and ops.alias_key(e.product_raw) = p_key
           order by e.id
             for update skip locked) l;
  if v_ids is null then
    return;
  end if;

  select true, a.product_id into v_found, v_product
    from public.product_aliases a
   where a.source = 'cna' and a.vendor_id = p_vendor_id
     and ops.alias_key(a.product_string) = p_key
   order by a.id
   limit 1;
  v_found := coalesce(v_found, false);

  update public.affected_entries e
     set product_id = v_product
   where e.id = any (v_ids)
     and e.product_id is distinct from v_product;

  if v_found then
    update public.ingest_issues i
       set resolved_at = pg_catalog.now()
     where i.id in (
             select o.id
               from public.ingest_issues o
               join public.affected_entries e
                 on e.id = any (v_ids)
                and o.cve_id = e.cve_id
                and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(e.vendor_raw)
              where o.kind = 'unmapped_product' and o.resolved_at is null
                and ops.alias_key(o.product_raw) = p_key
              order by o.id
                for update of o skip locked);
  else
    -- Never silently mapped to a gone alias: each entry has an open issue.
    -- Issue strings are cut to 1000 characters, as ingest's write RPC does.
    -- This insert already skips open duplicates and inserts only for entries
    -- with no alias, so ingest_issues_resolve (whose per-row lookup would make
    -- a bulk insert slow) is told to stand aside for it.
    perform pg_catalog.set_config('ewl.issue_checked', 'on', true);
    insert into public.ingest_issues as t (kind, cve_id, vendor_raw, product_raw, raw_value)
    select distinct on (e.cve_id, pg_catalog.lower(e.vendor_raw), pg_catalog.lower(e.product_raw))
           'unmapped_product', e.cve_id, pg_catalog.left(e.vendor_raw, 1000), pg_catalog.left(e.product_raw, 1000), ''
      from public.affected_entries e
     where e.id = any (v_ids)
       and not exists (
             select 1 from public.ingest_issues o
              where o.kind = 'unmapped_product' and o.cve_id = e.cve_id and o.raw_value = ''
                and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(pg_catalog.left(e.vendor_raw, 1000))
                and pg_catalog.lower(o.product_raw) = pg_catalog.lower(pg_catalog.left(e.product_raw, 1000))
                and o.resolved_at is null)
     order by e.cve_id, pg_catalog.lower(e.vendor_raw), pg_catalog.lower(e.product_raw), e.id
    on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
    do update set resolved_at = null, alerted_at = null,
                  first_seen_at = pg_catalog.now(), last_seen_at = pg_catalog.now()
     where t.resolved_at is not null;
    perform pg_catalog.set_config('ewl.issue_checked', '', true);
  end if;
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
    perform ops.alias_resolve_key(old.vendor_id, ops.alias_key(old.product_string));
  end if;
  if tg_op in ('INSERT', 'UPDATE') and new.source = 'cna'
     and (tg_op = 'INSERT' or old.source <> 'cna' or old.vendor_id <> new.vendor_id
          or ops.alias_key(old.product_string) <> ops.alias_key(new.product_string)) then
    perform ops.alias_resolve_key(new.vendor_id, ops.alias_key(new.product_string));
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

-- Resolve at write: every CNA entry of a catalog vendor. Two index lookups and
-- at most one issue write per entry.
create function ops.affected_entries_resolve_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_key     text;
  v_product bigint;
begin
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
       and pg_catalog.lower(i.vendor_raw) = pg_catalog.lower(new.vendor_raw)
       and ops.alias_key(i.product_raw) = v_key;
    return new;
  end if;

  -- No alias: never mapped from a stale snapshot, and never without an open issue.
  new.product_id := null;
  insert into public.ingest_issues as t (kind, cve_id, vendor_raw, product_raw, raw_value)
  select 'unmapped_product', new.cve_id, pg_catalog.left(new.vendor_raw, 1000), pg_catalog.left(new.product_raw, 1000), ''
   where not exists (
           select 1 from public.ingest_issues o
            where o.kind = 'unmapped_product' and o.cve_id = new.cve_id and o.raw_value = ''
              and pg_catalog.lower(o.vendor_raw) = pg_catalog.lower(pg_catalog.left(new.vendor_raw, 1000))
              and pg_catalog.lower(o.product_raw) = pg_catalog.lower(pg_catalog.left(new.product_raw, 1000))
              and o.resolved_at is null)
  on conflict (kind, cve_id, pg_catalog.lower(vendor_raw), pg_catalog.lower(product_raw), raw_value)
  do update set resolved_at = null, alerted_at = null,
                first_seen_at = pg_catalog.now(), last_seen_at = pg_catalog.now()
   where t.resolved_at is not null;
  return new;
end;
$$;

create trigger affected_entries_resolve
  before insert on public.affected_entries
  for each row
  when (new.container = 'cna' and new.vendor_id is not null)
  execute function ops.affected_entries_resolve_trg();

-- An unmapped_product issue insert: if the same issue is already open (the
-- entry write opened it), touch last_seen_at and skip the insert, as ingest's
-- upsert does on conflict; else, if its entry has a matching alias, store it
-- resolved (an existing resolved row is left to the writer's upsert).
-- The per-row lookups are fine for ingest's few rows but quadratic for a bulk
-- insert when the table's stats are stale (a cached seq-scan plan). The two
-- bulk writers in this file (ops.alias_resolve_key and ops.alias_reconcile)
-- already exclude open duplicates and insert only for entries with no alias,
-- so they set ewl.issue_checked = 'on' (transaction-local) around their insert
-- and the trigger does not fire for them. A writer that set it by hand would
-- only skip the "store resolved" step; the sweep resolves such an issue.
create function ops.ingest_issues_resolve_trg()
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

  if exists (
       select 1
         from public.affected_entries e
         join public.product_aliases a
           on a.source = 'cna' and a.vendor_id = e.vendor_id
          and ops.alias_key(a.product_string) = ops.alias_key(e.product_raw)
        where e.cve_id = new.cve_id and e.container = 'cna'
          and pg_catalog.lower(e.vendor_raw) = pg_catalog.lower(new.vendor_raw)
          and ops.alias_key(e.product_raw) = ops.alias_key(new.product_raw)) then
    new.resolved_at := pg_catalog.now();
  end if;
  return new;
end;
$$;

create trigger ingest_issues_resolve
  before insert on public.ingest_issues
  for each row
  when (new.kind = 'unmapped_product' and new.resolved_at is null
        and pg_catalog.current_setting('ewl.issue_checked', true) is distinct from 'on')
  execute function ops.ingest_issues_resolve_trg();

revoke all on function ops.alias_key(text) from public, anon, authenticated, service_role;
revoke all on function ops.alias_resolve_key(bigint, text) from public, anon, authenticated, service_role;
revoke all on function ops.product_aliases_resolve_trg() from public, anon, authenticated, service_role;
revoke all on function ops.affected_entries_resolve_trg() from public, anon, authenticated, service_role;
revoke all on function ops.ingest_issues_resolve_trg() from public, anon, authenticated, service_role;

-- ============================================================ ops_status
-- Add only (the snapshot is a data contract). The default fills an existing row
-- until the refresh below, and keeps a direct insert that names only the 0009
-- columns failing on its own check rather than on this column.
alter table public.ops_status add column unmapped_over_24h integer not null default 0;
alter table public.ops_status add column alias_reconcile_last_ok_at timestamptz;

-- Where ops.alias_reconcile() records its last success (one row). Internal:
-- ops is not usable by anon, authenticated or service_role.
create table ops.alias_reconcile_state (
  id smallint primary key default 1 check (id = 1),
  last_ok_at timestamptz
);
revoke all on ops.alias_reconcile_state from public, anon, authenticated, service_role;

-- 0009's definition with unmapped_over_24h and alias_reconcile_last_ok_at
-- added; nothing else changes.
create or replace function ops.refresh_status() returns void
language sql security definer set search_path = '' as $$
  insert into public.ops_status (id, generated_at, cvelist_last_ok_at, kev_last_ok_at, epss_last_ok_at, failed_jobs, function_failures,
                                 unmapped_over_24h, alias_reconcile_last_ok_at)
  select 1, pg_catalog.now(),
    (select last_ok_at from public.ingest_state where source = 'cvelist'),
    (select last_ok_at from public.ingest_state where source = 'kev'),
    (select last_ok_at from public.ingest_state where source = 'epss'),
    (select count(*) from public.jobs where status = 'failed'),
    (select count(*) from ops.function_failures()),
    (select count(*) from public.ingest_issues
      where kind = 'unmapped_product' and resolved_at is null
        and first_seen_at < pg_catalog.now() - interval '24 hours'),
    (select last_ok_at from ops.alias_reconcile_state where id = 1)
  on conflict (id) do update set
    generated_at = excluded.generated_at, cvelist_last_ok_at = excluded.cvelist_last_ok_at,
    kev_last_ok_at = excluded.kev_last_ok_at, epss_last_ok_at = excluded.epss_last_ok_at,
    failed_jobs = excluded.failed_jobs, function_failures = excluded.function_failures,
    unmapped_over_24h = excluded.unmapped_over_24h,
    alias_reconcile_last_ok_at = excluded.alias_reconcile_last_ok_at;
$$;
revoke all on function ops.refresh_status() from public, anon, authenticated, service_role;

-- ============================================================ reconcile
-- The sweep. Three set-based steps (hash joins on the matching key; issue
-- lookups use ingest_issues_key and ingest_issues_open; steps 1 and 2 are one
-- pass each, step 3 one collection pass then batched inserts), then the
-- queue drain:
--   1. every CNA entry of a catalog vendor gets the product_id of its first cna
--      alias by id (null for out-of-scope or none); vendors with an entry whose
--      product_id changed go on ops.alias_publish_queue, so step 4 turns them
--      into jobs in the same sweep;
--   2. open unmapped_product issues are resolved unless some CNA entry of a
--      catalog vendor with the same (cve, vendor string, key) still has no
--      alias: an aliased entry's issue, and an orphan whose record changed its
--      product string or vendor (an entry with vendor_id null can never get an
--      alias) or lost its entries;
--   3. each CNA entry of a catalog vendor with no alias gets an open issue (a
--      resolved one is reopened, its 24 hours starting again);
--   4. ops.alias_publish_queue is drained into one publish_vendor job per
--      vendor (queue order), last, so the sweep never holds a pending job
--      while it locks an entry or issue.
-- Locks: steps 1 to 3 first lock their target rows with FOR UPDATE SKIP
-- LOCKED in id order, as ops.alias_resolve_key does, and write only those; a
-- row an ingest batch or seed holds is skipped (its writer's resolve-at-write
-- trigger decides it, and the next sweep fixes anything stale). The waits that
-- remain are bounded by time, not per lock attempt (lock_timeout counts each
-- attempt on its own, so short waits that end in the holder's commit would
-- add up): step 3's issue inserts (on an issue row or key another writer
-- holds) and step 4's job inserts (on another writer's pending job) each get
-- a 100 ms budget. Step 4's budget is its elapsed time: once 100 ms have passed since it
-- began, or a try times out, the drain stops (each try's lock_timeout is what
-- is left of it) and requeues the vendors not yet
-- drained (counted in publish_deferred). Step 3's budget counts waits only
-- (its work on a large backlog takes longer than 100 ms). It inserts batches
-- of up to 500 issue keys, each in one insert with lock_timeout = 1 ms; a
-- batch that times out (1 ms counted) is undone and retried one key at a
-- time, each with lock_timeout set to what is left of the budget, where an
-- insert that takes over 1 ms counts in full as a wait. Once
-- the waits add up to 100 ms, or a one-key try times out, the step stops for
-- this run (keys not opened counted in issues_deferred; that timeout undoes
-- the keys of its batch). So under normal contention each of steps 3 and 4
-- waits on locks for about 100 ms at most, whatever the number of entries or
-- vendors, well below deadlock_timeout (1 s by default). The bound is not
-- hard: lock_timeout applies per lock attempt, and an insert with ON CONFLICT
-- makes a fresh attempt each time the conflicting row's holder commits, so
-- when several writers commit on the same issue key during one step-3 retry,
-- or on the same vendor's pending job during one step-4 try, the wait can
-- exceed the budget. In that rare case an ingest batch may be the
-- deadlock victim; it rolls back and is retried on its next run, with no data
-- lost or duplicated (accepted 2026-12-05). A writer that waits on a row the
-- sweep holds otherwise waits for the sweep's scans plus at most those budgets.
-- Anything rarer (DDL) fails the run. The one wait left without the cut is
-- the final ops.alias_reconcile_state write, which only another sweep holds,
-- and only for the moment before its commit.
-- Deferred work is normal: the run still counts as a success. On consistent
-- data with an empty queue it writes no entry, issue or job and every count is
-- 0; it always records its success in ops.alias_reconcile_state, which
-- ops.refresh_status() copies to ops_status.alias_reconcile_last_ok_at (only a
-- run that raises leaves it unset). Issue strings are cut to 1000 characters
-- as ingest's write RPC does.
create function ops.alias_reconcile()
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
                             and x.product_id is distinct from f.product_id)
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
             and not exists (
                   select 1 from public.affected_entries e
                    where e.cve_id = i.cve_id and e.container = 'cna' and e.vendor_id is not null
                      and pg_catalog.lower(pg_catalog.left(e.vendor_raw, 1000)) = pg_catalog.lower(i.vendor_raw)
                      and ops.alias_key(pg_catalog.left(e.product_raw, 1000)) = ops.alias_key(i.product_raw)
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
  -- open their issues in batches of up to 500 keys: an insert can wait on an
  -- issue row or key another writer holds; once the waits spend the step's
  -- 100 ms budget, or a one-key try times out, the step stops for this run
  -- (keys not opened counted in issues_deferred) and the next sweep retries.
  select pg_catalog.array_agg(l.id order by l.id) into v_ids
    from (select e.id from public.affected_entries e
           where e.container = 'cna' and e.vendor_id is not null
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

  -- 4. Drain the publish queue (alias changes, and step 1's drift fixes just
  -- appended) into jobs, last, after every entry and issue statement. Taking
  -- entry or issue locks while holding an uncommitted pending job would
  -- deadlock with ingest, which locks a record's entries and issues and then
  -- queues the same job. The job insert is the only wait the sweep enters
  -- while holding a pending job (another writer's pending job for the same
  -- vendor, which is the same job), and it runs within step 4's 100 ms budget:
  -- each try's lock_timeout is what is left of it, and once it is spent, or a
  -- try times out, the drain stops and every vendor not yet drained goes back
  -- on the queue for the next sweep, counted in publish_deferred. So under
  -- normal contention step 4 waits about 100 ms in total, whatever the number
  -- of vendors; several writers committing on the same vendor's pending job
  -- during one try can stretch it past that (see the function comment).
  -- Vendors are drained in queue order and a vendor whose try timed out is
  -- requeued last, so one held vendor does not hold back the others' next
  -- drain. Two sweeps draining overlapping vendors in different orders can
  -- wait on each other; the budget cuts that well before deadlock_timeout.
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

-- Registered disabled like 0009's ops-status-refresh (function-auth.sql N9: no
-- schedule is active after migrations); enable it after deploy.
select cron.schedule('alias-reconcile', '*/15 * * * *', 'select ops.alias_reconcile()');
select cron.alter_job((select jobid from cron.job where jobname = 'alias-reconcile'), active := false);

-- Entries and issues stored before this migration, then make the snapshot row real.
select ops.alias_reconcile();
select ops.refresh_status();
