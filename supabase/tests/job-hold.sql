-- U2.12 job hold and renormalize_cve (pgTAP, run by `supabase test db`). Spec for
-- migration 0012. Written before the code (CI plan section 4a).
--   claim_jobs(p_batch integer, p_lease interval, p_kinds text[])
--       E1 replaces the two-argument form; p_kinds has no default, so a
--       two-argument call fails (review r1). E2 null raises 22023, non-null =
--       only those kinds, empty = nothing. E4 held jobs are untouched by any number
--       of claims (not claimed, failed or purged). E5 held jobs at the head of
--       the queue do not shrink a batch. E6 one pending row per dedup key.
--   public.queue_renormalize(p_version text, p_limit integer) returns integer
--       E8, E9, E11: queues renormalize_cve jobs for CVEs with an entry whose
--       normalizer_version is an integer string below p_version, or not an
--       integer string; key renormalize_cve:<cve_id>; payload
--       {cve_id, normalizer_version}. Returns how many it queued, at most p_limit.
--   public.renormalize_cve_apply(p_job_id bigint, p_attempts integer,
--       p_cve_id text, p_version text, p_raw_sha256 text, p_entries jsonb,
--       p_issues jsonb) returns integer
--       E10: replaces the CVE's affected_entries with p_entries (EntryRow
--       objects); raises, changing nothing, unless the job is running with
--       that claim token, its payload names this CVE and p_version, and every
--       entry carries p_version. Review r1: returns 0, changing nothing, when
--       every stored entry is already at p_version or above or the record is no
--       longer in scope (ingest got there first); raises 40001, changing
--       nothing, when the stored raw_sha256 is not p_raw_sha256. E8: a changed
--       vendor set queues publish_vendor as ingest does.
--   ops_status.held_jobs / oldest_held_at (E12) and the lock pattern (E13) are
--   checked at the end; two-session lock behaviour is in job-hold-concurrency.sh.
-- Rolled back. Calls that may not exist yet go through pg_temp helpers, so a
-- missing object fails one test instead of aborting the file.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(69);

create function pg_temp.val(q text) returns text
language plpgsql as $$
declare
  r text;
begin
  execute q into r;
  return coalesce(r, '(null)');
exception when others then
  return 'ERR ' || sqlstate || ' ' || sqlerrm;
end;
$$;

-- Dedup keys claimed by claim_jobs(n, 5 minutes, <kinds sql>), sorted, or '-'.
create function pg_temp.claim(n int, kinds text) returns text
language plpgsql as $$
declare
  r text;
begin
  execute format('select coalesce(string_agg(dedup_key, '','' order by dedup_key), ''-'')
                    from public.claim_jobs(%s, interval ''5 minutes'', %s)', n, kinds) into r;
  return r;
exception when others then
  return 'ERR ' || sqlstate || ' ' || sqlerrm;
end;
$$;

create function pg_temp.mk(p_kind text, p_key text, p_run_after timestamptz default now() - interval '1 day',
                           p_status text default 'pending', p_attempts int default 0, p_max int default 5) returns bigint
language sql as $$
  insert into public.jobs (kind, payload, dedup_key, run_after, status, attempts, max_attempts,
                           locked_until)
  values (p_kind, '{}', p_key, p_run_after, p_status, p_attempts, p_max,
          case when p_status = 'running' then now() - interval '1 hour' end)
  returning id;
$$;

-- Everything a claim, fail or purge could change on a job, as one hash.
create function pg_temp.jsnap(p_kind text) returns text
language sql as $$
  select coalesce(md5(string_agg(concat_ws('|', id, status, attempts, run_after, locked_until, last_error, finished_at),
                                 ';' order by id)), '(none)')
    from public.jobs where kind = p_kind;
$$;

-- ----------------------------------------------------------- E1 signatures

select has_function('public', 'claim_jobs', array['integer', 'interval', 'text[]'],
  'E1 claim_jobs(integer, interval, text[]) exists');
select hasnt_function('public', 'claim_jobs', array['integer', 'interval'],
  'E1 the two-argument claim_jobs is gone (an overload would make a two-argument call ambiguous)');
select has_function('public', 'queue_renormalize', array['text', 'integer'], 'queue_renormalize(text, integer) exists');
select has_function('public', 'renormalize_cve_apply',
  array['bigint', 'integer', 'text', 'text', 'text', 'jsonb', 'jsonb'], 'renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb) exists');

-- --------------------------------------------------------- E2 kinds filter

delete from public.jobs;
select pg_temp.mk('publish_vendor', 'held-a', '-infinity');
select pg_temp.mk('renormalize_cve', 'ren-a', now() - interval '1 day');

select is(pg_temp.claim(5, 'array[]::text[]'), '-',
  'E2 an empty kinds array claims nothing');
select is((select count(*)::int from public.jobs where status = 'pending'), 2,
  'E2 the empty array left both jobs pending');
select is(pg_temp.claim(5, 'array[''renormalize_cve'']'), 'ren-a',
  'E2 kinds renormalize_cve claims only the renormalize_cve job');
select is(pg_temp.claim(5, 'array[''publish_signals'']'), '-',
  'E2 a kind with no pending job claims nothing');
-- Review r1: no "any kind". An older worker that names no kinds must not claim
-- (and then fail) held jobs it has no handler for.
select is(left(pg_temp.claim(5, 'null::text[]'), 9), 'ERR 22023',
  'E2 null kinds is refused with 22023');
select is(left(pg_temp.val($q$select count(*)::text from public.claim_jobs(5, interval '5 minutes')$q$), 9), 'ERR 42883',
  'E2 a two-argument call (an older worker) finds no function and claims nothing');
select is((select status from public.jobs where dedup_key = 'held-a'), 'pending',
  'E2 the held job is still pending after both refused calls');

-- ------------------------------------------- E4 held jobs are never touched

delete from public.jobs;
select pg_temp.mk('publish_vendor', 'held-v', '-infinity');
select pg_temp.mk('publish_signals', 'held-s', '-infinity');
create temp table t_snap_v as select pg_temp.jsnap('publish_vendor') h;
create temp table t_snap_s as select pg_temp.jsnap('publish_signals') h;
do $$
begin
  for i in 1..10 loop
    perform pg_temp.claim(5, 'array[''renormalize_cve'']');
    perform public.purge_done_jobs(interval '0 seconds');
  end loop;
end $$;
select is(pg_temp.jsnap('publish_vendor'), (select h from t_snap_v),
  'E4 a held publish_vendor is unchanged after 10 claims and purges');
select is(pg_temp.jsnap('publish_signals'), (select h from t_snap_s),
  'E4 a held publish_signals is unchanged after 10 claims and purges');

-- A held job whose lease expired on its last attempt is not failed by a claim
-- that does not name its kind, and still is by one that does.
delete from public.jobs;
select pg_temp.mk('publish_vendor', 'held-run', now() - interval '1 day', 'running', 1, 1);
select pg_temp.claim(5, 'array[''renormalize_cve'']');
select is((select status from public.jobs where dedup_key = 'held-run'), 'running',
  'E4 a claim for other kinds does not fail a held running job with an expired lease');
select pg_temp.claim(5, 'array[''publish_vendor'']');
select is((select status from public.jobs where dedup_key = 'held-run'), 'failed',
  'E4 a claim that names the kind still fails an exhausted expired lease (existing rule)');

-- ------------------------------------------ E5 held jobs do not delay others

delete from public.jobs;
select pg_temp.mk('publish_vendor', 'h' || g, '-infinity') from generate_series(1, 4) g;
select pg_temp.mk('renormalize_cve', 'r' || g, now() - interval '1 day') from generate_series(1, 3) g;
select is(pg_temp.claim(2, 'array[''renormalize_cve'']'), 'r1,r2',
  'E5 four held jobs at the head of the queue, batch 2: two renormalize_cve jobs are still claimed');

-- ------------------------------------------------- E6 one held job per key

delete from public.jobs;
do $$
begin
  for i in 1..20 loop
    insert into public.jobs (kind, payload, dedup_key)
    values ('publish_vendor', '{"vendor":"x"}', 'vendor:x')
    on conflict (dedup_key) where status = 'pending' do nothing;
  end loop;
end $$;
select is((select count(*)::int from public.jobs where dedup_key = 'vendor:x' and status = 'pending'), 1,
  'E6 enqueueing one publish_vendor key 20 times leaves one pending row');

-- ======================================================= renormalize setup

delete from public.jobs;
-- The setup stores entries newer than the version under test (CVE 0005 at 4)
-- next to stale ones, to test the rollback rules. The r3 version floor makes
-- that state unreachable by insert, so it is off until its own section below.
-- (Guarded, so a missing trigger fails its own tests, not the whole file.)
create function pg_temp.floor_trigger(p_on boolean) returns void
language plpgsql as $$
begin
  if exists (select 1 from pg_trigger where tgname = 'affected_entries_version_floor'
                and tgrelid = 'public.affected_entries'::regclass) then
    execute format('alter table public.affected_entries %s trigger affected_entries_version_floor',
                   case when p_on then 'enable' else 'disable' end);
  end if;
end;
$$;
select pg_temp.floor_trigger(false);
insert into public.vendors (slug, name) values ('u212v', 'U212 Vendor');
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select c, 'since_2024', '{}', repeat('a', 64)
  from unnest(array['CVE-2099-0001', 'CVE-2099-0002', 'CVE-2099-0003', 'CVE-2099-0004', 'CVE-2099-0005']) c;
-- 0001 stale (1, two entries), 0002 stale (1), 0003 not an integer ('abc'),
-- 0004 current (3), 0005 newer (4).
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
select c, 'cna', 'U212 Vendor', 'Prod' || n, (select id from public.vendors where slug = 'u212v'), '[]', v, repeat('b', 64)
  from (values ('CVE-2099-0001', 1, '1'), ('CVE-2099-0001', 2, '1'), ('CVE-2099-0002', 1, '1'),
               ('CVE-2099-0003', 1, 'abc'), ('CVE-2099-0004', 1, '3'), ('CVE-2099-0005', 1, '4')) t (c, n, v);

-- ---------------------------------------------------- E8 / E9 queueing

select is(pg_temp.val($q$select public.queue_renormalize('3', 100)$q$), '3',
  'E8 queue_renormalize(3) queues the three stale CVEs (a CVE with two stale entries once; ''abc'' counts as stale)');
select is((select string_agg(dedup_key, ',' order by dedup_key) from public.jobs where kind = 'renormalize_cve'),
  'renormalize_cve:CVE-2099-0001,renormalize_cve:CVE-2099-0002,renormalize_cve:CVE-2099-0003',
  'E8 one job per stale CVE, keyed renormalize_cve:<cve_id>; current and newer CVEs are not queued');
select is((select payload::text from public.jobs where dedup_key = 'renormalize_cve:CVE-2099-0002'),
  '{"cve_id": "CVE-2099-0002", "normalizer_version": "3"}',
  'E10 the payload carries the CVE and the version it was queued for');
select is(pg_temp.val($q$select public.queue_renormalize('3', 100)$q$), '0',
  'E8 running the step again queues nothing');
select is((select count(*)::int from public.jobs where kind = 'renormalize_cve'), 3,
  'E8 and leaves three jobs');

-- A running job for a CVE also stops a second one being queued.
update public.jobs set status = 'running', attempts = 1, locked_until = now() + interval '5 minutes'
 where dedup_key = 'renormalize_cve:CVE-2099-0001';
select is(pg_temp.val($q$select public.queue_renormalize('3', 100)$q$), '0',
  'E8 a CVE whose job is running is not queued again');

-- Review r2 C5: a failed job for this version stops the CVE being queued again
-- (no fail-requeue loop); a failed job for an older version does not.
delete from public.jobs;
insert into public.jobs (kind, payload, dedup_key, status, attempts, finished_at)
values ('renormalize_cve', '{"cve_id": "CVE-2099-0001", "normalizer_version": "3"}', 'renormalize_cve:CVE-2099-0001', 'failed', 5, now()),
       ('renormalize_cve', '{"cve_id": "CVE-2099-0002", "normalizer_version": "2"}', 'renormalize_cve:CVE-2099-0002', 'failed', 5, now());
select is(pg_temp.val($q$select public.queue_renormalize('3', 100)$q$), '2',
  'r2 with failed jobs for CVE 0001 (version 3) and 0002 (version 2), queue_renormalize(3) queues two');
select is((select string_agg(dedup_key, ',' order by dedup_key) from public.jobs where kind = 'renormalize_cve' and status = 'pending'),
  'renormalize_cve:CVE-2099-0002,renormalize_cve:CVE-2099-0003',
  'r2 a failed job for this version blocks its CVE; a failed job for an older version does not');

-- Review r3 A2: a job for this version that failed only because a worker of
-- another version refused it (rolled back, then forward) never ran, so it does
-- not block. The text is the one worker/renormalize.ts throws.
delete from public.jobs;
insert into public.jobs (kind, payload, dedup_key, status, attempts, finished_at, last_error)
values ('renormalize_cve', '{"cve_id": "CVE-2099-0001", "normalizer_version": "3"}', 'renormalize_cve:CVE-2099-0001', 'failed', 5, now(),
        'renormalize_cve job for normalizer version 3, worker runs 2'),
       ('renormalize_cve', '{"cve_id": "CVE-2099-0002", "normalizer_version": "3"}', 'renormalize_cve:CVE-2099-0002', 'failed', 5, now(),
        'record CVE-2099-0002 cannot be re-normalised: invalid');
select is(pg_temp.val($q$select public.queue_renormalize('3', 100)$q$), '2',
  'r3 a version-mismatch failure for this version does not block its CVE; another failure does');
select is((select string_agg(dedup_key, ',' order by dedup_key) from public.jobs where kind = 'renormalize_cve' and status = 'pending'),
  'renormalize_cve:CVE-2099-0001,renormalize_cve:CVE-2099-0003',
  'r3 CVE 0001 (refused by a worker of version 2) is queued again; CVE 0002 (a real failure) is not');

-- E11 batches and resume.
delete from public.jobs;
select is(pg_temp.val($q$select public.queue_renormalize('3', 2)$q$), '2', 'E11 p_limit 2 queues two of three');
select is(pg_temp.val($q$select public.queue_renormalize('3', 2)$q$), '1', 'E11 the next call queues the remaining one (resumes)');
select is(pg_temp.val($q$select public.queue_renormalize('3', 2)$q$), '0', 'E11 and then nothing');
select is((select count(*)::int from public.jobs where kind = 'renormalize_cve'), 3, 'E11 three jobs in all, no duplicates');

-- Rollback safety: a worker at version 1 queues nothing for entries at 3 or 4.
delete from public.jobs;
select is(pg_temp.val($q$select public.queue_renormalize('1', 100)$q$), '1',
  'E8 a worker at version 1 queues only the non-integer entry (CVE 0003), never one for newer entries');

-- --------------------------------------------------------- E10 apply

delete from public.jobs;
select pg_temp.val($q$select public.queue_renormalize('3', 100)$q$);
create temp table t_claim (id bigint, attempts int, dedup_key text) on commit drop;
select pg_temp.val($q$insert into t_claim select id, attempts, dedup_key
                        from public.claim_jobs(10, interval '5 minutes', array['renormalize_cve'])
                        returning dedup_key$q$);

create function pg_temp.entries(p_version text) returns jsonb
language sql as $$
  select jsonb_build_array(jsonb_build_object(
    'container', 'cna', 'vendor_raw', 'U212 Vendor', 'product_raw', 'Prod1',
    'vendor_id', (select id from public.vendors where slug = 'u212v'), 'product_id', null,
    'default_status', 'unaffected', 'platforms', '[]'::jsonb, 'rules', '[]'::jsonb,
    'has_unparsed', false, 'exact_only', true, 'normalizer_version', p_version,
    'entry_sha256', repeat('c', 64)));
$$;

-- p_raw: the raw_sha256 the caller parsed (the setup stores repeat('a', 64)).
create function pg_temp.apply(p_cve text, p_attempts_delta int, p_version text, p_entries jsonb,
                              p_raw text default repeat('a', 64)) returns text
language plpgsql as $$
declare
  t record;
  r text;
begin
  select id, attempts into t from t_claim where dedup_key = 'renormalize_cve:' || p_cve;
  r := pg_temp.val(format('select public.renormalize_cve_apply(%s, %s, %L, %L, %L, %L::jsonb, ''[]''::jsonb)',
                          coalesce(t.id, -1), coalesce(t.attempts, 0) + p_attempts_delta, p_cve, p_version, p_raw, p_entries));
  -- A missing function is not a refusal: it must not satisfy a "refused" test.
  return case when r like 'ERR 42883%' then 'MISSING ' || r else r end;
end;
$$;

create function pg_temp.esnap(p_cve text) returns text
language sql as $$
  select coalesce(md5(string_agg(concat_ws('|', id, normalizer_version, entry_sha256, product_raw), ';' order by id)), '(none)')
    from public.affected_entries where cve_id = p_cve;
$$;

create temp table t_e1 as select pg_temp.esnap('CVE-2099-0001') h;

select is(pg_temp.apply('CVE-2099-0001', 0, '4', pg_temp.entries('4')) like 'ERR%', true,
  'E10 a version other than the job''s payload version is refused');
select is(pg_temp.esnap('CVE-2099-0001'), (select h from t_e1), 'E10 and changes no entry');
select is(pg_temp.apply('CVE-2099-0001', 0, '3', pg_temp.entries('2')) like 'ERR%', true,
  'E10 entries that do not carry p_version are refused');
select is(pg_temp.esnap('CVE-2099-0001'), (select h from t_e1), 'E10 and change no entry');
select is(pg_temp.apply('CVE-2099-0001', -1, '3', pg_temp.entries('3')) like 'ERR%', true,
  'E10 a stale claim token (attempts) is refused');
select is(pg_temp.esnap('CVE-2099-0001'), (select h from t_e1), 'E10 and changes no entry');

-- Review r1: the record changed since the worker read it (ingest stored another
-- raw): refused with 40001, so the retried job parses the new raw.
select is(left(pg_temp.apply('CVE-2099-0001', 0, '3', pg_temp.entries('3'), repeat('f', 64)), 9), 'ERR 40001',
  'r1 entries parsed from a raw that is no longer stored are refused with 40001');
select is(pg_temp.esnap('CVE-2099-0001'), (select h from t_e1), 'r1 and change no entry');

-- A job for a CVE whose entries are already at p_version (ingest rewrote them
-- after the job was queued): nothing to do, returns 0 without stamping (never
-- stamp twice, never go down). Review r1: not an error, which would leave a
-- failed job behind for a normal race.
insert into public.jobs (kind, payload, dedup_key, status, attempts, locked_until)
values ('renormalize_cve', '{"cve_id": "CVE-2099-0004", "normalizer_version": "3"}', 'renormalize_cve:CVE-2099-0004', 'running', 1, now() + interval '5 minutes');
insert into t_claim select id, attempts, dedup_key from public.jobs where dedup_key = 'renormalize_cve:CVE-2099-0004';
create temp table t_e4 as select pg_temp.esnap('CVE-2099-0004') h;
select is(pg_temp.apply('CVE-2099-0004', 0, '3', pg_temp.entries('3')), '0',
  'E10 a CVE whose stored entries are already at the version returns 0 (nothing to do)');
select is(pg_temp.esnap('CVE-2099-0004'), (select h from t_e4), 'E10 and changes no entry');

-- Review r1: a record descoped (or withdrawn) after the job was queued: nothing to do.
create temp table t_e2 as select pg_temp.esnap('CVE-2099-0002') h;
update public.cve_records set in_scope = 'none' where cve_id = 'CVE-2099-0002';
select is(pg_temp.apply('CVE-2099-0002', 0, '3', pg_temp.entries('3')), '0',
  'r1 a record no longer in scope returns 0 (nothing to do)');
select is(pg_temp.esnap('CVE-2099-0002'), (select h from t_e2), 'r1 and changes no entry');
update public.cve_records set in_scope = 'since_2024' where cve_id = 'CVE-2099-0002';

-- Happy path (E8, E9).
delete from public.jobs where dedup_key = 'renormalize_cve:CVE-2099-0004';
select is(pg_temp.apply('CVE-2099-0001', 0, '3', pg_temp.entries('3')), '1',
  'E8 apply returns the number of entries written');
select is((select count(*)::int from public.affected_entries where cve_id = 'CVE-2099-0001' and normalizer_version = '3'), 1,
  'E8 the CVE''s two old entries are replaced by the one new entry');
select is((select count(*)::int from public.jobs where kind = 'publish_vendor' and dedup_key = 'vendor:u212v' and status = 'pending'), 1,
  'E8 a changed vendor set queues publish_vendor, as ingest does');
select is(pg_temp.apply('CVE-2099-0002', 0, '3', pg_temp.entries('3')), '1', 'E9 second CVE re-normalised');
select is(pg_temp.apply('CVE-2099-0003', 0, '3', pg_temp.entries('3')), '1', 'E9 third CVE re-normalised');
select is(pg_temp.val($q$select public.queue_renormalize('3', 100)$q$), '0',
  'E9 after the jobs complete no entry has an old version and a second run queues nothing');

-- ------------------------------------------- review r3 C2: apply mutations
-- Each case below fails when the named part of renormalize_cve_apply is removed.

-- A running renormalize_cve job for p_cve at version 3, claimed (in t_claim).
create function pg_temp.running(p_cve text) returns void
language sql as $$
  insert into public.jobs (kind, payload, dedup_key, status, attempts, locked_until)
  values ('renormalize_cve', jsonb_build_object('cve_id', p_cve, 'normalizer_version', '3'),
          'renormalize_cve:' || p_cve, 'running', 1, now() + interval '5 minutes');
  insert into t_claim select id, attempts, dedup_key from public.jobs where dedup_key = 'renormalize_cve:' || p_cve;
$$;

insert into public.vendors (slug, name) values ('u212a', 'U212 Other');
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select c, 'since_2024', '{}', repeat('a', 64)
  from unnest(array['CVE-2099-0006', 'CVE-2099-0007', 'CVE-2099-0008', 'CVE-2099-0009']) c;
-- All at version 1; CVE 0006 names vendor u212a, the rest u212v.
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
select c, 'cna', 'U212', 'Prod' || n, (select id from public.vendors where slug = s), '[]', '1', repeat('b', 64)
  from (values ('CVE-2099-0006', 1, 'u212a'), ('CVE-2099-0007', 1, 'u212v'), ('CVE-2099-0008', 1, 'u212v'),
               ('CVE-2099-0009', 1, 'u212v'), ('CVE-2099-0009', 2, 'u212v')) t (c, n, s);
delete from public.jobs;
select pg_temp.running(c) from unnest(array['CVE-2099-0006', 'CVE-2099-0007', 'CVE-2099-0008', 'CVE-2099-0009']) c;

-- (a) The vendors named before the change get publish_vendor too: an entry that
-- moved from vendor u212a to u212v must republish u212a's file.
select is(pg_temp.apply('CVE-2099-0006', 0, '3', pg_temp.entries('3')), '1',
  'r3 a an entry that moves from vendor u212a to u212v is applied');
select is((select string_agg(dedup_key, ',' order by dedup_key) from public.jobs where kind = 'publish_vendor' and status = 'pending'),
  'vendor:u212a,vendor:u212v',
  'r3 a publish_vendor is queued for the vendor before (u212a) and after (u212v)');

-- (b) Issues are upserted as on ingest: one row, and a second apply bumps last_seen_at.
create function pg_temp.apply_issue(p_cve text) returns text
language plpgsql as $$
declare
  t record;
begin
  select id, attempts into t from t_claim where dedup_key = 'renormalize_cve:' || p_cve;
  return pg_temp.val(format(
    'select public.renormalize_cve_apply(%s, %s, %L, ''3'', repeat(''a'', 64), %L::jsonb, %L::jsonb)',
    t.id, t.attempts, p_cve, pg_temp.entries('3'),
    jsonb_build_array(jsonb_build_object('kind', 'unparsed_version', 'cve_id', p_cve,
      'vendor_raw', 'U212 Vendor', 'product_raw', 'Prod1', 'raw_value', 'r3-b-version'))));
end;
$$;
select is(pg_temp.apply_issue('CVE-2099-0007'), '1', 'r3 b apply with one issue writes the entry');
select is((select count(*)::int from public.ingest_issues where cve_id = 'CVE-2099-0007' and kind = 'unparsed_version'
                                                           and raw_value = 'r3-b-version'), 1,
  'r3 b the issue is stored in ingest_issues');
update public.ingest_issues set last_seen_at = now() - interval '1 day' where cve_id = 'CVE-2099-0007';
update public.affected_entries set normalizer_version = '1' where cve_id = 'CVE-2099-0007';
select is(pg_temp.apply_issue('CVE-2099-0007'), '1', 'r3 b a second apply (entries stale again) writes the entry');
select is((select count(*)::int from public.ingest_issues where cve_id = 'CVE-2099-0007' and kind = 'unparsed_version'), 1,
  'r3 b the second apply does not duplicate the issue');
select is((select (last_seen_at > now() - interval '1 hour')::text from public.ingest_issues
            where cve_id = 'CVE-2099-0007' and kind = 'unparsed_version'), 'true',
  'r3 b the second apply bumps its last_seen_at');

-- (c) A record withdrawn after the job was queued (still in scope): nothing to do.
update public.cve_records set state = 'withdrawn', withdrawn_at = now() where cve_id = 'CVE-2099-0008';
create temp table t_e8 as select pg_temp.esnap('CVE-2099-0008') h;
select is(pg_temp.apply('CVE-2099-0008', 0, '3', pg_temp.entries('3')), '0',
  'r3 c a record withdrawn since the job was queued returns 0');
select is(pg_temp.esnap('CVE-2099-0008'), (select h from t_e8), 'r3 c and changes no entry');

-- (d) Entries partly at the version and partly below: refused, nothing changed.
update public.affected_entries set normalizer_version = '3' where cve_id = 'CVE-2099-0009' and product_raw = 'Prod1';
create temp table t_e9 as select pg_temp.esnap('CVE-2099-0009') h;
select is(left(pg_temp.apply('CVE-2099-0009', 0, '3', pg_temp.entries('3')), 9), 'ERR 22023',
  'r3 d entries partly at the version (one at 3, one at 1) are refused with 22023');
select is(pg_temp.esnap('CVE-2099-0009'), (select h from t_e9), 'r3 d and change no entry');

-- --------------------------------------------- review r3 C1: version floor

select pg_temp.floor_trigger(true);
delete from public.affected_entries where cve_id like 'CVE-2099-%';
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, rules, normalizer_version, entry_sha256)
values ('CVE-2099-0001', 'cna', 'U212', 'F1', '[]', '2', repeat('b', 64));
select is(pg_temp.val($q$insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, rules, normalizer_version, entry_sha256)
                         values ('CVE-2099-0002', 'cna', 'U212', 'F2', '[]', '1', repeat('b', 64)) returning 'inserted'$q$) like 'ERR 22023%', true,
  'r3 floor an entry at version 1 next to a stored version 2 is refused with 22023 (an old bundle cannot write)');
select is((select count(*)::int from public.affected_entries where cve_id = 'CVE-2099-0002'), 0, 'r3 floor and nothing is written');
select is(pg_temp.val($q$insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, rules, normalizer_version, entry_sha256)
                         values ('CVE-2099-0002', 'cna', 'U212', 'F2', '[]', '2', repeat('b', 64)),
                                ('CVE-2099-0002', 'cna', 'U212', 'F3', '[]', 'abc', repeat('b', 64)) returning 'inserted'$q$), 'inserted',
  'r3 floor the same version, and a non-integer version, are written');
select is(pg_temp.val($q$insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, rules, normalizer_version, entry_sha256)
                         values ('CVE-2099-0003', 'cna', 'U212', 'F4', '[]', '10', repeat('b', 64)) returning 'inserted'$q$), 'inserted',
  'r3 floor a newer version is written (compared as integers: 10 > 2)');

-- ------------------------------------------------------- E12 ops_status

delete from public.jobs;
select pg_temp.mk('publish_vendor', 'o1', now() - interval '3 days');
select pg_temp.mk('publish_signals', 'o2', now() - interval '1 day');
select pg_temp.mk('renormalize_cve', 'o3', now() - interval '5 days');
select pg_temp.mk('publish_index', 'o4', now() - interval '1 day', 'done');
update public.jobs set created_at = run_after;
select ops.refresh_status();
-- From U3.7 (0022) the worker has a handler for every publish kind, so pending publish jobs are no longer held
-- (publish-release.sql R1 covers a kind with no handler).
select is(pg_temp.val($q$select held_jobs::text from public.ops_status$q$), '0',
  'E12 held_jobs counts pending jobs whose kind has no worker handler: none once U3.7 releases the publish kinds');
select is(pg_temp.val($q$select oldest_held_at::text from public.ops_status$q$), '(null)',
  'E12 oldest_held_at is null when no job is held');

-- ------------------------------------------------ E13 lock pattern, static

-- Two-session behaviour is checked by job-hold-concurrency.sh; here the code
-- must at least use the 0011 pattern.
-- The set_config call itself, not just the word (a comment would match that).
select is(pg_temp.val($q$select (prosrc ~* 'skip locked'
                                 and prosrc ~* $r$set_config\('lock_timeout', '100ms', true\)$r$)::text from pg_proc
                          where oid = to_regprocedure('public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb)')$q$), 'true',
  'E13 renormalize_cve_apply takes its row locks with SKIP LOCKED and a bounded lock_timeout');
select is(pg_temp.val($q$select (prosrc ~* 'skip locked')::text from pg_proc
                          where oid = to_regprocedure('public.queue_renormalize(text, integer)')$q$), 'true',
  'E13 queue_renormalize reads with SKIP LOCKED');

select * from finish();
rollback;
