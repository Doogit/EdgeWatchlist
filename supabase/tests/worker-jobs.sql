-- U1.5 worker job lifecycle (pgTAP, run by `supabase test db`). Covers claim_jobs
-- (0001, review C8) and complete_job, fail_job, purge_done_jobs (0006). Rolled
-- back. Calls to the 0006 functions go through pg_temp.val so a failure of one
-- (e.g. 'not implemented', P0001) does not abort the transaction.
-- Note: true two-session concurrency cannot run in one pgTAP session; C1 checks
-- the observable guarantee (sequential claims never overlap) and the SKIP
-- LOCKED clause is in claim_jobs itself.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(38);

-- Runs a scalar query and returns it as text, or 'ERR <sqlstate> <message>'.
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

-- Inserts a job and returns its id.
create function pg_temp.mkjob(
  p_status text default 'pending', p_attempts int default 0, p_max int default 5,
  p_run_after timestamptz default '-infinity', p_locked timestamptz default null,
  p_dedup text default null, p_finished timestamptz default null) returns bigint
language sql as $$
  insert into public.jobs (kind, payload, status, attempts, max_attempts, run_after, locked_until, dedup_key, finished_at)
  values ('publish_vendor', '{}', p_status, p_attempts, p_max, p_run_after, p_locked, p_dedup, p_finished)
  returning id;
$$;

create temp table t_ids (name text primary key, id bigint);

-- ------------------------------------------------------- R1: stale owner
-- The ownership token is the attempts value claim_jobs returned (it bumps
-- attempts on every claim). A caller whose lease expired and whose job was
-- reclaimed holds an old token: its complete_job / fail_job change nothing.
-- Runs first, on an empty jobs table, so claim_jobs can only take these two.
-- Both leave nothing claimable behind (r1a done, r1b pending a day out).
insert into t_ids values ('r1a', pg_temp.mkjob()), ('r1b', pg_temp.mkjob());
create temp table t_r1_first as select id, attempts from public.claim_jobs(2, interval '5 minutes', array['publish_vendor']);
update public.jobs set locked_until = now() - interval '1 minute' where id in (select id from t_r1_first);
create temp table t_r1_second as select id, attempts from public.claim_jobs(2, interval '7 minutes', array['publish_vendor']);
select is((select string_agg(f.attempts || '>' || s.attempts, ',' order by i.name)
             from t_ids i join t_r1_first f using (id) join t_r1_second s using (id)
            where i.name in ('r1a', 'r1b')),
  '1>2,1>2', 'R1 setup: both jobs claimed with token 1, leases expired, reclaimed with token 2');

select is(pg_temp.val(format('select public.complete_job(%s, 1)', (select id from t_ids where name = 'r1a'))),
  'false', 'R1a complete_job with the old token (attempts 1) returns false');
select is(pg_temp.val(format($q$select public.fail_job(%s, 1, 'stale', interval '1 minute')$q$,
                             (select id from t_ids where name = 'r1a'))),
  '(null)', 'R1b fail_job with the old token returns null');
select ok((select status = 'running' and attempts = 2 and locked_until = now() + interval '7 minutes'
              and last_error is null and finished_at is null
            from public.jobs where id = (select id from t_ids where name = 'r1a')),
  'R1c after the old token''s calls the job is still running with attempts 2 and the new lease');
select is(pg_temp.val(format('select public.complete_job(%s, 2)', (select id from t_ids where name = 'r1a'))),
  'true', 'R1d complete_job with the current token returns true');
select is((select status from public.jobs where id = (select id from t_ids where name = 'r1a')),
  'done', 'R1e the current token''s complete_job marks the job done');
select is(pg_temp.val(format('select public.complete_job(%s, 1)', (select id from t_ids where name = 'r1b'))),
  'false', 'R1f complete_job with the old token on a reclaimed job returns false');
select is(pg_temp.val(format($q$select public.fail_job(%s, 2, 'boom', interval '1 day')$q$,
                             (select id from t_ids where name = 'r1b'))),
  'pending', 'R1g fail_job with the current token returns pending');
select ok((select status = 'pending' and last_error = 'boom' and attempts = 2
            from public.jobs where id = (select id from t_ids where name = 'r1b')),
  'R1h the current token''s fail_job sets the job pending with last_error');

-- --------------------------------------------------------------- claim_jobs

-- C1: two claims of one job each never overlap.
create temp table t_claim (n int, id bigint);
do $$ begin perform pg_temp.mkjob(), pg_temp.mkjob(), pg_temp.mkjob(); end $$;
insert into t_claim select 1, id from public.claim_jobs(1, interval '5 minutes', array['publish_vendor']);
insert into t_claim select 2, id from public.claim_jobs(1, interval '5 minutes', array['publish_vendor']);
select isnt((select id from t_claim where n = 1), (select id from t_claim where n = 2),
  'C1 two claims of one job each take different jobs');
select is((select count(*)::int from public.claim_jobs(5, interval '5 minutes', array['publish_vendor'])), 1,
  'C1b a third claim gets only the one job left, not the two already leased');
select is((select count(*)::int from public.claim_jobs(5, interval '5 minutes', array['publish_vendor'])), 0,
  'C1c a fourth claim gets nothing while every lease is live');

-- C2: a lease that expires on the last attempt fails the job.
insert into t_ids values
  ('last_expired', pg_temp.mkjob('running', 2, 2, now() - interval '1 hour', now() - interval '1 minute')),
  ('last_live',    pg_temp.mkjob('running', 2, 2, now() - interval '1 hour', now() + interval '10 minutes'));
do $$ begin perform count(*) from public.claim_jobs(10, interval '5 minutes', array['publish_vendor']); end $$;
select is((select status || ' / ' || coalesce(last_error, '') from public.jobs
            where id = (select id from t_ids where name = 'last_expired')),
  'failed / lease expired on last attempt',
  'C2 a job whose lease expires on its last attempt becomes failed');
select is((select status from public.jobs where id = (select id from t_ids where name = 'last_live')),
  'running', 'C2b a last-attempt job with a live lease stays running');

-- C3: dedup holder blocks a pending duplicate.
insert into t_ids values
  ('live_holder', pg_temp.mkjob('running', 1, 5, now() - interval '1 hour', now() + interval '10 minutes', 'k-live')),
  ('live_dup',    pg_temp.mkjob('pending', 0, 5, '-infinity', null, 'k-live')),
  ('exp_holder',  pg_temp.mkjob('running', 1, 5, now() - interval '1 hour', now() - interval '1 minute', 'k-exp')),
  ('exp_dup',     pg_temp.mkjob('pending', 0, 5, '-infinity', null, 'k-exp'));
create temp table t_got as select id from public.claim_jobs(10, interval '5 minutes', array['publish_vendor']);
select is((select status from public.jobs where id = (select id from t_ids where name = 'live_dup')),
  'pending', 'C3 a pending duplicate is not claimed while its dedup key holds a live lease');
select ok(not exists (select 1 from t_got where id = (select id from t_ids where name = 'exp_dup'))
      and exists (select 1 from t_got where id = (select id from t_ids where name = 'exp_holder')),
  'C3b with an expired holder, the holder is reclaimed first and the duplicate waits');

-- C4: the reserved selftest job (dedup_key prefix anon-check-selftest-, max_attempts 1)
-- is claimed once; after its lease expires it fails and is not claimed again.
insert into t_ids values
  ('selftest', pg_temp.mkjob('running', 1, 1, '-infinity', now() - interval '1 minute', 'anon-check-selftest-u15'));
do $$ begin perform count(*) from public.claim_jobs(10, interval '5 minutes', array['publish_vendor']); end $$;
select is((select status from public.jobs where id = (select id from t_ids where name = 'selftest')),
  'failed', 'C4 a leftover selftest job fails on lease expiry and is never reclaimed');

-- ------------------------------------------------------------- complete_job

insert into t_ids values
  ('run1',  pg_temp.mkjob('running', 1, 5, now(), now() + interval '5 minutes')),
  ('pend1', pg_temp.mkjob('pending', 0, 5, now() + interval '1 day'));
select is(pg_temp.val(format('select public.complete_job(%s, 1)', (select id from t_ids where name = 'run1'))),
  'true', 'D1 complete_job on a running job returns true');
select is((select status || ' / ' || (finished_at is not null)::text from public.jobs
            where id = (select id from t_ids where name = 'run1')),
  'done / true', 'D1b the job is done with finished_at set');
select is(pg_temp.val(format('select public.complete_job(%s, 0)', (select id from t_ids where name = 'pend1'))),
  'false', 'D2 complete_job on a pending job returns false');
select is((select status from public.jobs where id = (select id from t_ids where name = 'pend1')),
  'pending', 'D2b a pending job is left pending');
select is(pg_temp.val('select public.complete_job(-1, 1)'), 'false', 'D3 complete_job on an unknown id returns false');

-- ----------------------------------------------------------------- fail_job

insert into t_ids values
  ('f_retry', pg_temp.mkjob('running', 1, 5, now(), now() + interval '5 minutes')),
  ('f_last',  pg_temp.mkjob('running', 5, 5, now(), now() + interval '5 minutes')),
  ('f_sup_a', pg_temp.mkjob('running', 1, 5, now(), now() + interval '5 minutes', 'k-sup')),
  ('f_sup_b', pg_temp.mkjob('pending', 0, 5, now() + interval '1 day', null, 'k-sup')),
  ('f_pend',  pg_temp.mkjob('pending', 0, 5, now() + interval '1 day')),
  ('f_long',  pg_temp.mkjob('running', 1, 5, now(), now() + interval '5 minutes'));

select is(pg_temp.val(format($q$select public.fail_job(%s, 1, 'boom', interval '10 minutes')$q$,
                             (select id from t_ids where name = 'f_retry'))),
  'pending', 'F1 fail_job under the attempt cap returns pending');
select ok((select status = 'pending' and last_error = 'boom' and locked_until is null
              and run_after > now() + interval '9 minutes' and run_after <= now() + interval '10 minutes'
              and attempts = 1
            from public.jobs where id = (select id from t_ids where name = 'f_retry')),
  'F1b the retry is pending at now()+10 minutes with last_error set, lease cleared, attempts kept');

-- F2 and F5: the call and the row check are separate statements, because a
-- subquery in the calling statement sees the row as it was before the call.
select is(pg_temp.val(format($q$select public.fail_job(%s, 5, 'boom', interval '10 minutes')$q$,
                             (select id from t_ids where name = 'f_last'))),
  'failed', 'F2 fail_job on the last attempt returns failed');
select is((select status || ' / ' || last_error || ' / ' || (finished_at is not null)::text from public.jobs
            where id = (select id from t_ids where name = 'f_last')),
  'failed / boom / true', 'F2b the last-attempt job is failed with last_error and finished_at set');

select is(pg_temp.val(format($q$select public.fail_job(%s, 1, 'boom', interval '10 minutes')$q$,
                             (select id from t_ids where name = 'f_sup_a'))),
  'done', 'F3 a retry that would duplicate a pending job with the same dedup_key becomes done (superseded)');

select is(pg_temp.val(format($q$select public.fail_job(%s, 0, 'boom', interval '10 minutes')$q$,
                             (select id from t_ids where name = 'f_pend'))),
  '(null)', 'F4 fail_job on a job that is not running returns null');
select is((select status || ' / ' || coalesce(last_error, '(null)') from public.jobs
            where id = (select id from t_ids where name = 'f_pend')),
  'pending / (null)', 'F4b the job that was not running is unchanged');

select is(pg_temp.val(format($q$select public.fail_job(%s, 1, repeat('x', 2000), interval '1 minute')$q$,
                             (select id from t_ids where name = 'f_long'))),
  'pending', 'F5 fail_job with a 2000-character error returns pending');
select is((select length(last_error) from public.jobs where id = (select id from t_ids where name = 'f_long')),
  500, 'F5b last_error is cut to 500 characters');

-- -------------------------------------------------------------- purge_done_jobs

insert into t_ids values
  ('old_done',   pg_temp.mkjob('done', 1, 5, now(), null, null, now() - interval '30 days')),
  ('new_done',   pg_temp.mkjob('done', 1, 5, now(), null, null, now() - interval '1 day')),
  ('old_failed', pg_temp.mkjob('failed', 5, 5, now(), null, null, now() - interval '30 days')),
  ('old_pend',   pg_temp.mkjob('pending', 0, 5, now() - interval '30 days')),
  ('old_run',    pg_temp.mkjob('running', 1, 5, now() - interval '30 days', now() + interval '5 minutes'));
-- Everything done so far in this file (D1, F3) is finished just now and is kept.
select is(pg_temp.val($q$select public.purge_done_jobs('7 days')$q$), '1',
  'P1 purge_done_jobs returns the number of done jobs older than the cutoff');
select ok(not exists (select 1 from public.jobs where id = (select id from t_ids where name = 'old_done'))
      and exists (select 1 from public.jobs where id = (select id from t_ids where name = 'new_done')),
  'P1b the old done job is deleted and the recent done job is kept');
select is((select count(*)::int from public.jobs
            where id in (select id from t_ids where name in ('old_failed', 'old_pend', 'old_run'))),
  3, 'P2 old failed, pending and running jobs are never purged');

-- Default cutoff is 7 days: a done job 8 days old goes, one 6 days old stays.
insert into t_ids values
  ('d8', pg_temp.mkjob('done', 1, 5, now(), null, null, now() - interval '8 days')),
  ('d6', pg_temp.mkjob('done', 1, 5, now(), null, null, now() - interval '6 days'));
do $$ begin perform pg_temp.val('select public.purge_done_jobs()'); end $$;
select is((select count(*)::int from public.jobs where id in (select id from t_ids where name in ('d8', 'd6'))),
  1, 'P3 the default cutoff is 7 days');

-- --------------------------------------------------------------------- access

-- Through pg_temp.val, so a missing signature is a failed test, not an abort.
select is(pg_temp.val($q$select count(*)
             from (values ('public.complete_job(bigint, integer)'), ('public.fail_job(bigint, integer, text, interval)'),
                          ('public.purge_done_jobs(interval)')) f (sig)
            cross join (values ('anon'), ('authenticated')) r (role)
            where has_function_privilege(r.role, f.sig, 'execute')$q$),
  '0', 'A1 anon and authenticated have no EXECUTE on the three new functions');
select is(pg_temp.val($q$select bool_and(has_function_privilege('service_role', f.sig, 'execute')
                           and not has_function_privilege('public', f.sig, 'execute'))
             from (values ('public.complete_job(bigint, integer)'), ('public.fail_job(bigint, integer, text, interval)'),
                          ('public.purge_done_jobs(interval)')) f (sig)$q$),
  'true', 'A2 service_role has EXECUTE and PUBLIC has none');
-- The old one-token-less signatures must not survive beside the new ones.
select is(pg_temp.val($q$select (to_regprocedure('public.complete_job(bigint)') is null
                            and to_regprocedure('public.fail_job(bigint, text, interval)') is null)::text$q$),
  'true', 'R1i the token-less complete_job(bigint) and fail_job(bigint, text, interval) do not exist');

select * from finish();
rollback;
