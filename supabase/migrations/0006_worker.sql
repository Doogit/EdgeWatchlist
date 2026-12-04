-- U1.5: worker job lifecycle (C8). The contract is pinned by
-- supabase/tests/worker-jobs.sql. Called by the `worker` Edge Function over RPC
-- as service_role only (anon, authenticated and PUBLIC have no EXECUTE).
-- All three are SECURITY INVOKER: they run with the caller's table rights.

-- p_attempts is the ownership token: the row's attempts as returned by
-- claim_jobs (which bumps it on every claim). A stale owner changes nothing.

-- Marks a running job done. Returns true if it was running and p_attempts
-- matches the current claim, else false.
create function complete_job(p_id bigint, p_attempts integer)
returns boolean
language plpgsql as $$
declare
  n integer;
begin
  update jobs
     set status = 'done',
         finished_at = now(),
         locked_until = null
   where id = p_id and status = 'running' and attempts = p_attempts;
  get diagnostics n = row_count;
  return n > 0;
end;
$$;

-- Records a failure of a running job and returns its new status, or null if it
-- was not running. attempts < max_attempts: back to 'pending' at now() + p_retry_in;
-- otherwise 'failed'. If a pending job with the same dedup_key exists, a retry
-- would be redundant: the job becomes 'done' with last_error 'superseded...'.
-- last_error is cut to 500 characters.
create function fail_job(p_id bigint, p_attempts integer, p_error text, p_retry_in interval)
returns text
language plpgsql as $$
declare
  j jobs%rowtype;
  dup bigint;
begin
  select * into j from jobs where id = p_id and status = 'running' and attempts = p_attempts for update;
  if not found then
    return null;
  end if;

  if j.attempts >= j.max_attempts then
    update jobs
       set status = 'failed',
           finished_at = now(),
           locked_until = null,
           last_error = left(p_error, 500)
     where id = p_id;
    return 'failed';
  end if;

  if j.dedup_key is not null then
    select id into dup from jobs
     where dedup_key = j.dedup_key and status = 'pending' and id <> p_id
     limit 1;
    if found then
      update jobs
         set status = 'done',
             finished_at = now(),
             locked_until = null,
             last_error = left('superseded by pending job ' || dup || '; last error: ' || coalesce(p_error, ''), 500)
       where id = p_id;
      return 'done';
    end if;
  end if;

  update jobs
     set status = 'pending',
         run_after = now() + p_retry_in,
         locked_until = null,
         last_error = left(p_error, 500)
   where id = p_id;
  return 'pending';
end;
$$;

-- Deletes done jobs finished more than p_older_than ago; returns the count.
-- Never touches pending, running or failed jobs.
create function purge_done_jobs(p_older_than interval default '7 days')
returns integer
language plpgsql as $$
declare
  n integer;
begin
  delete from jobs
   where status = 'done' and finished_at < now() - p_older_than;
  get diagnostics n = row_count;
  return n;
end;
$$;

revoke all on function complete_job(bigint, integer)                  from public, anon, authenticated;
revoke all on function fail_job(bigint, integer, text, interval)      from public, anon, authenticated;
revoke all on function purge_done_jobs(interval)                      from public, anon, authenticated;
grant execute on function complete_job(bigint, integer)               to service_role;
grant execute on function fail_job(bigint, integer, text, interval)   to service_role;
grant execute on function purge_done_jobs(interval)                   to service_role;
