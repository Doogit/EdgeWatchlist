-- U1.5: worker job lifecycle (C8). STUB from the test stage: every body raises
-- 'not implemented'; the build stage fills them in. The contract is pinned by
-- supabase/tests/worker-jobs.sql. Called by the `worker` Edge Function over RPC
-- as service_role only (anon, authenticated and PUBLIC have no EXECUTE).

-- Marks a running job done. Returns true if it was running, else false.
create function complete_job(p_id bigint)
returns boolean
language plpgsql as $$
begin
  raise exception 'not implemented';
end;
$$;

-- Records a failure of a running job and returns its new status, or null if it
-- was not running. attempts < max_attempts: back to 'pending' at now() + p_retry_in;
-- otherwise 'failed'. If a pending job with the same dedup_key exists, a retry
-- would be redundant: the job becomes 'done' with last_error 'superseded...'.
-- last_error is cut to 500 characters.
create function fail_job(p_id bigint, p_error text, p_retry_in interval)
returns text
language plpgsql as $$
begin
  raise exception 'not implemented';
end;
$$;

-- Deletes done jobs finished more than p_older_than ago; returns the count.
-- Never touches pending, running or failed jobs.
create function purge_done_jobs(p_older_than interval default '7 days')
returns integer
language plpgsql as $$
begin
  raise exception 'not implemented';
end;
$$;

revoke all on function complete_job(bigint)               from public, anon, authenticated;
revoke all on function fail_job(bigint, text, interval)   from public, anon, authenticated;
revoke all on function purge_done_jobs(interval)          from public, anon, authenticated;
grant execute on function complete_job(bigint)            to service_role;
grant execute on function fail_job(bigint, text, interval) to service_role;
grant execute on function purge_done_jobs(interval)       to service_role;
