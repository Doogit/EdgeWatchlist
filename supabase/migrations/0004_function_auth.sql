-- U1.3: Edge Function auth and schedule helpers (C20, C21).
--
-- pg_cron calls each Edge Function through ops.call_function, which sends a
-- shared secret in the x-edge-secret header (checked by
-- supabase/functions/_shared/auth.ts). Two Vault secrets hold what it needs:
--   * edge_function_secret    the shared secret (EDGE_FUNCTION_SECRET in the
--                             functions' environment);
--   * edge_function_base_url  the project URL, e.g. http://127.0.0.1:54321
--                             locally, so this migration works on the local
--                             stack and on hosted without edits.
-- Both are read at call time, so cron.job holds only
-- `select ops.call_function('<name>')`: never the secret, the header or the URL.
-- A missing, empty or whitespace-only secret raises P0002 naming the Vault
-- secret, never its value. Rotate the Vault edge_function_secret and the
-- function secret EDGE_FUNCTION_SECRET together, or every call gets a 401.
--
-- Every function called this way must turn off the gateway's JWT check
-- (`[functions.<name>] verify_jwt = false` in config.toml, or deploy with
-- --no-verify-jwt): the cron call carries no Authorization header, so the
-- shared secret is the only control.
--
-- Schema ops is internal. It is not in the Data API's exposed schemas
-- (config.toml) and must never be: its functions touch `net`, and 0002 requires
-- a new decision for any exposed function that does. pg_cron runs as postgres,
-- so no API role (not even service_role) gets usage or execute here.
--
-- No schedule is registered here. Each function unit registers its own with
-- ops.register_schedule (disabled by default) and enables it after deploy.
--
-- Accepted exception (D-58, same as 0002): while a request is queued, the secret
-- sits in net.http_request_queue.headers, which PUBLIC can read. pg_net deletes
-- the row once the request is sent.
--
-- The pg_net timeout is 155 s: a function may use its full 150 s wall clock, and
-- a shorter timeout would make function_failures report false timeouts.
--
-- ops.function_failures defaults to the last 6 hours because pg_net.ttl (default
-- 6 hours) deletes older responses: a reader must sample within that window or
-- keep the counts itself. Reading it for alerts is U1.8's job. It is postgres
-- only, and a public wrapper would touch `net`, so it needs a DECISIONS line first.

create schema ops;
revoke all on schema ops from public, anon, authenticated, service_role;

-- Queues a POST to <edge_function_base_url>/functions/v1/<p_function> and
-- returns the pg_net request id.
create function ops.call_function(p_function text, p_body jsonb default '{}'::jsonb)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_secret text;
  v_base   text;
begin
  if p_function is null or p_function !~ '^[a-z0-9][a-z0-9-]*$' then
    raise exception 'invalid function name' using errcode = '22023';
  end if;

  select s.decrypted_secret into v_secret
    from vault.decrypted_secrets s where s.name = 'edge_function_secret';
  if v_secret is null or pg_catalog.btrim(v_secret) = '' then
    raise exception 'Vault secret edge_function_secret is missing or blank' using errcode = 'P0002';
  end if;

  select s.decrypted_secret into v_base
    from vault.decrypted_secrets s where s.name = 'edge_function_base_url';
  if v_base is null or pg_catalog.btrim(v_base) = '' then
    raise exception 'Vault secret edge_function_base_url is missing or blank' using errcode = 'P0002';
  end if;

  return net.http_post(
    url := pg_catalog.rtrim(v_base, '/') || '/functions/v1/' || p_function,
    body := p_body,
    headers := pg_catalog.jsonb_build_object(
      'Content-Type', 'application/json',
      'x-edge-secret', v_secret),
    timeout_milliseconds := 155000);
end;
$$;

-- Creates or updates the cron job p_job_name to call p_function on p_schedule
-- and returns the jobid (cron.schedule upserts by name). A new job is disabled
-- unless p_active is true. An existing job keeps its active flag unless p_active
-- is given, so a unit re-running its registration does not switch a live
-- schedule off (or on).
create function ops.register_schedule(
  p_job_name text, p_schedule text, p_function text, p_active boolean default null)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_exists boolean;
  v_jobid  bigint;
begin
  if p_job_name is null or pg_catalog.btrim(p_job_name) = '' then
    raise exception 'invalid job name' using errcode = '22023';
  end if;
  if p_function is null or p_function !~ '^[a-z0-9][a-z0-9-]*$' then
    raise exception 'invalid function name' using errcode = '22023';
  end if;

  select exists (
    select 1 from cron.job j
     where j.jobname = p_job_name and j.username = current_user)
    into v_exists;

  v_jobid := cron.schedule(p_job_name, p_schedule,
    pg_catalog.format('select ops.call_function(%L)', p_function));
  if not v_exists then
    perform cron.alter_job(v_jobid, active := coalesce(p_active, false));
  elsif p_active is not null then
    perform cron.alter_job(v_jobid, active := p_active);
  end if;
  return v_jobid;
end;
$$;

-- pg_net responses since now() - p_since that timed out, errored or were not 2xx.
create function ops.function_failures(p_since interval default '6 hours')
returns table (id bigint, status_code int, error_msg text, created timestamptz)
language sql
stable
security definer
set search_path = ''
as $$
  select r.id, r.status_code, r.error_msg, r.created
    from net._http_response r
   where r.created >= pg_catalog.now() - p_since
     and (r.timed_out
          or r.error_msg is not null
          or r.status_code is null
          or r.status_code not between 200 and 299)
   order by r.id;
$$;

revoke all on function ops.call_function(text, jsonb)                     from public, anon, authenticated, service_role;
revoke all on function ops.register_schedule(text, text, text, boolean)   from public, anon, authenticated, service_role;
revoke all on function ops.function_failures(interval)                    from public, anon, authenticated, service_role;
