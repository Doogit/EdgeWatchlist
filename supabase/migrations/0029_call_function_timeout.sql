-- U7.11: timeouts after the Pro plan's 400 s Edge Function wall clock (D-44).
-- supabase/tests/function-auth.sql is the spec.
--
-- ops.call_function queued its pg_net POST with a 155 s timeout, sized for the
-- 150 s Free wall clock (0004). On Pro a function may run up to 400 s, so a run
-- of 155-400 s that succeeded showed in ops.function_failures as timed out.
-- The timeout is now 405 s: the wall clock plus the same 5 s margin as before.
-- ops.function_failures itself is unchanged: with this timeout a timed_out row
-- again means the function outran its wall clock.
--
-- The ingest_state lock (0007, 0010: now() + 160 s) is unchanged. The 400 s
-- wall clock no longer bounds an ingest run; each ingest function's own
-- deadline does (its worst case is at most 145 s, tests R6b, D1-H9a and T1),
-- and that keeps a run inside the 160 s lock.
--
-- create or replace keeps the owner and the ACL that 0004 set (no grants).

create or replace function ops.call_function(p_function text, p_body jsonb default '{}'::jsonb)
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
    timeout_milliseconds := 405000);
end;
$$;
