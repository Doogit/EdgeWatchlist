-- U7.10 disk columns of the ops-status snapshot (pgTAP, run by `supabase test db`). Spec for 0028_ops_disk.sql,
-- which adds to public.ops_status (ops-status 1.5):
--   database_bytes   the sum of pg_database_size over every database
--   wal_bytes        the sum of pg_ls_waldir() sizes (pg_wal)
-- Both bigint, nullable (null = not measured; the ops check fails on null). Read by ops.refresh_status() as postgres.
-- Rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(11);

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

-- Runs q as role r and returns 'ok' or the SQLSTATE it raised.
create function pg_temp.attempt(r text, q text) returns text
language plpgsql as $$
declare
  state text := 'ok';
begin
  execute format('set local role %I', r);
  begin
    execute q;
  exception when others then
    state := sqlstate;
  end;
  execute 'reset role';
  return state;
end;
$$;

select is(
  pg_temp.val($q$select string_agg(column_name || ' ' || data_type || ' ' || is_nullable, ', ' order by column_name)
                   from information_schema.columns
                  where table_schema = 'public' and table_name = 'ops_status'
                    and column_name in ('database_bytes', 'wal_bytes')$q$),
  'database_bytes bigint YES, wal_bytes bigint YES',
  'D1 both disk columns exist as nullable bigint');

select lives_ok('select ops.refresh_status()', 'D2 ops.refresh_status() runs as postgres');

select is(
  pg_temp.val('select (database_bytes is not null and wal_bytes is not null)::text from public.ops_status'),
  'true', 'D3 after a refresh both columns are measured (not null)');

select is(
  pg_temp.val('select (database_bytes >= pg_database_size(current_database()))::text from public.ops_status'),
  'true', 'D4 database_bytes covers at least the current database');

select is(
  pg_temp.val('select (wal_bytes > 0)::text from public.ops_status'),
  'true', 'D5 wal_bytes is positive (pg_wal always holds a segment)');

select is(
  pg_temp.val($q$select string_agg(r || ' ' || c || ' ' || has_column_privilege(r, 'public.ops_status', c, 'select'), ', ' order by r, c)
                   from (values ('anon'), ('authenticated')) r (r)
                  cross join (values ('database_bytes'), ('wal_bytes')) c (c)$q$),
  'anon database_bytes false, anon wal_bytes false, authenticated database_bytes false, authenticated wal_bytes false',
  'D6 anon and authenticated have no select privilege on the new columns');

select is(
  pg_temp.attempt('anon', 'select database_bytes, wal_bytes from public.ops_status') || ' ' ||
  pg_temp.attempt('authenticated', 'select database_bytes, wal_bytes from public.ops_status'),
  '42501 42501', 'D7 a real select of the new columns is refused as anon and authenticated (42501)');

select is(pg_temp.attempt('service_role', 'select database_bytes, wal_bytes from public.ops_status'), 'ok',
  'D8 service_role can select the new columns (the ops-status function''s read)');

select is(
  pg_temp.val($q$select string_agg(r || ' ' || has_function_privilege(r, 'ops.refresh_status()', 'execute'), ', ' order by r)
                   from (values ('anon'), ('authenticated'), ('service_role')) r (r)$q$),
  'anon false, authenticated false, service_role false',
  'D9 the refresh function stays unexecutable by anon, authenticated and service_role');

-- The WAL read needs pg_monitor (or superuser) of the role the security definer function runs as (review r1).
select is((select p.proowner::regrole::text from pg_catalog.pg_proc p where p.oid = 'ops.refresh_status()'::regprocedure),
  'postgres', 'D10 ops.refresh_status() is owned by postgres, so it runs as postgres');
select ok(pg_catalog.pg_has_role('postgres', 'pg_monitor', 'member'),
  'D11 postgres is a member of pg_monitor, which pg_ls_waldir() needs; nothing is granted here');

select * from finish();
rollback;
