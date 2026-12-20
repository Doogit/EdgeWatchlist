-- U7.3e custom_login_roles column and shared allow-list (pgTAP, run by `supabase test db`).
-- Spec for 0030_ops_login_roles.sql (ops-status 1.6, additive, D-47/D-58 panel 2026-12-20):
--   ops.allowed_login_roles()  text[], language sql immutable set search_path = '', security invoker,
--                              revoked from public, anon, authenticated, service_role.
--   public.ops_status.custom_login_roles  integer NOT NULL (no default), check >= 0.
--   ops.refresh_status() counts pg_catalog.pg_roles rows with rolcanlogin outside ops.allowed_login_roles().
-- Rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(13);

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

create function pg_temp.state(q text) returns text
language plpgsql as $$
begin
  execute q;
  return 'ok';
exception when others then
  return sqlstate;
end;
$$;

create function pg_temp.attempt(r text, q text) returns text
language plpgsql as $$
declare
  s text := 'ok';
begin
  execute format('set local role %I', r);
  begin
    execute q;
  exception when others then
    s := sqlstate;
  end;
  execute 'reset role';
  return s;
end;
$$;

select is(
  pg_temp.val($q$select column_name || ' ' || data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '(none)')
                   from information_schema.columns
                  where table_schema = 'public' and table_name = 'ops_status'
                    and column_name = 'custom_login_roles'$q$),
  'custom_login_roles integer NO (none)',
  'L1 custom_login_roles exists as non-nullable integer with no default');

select is(
  pg_temp.state($q$update public.ops_status set custom_login_roles = -1$q$),
  '23514',
  'L2 custom_login_roles refuses negative values (check violation)');

select is(
  pg_temp.state($q$update public.ops_status set custom_login_roles = null$q$),
  '23502',
  'L2b custom_login_roles refuses null (not-null violation)');

select isnt(to_regprocedure('ops.allowed_login_roles()')::text, null,
  'L3 ops.allowed_login_roles() exists');

select is(
  pg_temp.val($q$select p.provolatile::text || ' ' || p.prosecdef::text || ' ' || coalesce(array_to_string(p.proconfig, ','), '')
                   from pg_catalog.pg_proc p
                  where p.oid = 'ops.allowed_login_roles()'::regprocedure$q$),
  'i false search_path=""',
  'L4 ops.allowed_login_roles() is immutable, security invoker, with empty search_path');

select is(
  pg_temp.val($q$select string_agg(r || ' ' || has_function_privilege(r, 'ops.allowed_login_roles()', 'execute'), ', ' order by r)
                   from (values ('anon'), ('authenticated'), ('service_role')) r (r)$q$),
  'anon false, authenticated false, service_role false',
  'L5 anon, authenticated and service_role cannot execute ops.allowed_login_roles()');

select is(
  pg_temp.val($q$select count(*)::text
                   from pg_proc p
                  cross join lateral aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
                  where p.oid = 'ops.allowed_login_roles()'::regprocedure
                    and a.privilege_type = 'EXECUTE' and a.grantee = 0$q$),
  '0',
  'L6 ops.allowed_login_roles() is not executable by PUBLIC (ACL)');

select ok(
  pg_temp.val($q$select (ops.allowed_login_roles() @> array[
    'authenticator', 'cli_login_postgres', 'pgbouncer', 'postgres', 'supabase_admin', 'supabase_auth_admin',
    'supabase_etl_admin', 'supabase_functions_admin', 'supabase_read_only_user', 'supabase_replication_admin',
    'supabase_storage_admin'
  ]::text[] and cardinality(ops.allowed_login_roles()) = 11)::text$q$) = 'true',
  'L7 ops.allowed_login_roles() holds the 11 Supabase-managed LOGIN roles');

select lives_ok('select ops.refresh_status()', 'L8 ops.refresh_status() runs as postgres');

select is(
  pg_temp.val('select custom_login_roles::text from public.ops_status'),
  '0',
  'L9 local stack has 0 LOGIN roles outside ops.allowed_login_roles()');

select is(
  pg_temp.state('create role ew_u73e_planted_login login') || ' ' ||
  pg_temp.state('create role ew_u73e_planted_nologin nologin') || ' ' ||
  pg_temp.state('select ops.refresh_status()') || ' ' ||
  pg_temp.val('select custom_login_roles::text from public.ops_status'),
  'ok ok ok 1',
  'L10 a planted LOGIN role outside the allow-list raises custom_login_roles to 1; a NOLOGIN role is not counted (rolled back)');

select is(
  pg_temp.attempt('anon', 'select custom_login_roles from public.ops_status') || ' ' ||
  pg_temp.attempt('authenticated', 'select custom_login_roles from public.ops_status') || ' ' ||
  pg_temp.attempt('service_role', 'select custom_login_roles from public.ops_status'),
  '42501 42501 ok',
  'L11 anon and authenticated cannot select custom_login_roles (42501); service_role can');

select is(
  pg_temp.val($q$select string_agg(r || ' ' || has_function_privilege(r, 'ops.refresh_status()', 'execute'), ', ' order by r)
                   from (values ('anon'), ('authenticated'), ('service_role')) r (r)$q$),
  'anon false, authenticated false, service_role false',
  'L12 ops.refresh_status() stays unexecutable by anon, authenticated and service_role');

select * from finish();
rollback;
