-- Platform: scheduling extensions and the ops check role.
-- Schedules are added in Phase 1; this migration creates none.

-- pg_cron in pg_catalog (it creates its own `cron` schema), pg_net in
-- extensions (it creates its own `net` schema), as the Supabase docs show.
create extension if not exists pg_cron with schema pg_catalog;
create extension if not exists pg_net with schema extensions;

-- Accepted exception (checked locally 2026-11-25): Supabase's pg_net setup,
-- run as supabase_admin, grants usage on `net` to PUBLIC, anon and
-- authenticated, execute on net.http_get/http_post to anon and authenticated,
-- and PUBLIC execute on the other `net` functions (http_delete,
-- worker_restart, ...). postgres cannot revoke grants made by supabase_admin
-- (a revoke here only warns "no privileges could be revoked"), so they stay.
-- `net` is not an API-exposed schema, anon and authenticated cannot log in,
-- and ops can reach only those PUBLIC functions (http_delete queues outbound
-- requests), which is a residual risk if the ops password leaks.

-- ------------------------------------------------------------ ops role (D-58)

-- The daily ops check connects as this role through the session pooler and
-- reads the operations tables only. No password here: the maintainer sets it
-- by hand on the hosted project. Roles are cluster-wide, so create it only if
-- it is missing (a local `db reset` keeps roles). The attributes are stated
-- in full; `postgres` is not a superuser on Supabase and cannot alter them later.
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'ops') then
    create role ops with login noinherit nosuperuser nocreatedb nocreaterole noreplication nobypassrls;
  end if;
end;
$$;

grant usage on schema public to ops;
grant select on ingest_state, ingest_runs, ingest_issues, jobs, publish_log to ops;

-- RLS stays on with no other policies (D-42, 2026-11-25): a role without
-- BYPASSRLS reads zero rows unless a policy lets it, so the ops role gets
-- select-only policies on exactly its five tables.
create policy ops_select on ingest_state  for select to ops using (true);
create policy ops_select on ingest_runs   for select to ops using (true);
create policy ops_select on ingest_issues for select to ops using (true);
create policy ops_select on jobs          for select to ops using (true);
create policy ops_select on publish_log   for select to ops using (true);
