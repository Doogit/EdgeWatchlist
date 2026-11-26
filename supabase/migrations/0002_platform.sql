-- Platform: scheduling extensions. Schedules are added in Phase 1; this
-- migration creates none. There is no ops login role (D-42 and D-58, dated
-- 2026-11-26): the ops check reads health through an Edge Function that uses
-- the service role.

-- pg_cron in pg_catalog (it creates its own `cron` schema), pg_net in
-- extensions (it creates its own `net` schema), as the Supabase docs show.
create extension if not exists pg_cron with schema pg_catalog;
create extension if not exists pg_net with schema extensions;

-- Accepted exception (D-58; checked on the local stack, pg_net 0.20.4,
-- 2026-11-26): Supabase's pg_net setup runs as supabase_admin and grants
--   * PUBLIC all privileges (select, insert, update, delete, truncate, ...)
--     on net.http_request_queue and net._http_response, with RLS off;
--   * usage on schema `net` to PUBLIC, anon and authenticated;
--   * execute on net.http_get/http_post to anon and authenticated, and PUBLIC
--     execute on the other `net` functions (http_delete, worker_restart, ...).
-- The PUBLIC grants (table DML, usage on `net`, the http_delete and
-- worker_restart functions) reach every role: any new LOGIN role, and NOLOGIN
-- roles reachable by SET ROLE. Such a role can read queued request
-- headers, rewrite or delete queued requests, and send its own requests from
-- the database host. postgres cannot revoke grants made by supabase_admin (a
-- revoke here only warns "no privileges could be revoked"), so they stay.
-- This is acceptable only because the only logins are postgres and
-- Supabase-managed roles, and `net` is not an API-exposed schema. Any new
-- LOGIN role, or any function in an exposed schema that touches `net`, needs
-- a new decision first.
