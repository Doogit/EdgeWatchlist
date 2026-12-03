-- U1.4: ingest-cves database side. STUB from the test stage (CI plan 4a): the
-- function bodies raise 'not implemented' and the schedule is not registered
-- yet. The build stage fills both in; supabase/tests/ingest-cves.sql is the spec.
--
-- The Edge Function calls these over supabase-js RPC as service_role, so they
-- live in public with EXECUTE for service_role only (rule 4). None of them may
-- touch net or cron (access.sql checks exposed functions for that).
--
--   ingest_cvelist_start() -> jsonb
--     Takes ingest_state('cvelist').locked_until (now() + 160 s) unless another
--     run holds it, inserts an ingest_runs row (source cvelist, running) and
--     returns {"run_id": <id>, "cursor": <ingest_state.cursor or null>}.
--     Returns SQL null, and inserts nothing, while the lock is held.
--
--   ingest_cvelist_apply(p_run_id, p_cursor_from, p_cursor_to, p_records,
--                        p_issues, p_changes, p_stats) -> jsonb
--     One call, one transaction (review C9): record upserts, affected_entries
--     replacement, publish_vendor jobs, ingest_issues, publish_log, the cursor
--     move and the run's end (ok, stats, finished_at; lock cleared, last_ok_at).
--     Refuses (40001) when ingest_state.cursor is neither p_cursor_from nor
--     p_cursor_to; a cursor already at p_cursor_to is a replay and must leave
--     every table as it was. Shapes: supabase/functions/ingest-cves/parse.ts
--     (RecordRow, IssueRow, Change) and handler.ts (RunStats).
--
--   ingest_cvelist_fail(p_run_id, p_error, p_stats) -> void
--     Marks the run failed with p_error (clipped to 4000 chars) and p_stats,
--     clears the lock, and leaves the cursor and last_ok_at alone (0005).
--
-- The schedule (build stage): ops.register_schedule('ingest-cves',
-- '*/15 * * * *', 'ingest-cves'), registered disabled; enabled after deploy.

-- A fetched record that fails validation is logged, not dropped (rule 2, rule 5).
alter table ingest_issues drop constraint ingest_issues_kind_check;
alter table ingest_issues add constraint ingest_issues_kind_check
  check (kind in ('unparsed_version', 'unmapped_product', 'vendor_near_miss', 'invalid_record'));

create function public.ingest_cvelist_start()
returns jsonb
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'not implemented';
end;
$$;

create function public.ingest_cvelist_apply(
  p_run_id bigint, p_cursor_from text, p_cursor_to text,
  p_records jsonb, p_issues jsonb, p_changes jsonb, p_stats jsonb)
returns jsonb
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'not implemented';
end;
$$;

create function public.ingest_cvelist_fail(p_run_id bigint, p_error text, p_stats jsonb)
returns void
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'not implemented';
end;
$$;

revoke all on function public.ingest_cvelist_start() from public, anon, authenticated;
revoke all on function public.ingest_cvelist_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb) from public, anon, authenticated;
revoke all on function public.ingest_cvelist_fail(bigint, text, jsonb) from public, anon, authenticated;
grant execute on function public.ingest_cvelist_start() to service_role;
grant execute on function public.ingest_cvelist_apply(bigint, text, text, jsonb, jsonb, jsonb, jsonb) to service_role;
grant execute on function public.ingest_cvelist_fail(bigint, text, jsonb) to service_role;
