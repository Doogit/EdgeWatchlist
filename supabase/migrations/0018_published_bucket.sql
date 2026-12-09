-- U3.2: the public bucket for published data (D-50, D-53).
--
-- Public read: anyone can GET an object through the Storage public route
-- (/storage/v1/object/public/published/...), which needs no policy. Writes are
-- the service role's only (the worker, U3.5): this migration adds no policy on
-- storage.objects or storage.buckets, so RLS refuses every anon and
-- authenticated write (supabase/tests/access.sql). Do not add one (D-38).
--
-- Every published file is JSON (`v1/index.json`, `v1/<kind>.<sha>.json`). The
-- 10 MiB limit is far above a vendor file a 2 s CPU publish job can build, and
-- far below the 50 MB Free plan cap; U3.4 checks real sizes. Cache headers are
-- set per upload by the worker (D-50), not here.
--
-- Idempotent: a rerun resets the settings to these values.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('published', 'published', true, 10485760, array['application/json'])
on conflict (id) do update
  set public = excluded.public,
      file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;
