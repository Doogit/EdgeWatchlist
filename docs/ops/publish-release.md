# Publish release (U3.7)

The first public publish: migration `0022`, then the `worker` and `ops-status` deploys, then the schedules. See ARCHITECTURE section 2 (`worker`), 3.3 (`jobs`, `ops_status`) and 3.5.

Every read-back below is one statement through the linked CLI, from the main checkout:

```bash
npx supabase db query --remote --read-only "<one select>"
```

`<base>` is the project URL, `https://<project-ref>.supabase.co`. Public files are at `<base>/storage/v1/object/public/published/<path>`.

Record each step's time (UTC) and output in the release log.

## 1. Before the deploy

1. The anon-check self-test rows. They are `publish_index` jobs; once the worker handles that kind it claims them and leaves them alone (`isSelftest`), and `claim_jobs` fails them when the lease expires (`max_attempts` 1), which trips the ops check's `failed-jobs` rule:

   ```bash
   npx supabase db query --remote --read-only "select id, status, attempts, created_at from public.jobs where dedup_key like 'anon-check-selftest-%' order by id"
   ```

   Expect no `pending` or `running` row. If there is one, wait for the anon-check run that owns it to finish, or remove it (deleting rows needs the maintainer's go-ahead), then read back again.

2. Nothing else unexpected is pending:

   ```bash
   npx supabase db query --remote --read-only "select kind, status, count(*) from public.jobs where status in ('pending', 'running') group by 1, 2 order by 1, 2"
   ```

   Expect only `renormalize_cve` (if a drain is under way) and the held `publish_*` jobs. A re-normalisation drain may stay under way: the worker claims `renormalize_cve` first, so publishing starts when it ends.

## 2. Apply and deploy

1. Apply the migration: `npx supabase db push --remote` (dry run first; it must list only `0022`). The migration queues the first publish (`ops.publish_bootstrap()`).
2. Read back:

   ```bash
   npx supabase db query --remote --read-only "select kind, count(*) from public.jobs where status = 'pending' and kind like 'publish_%' group by 1 order by 1"
   ```

   Expect one `publish_vendor` per vendor with a product not retired, one `publish_signals` and one `publish_catalog`.

   ```bash
   npx supabase db query --remote --read-only "select (select count(*) from ops.publish_lock) as lock_rows, (select count(*) from pg_indexes where indexname = 'products_slug_unique') as slug_index, (select queue_depth from public.ops_status) as queue_depth"
   ```

   Expect `lock_rows` 0, `slug_index` 1 and a `queue_depth` at least the publish jobs above.
3. Deploy `worker` and `ops-status` from the merge commit. Record this time: it is the release time, the start of the D-11 60-minute publish window that U3.8 measures.
4. Read back `GET <base>/functions/v1/ops-status`: `schema_version` is `"1.2"` and the body has `held_jobs`, `queue_depth`, `oldest_pending_at` and `stuck_running_jobs`.

## 3. While the first publish drains

The worker handles one vendor file or one safe-versions file per run, then stops, so the first publish takes about one minute per vendor and per product.

1. Progress and failures:

   ```bash
   npx supabase db query --remote --read-only "select kind, status, count(*), max(attempts) from public.jobs where kind like 'publish_%' or kind = 'collect_old_files' group by 1, 2 order by 1, 2"
   ```

   Expect no `failed` row. A failed job's `last_error` names the cause.

2. The lock is held by one run at a time and released:

   ```bash
   npx supabase db query --remote --read-only "select holder, expires_at, expires_at > now() as live from ops.publish_lock"
   ```

3. CPU. A worker invocation killed by the platform answers HTTP 546:

   ```bash
   npx supabase db query --remote --read-only "select count(*) filter (where status_code = 546) as killed, count(*) as calls from net._http_response where created > now() - interval '2 hours'"
   ```

   Expect `killed` 0 while the `publish_vendor` and `publish_safe_versions` jobs drain. The largest of each is the CPU test: the Cisco vendor file and Cisco's safe-version tables. If any invocation is killed, pause the worker schedule and record which job was running (`status = 'running'`).

4. File sizes. The bucket's per-file limit is 10 MiB (`0018`):

   ```bash
   npx supabase db query --remote --read-only "select kind, name, bytes, round(bytes / 10485760.0 * 100, 1) as pct_of_limit from ops.publish_files order by bytes desc limit 5"
   ```

   Record the Cisco vendor file's bytes. Above 70% of the limit, open an issue to split vendor files before it grows past it.

## 4. The first index

`publish_index` writes nothing until catalog, signals and safe-versions each have a current file, so the first index comes after the first safe-versions job.

1. It names catalog, signals, safe-versions and every vendor:

   ```bash
   curl -s "<base>/storage/v1/object/public/published/v1/index.json" | jq -r '.files[] | "\(.kind) \(.name) \(.bytes)"'
   ```

   Compare the vendor names with the `publish_vendor` jobs queued in step 2.2.

2. Every path it names returns 200:

   ```bash
   curl -s "<base>/storage/v1/object/public/published/v1/index.json" | jq -r '.files[].path' | while read -r p; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "<base>/storage/v1/object/public/published/$p")" "$p"; done
   ```

   Expect `200` on every line.

3. `npx supabase db query --remote --read-only "select count(*) from public.publish_log where published_at is null"`: falls as vendor files go up (a descoped record's row stays unstamped).

4. Enable the hourly index schedule (a write; not read-only):

   ```bash
   npx supabase db query --remote "select cron.alter_job((select jobid from cron.job where jobname = 'publish-index'), active := true)"
   npx supabase db query --remote --read-only "select jobname, active from cron.job where jobname in ('publish-index', 'collect-old-files')"
   ```

## 5. Before enabling collect-old-files

`collect_old_files` lists the bucket and removes data files 7 days after the last index that named them. Prove both calls work before the schedule runs them.

1. List: queue one run by hand, then read back that it is `done` and that the object count did not change.

   ```bash
   npx supabase db query --remote --read-only "select count(*) from storage.objects where bucket_id = 'published'"
   npx supabase db query --remote "select public.publish_queue('collect_old_files', '{}'::jsonb, 'collect_old_files')"
   npx supabase db query --remote --read-only "select status, attempts, last_error from public.jobs where kind = 'collect_old_files' order by id desc limit 1"
   ```

2. Remove: no file is old enough until 7 days after the first replaced file. On or after that day, run step 1 again and read back that the replaced files are gone and the current ones are not:

   ```bash
   npx supabase db query --remote --read-only "select name, created_at from storage.objects where bucket_id = 'published' and created_at < now() - interval '7 days' order by name"
   ```

   Then fetch the live index's paths again (step 4.2): every one still returns 200.
3. Enable the daily schedule as in step 4.4, with `jobname = 'collect-old-files'`.

## 6. Size and change rate

Record both on release day and again after 7 days.

```bash
npx supabase db query --remote --read-only "select count(*) as objects, sum((metadata->>'size')::bigint) as bytes from storage.objects where bucket_id = 'published'"
npx supabase db query --remote --read-only "select split_part(name, '.', 1) as file, count(*) as versions, max(created_at) as newest from storage.objects where bucket_id = 'published' and name like 'v1/vendors/%' group by 1 order by 2 desc"
```

The second gives each vendor file's versions in the bucket (one per change, kept 7 days after it was replaced), so its change rate.

## Rollback

Publishing cannot be unpublished by a deploy: files already in the bucket stay public. To stop further publishing, pause the worker schedule or redeploy the worker from the commit before the release (it registers no publish kind, so the publish jobs are held again). Leave `0022` applied; its objects are harmless to the older worker.
