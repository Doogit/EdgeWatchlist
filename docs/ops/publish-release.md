# Publish release (U3.7)

The first public publish: migration `0022`, then the `worker` and `ops-status` deploys, then the schedules. See ARCHITECTURE section 2 (`worker`), 3.3 (`jobs`, `ops_status`) and 3.5.

Every read-back below is one statement through the linked CLI, from the main checkout:

```bash
npx supabase db query --remote --read-only "<one select>"
```

`<base>` is the project URL, `https://<project-ref>.supabase.co`. Public files are at `<base>/storage/v1/object/public/published/<path>`.

Record each step's time (UTC) and output in the release log.

## 1. Before the deploy

1. The anon-check self-test rows. They are `publish_index` jobs (`dedup_key` `anon-check-selftest-...`, `max_attempts` 1) that the self-test claims and leaves `running`; the worker leaves them alone too (`isSelftest`), and once it handles `publish_index`, `claim_jobs` fails each one when its lease expires. The run that owns a row never changes it, so waiting does not clear it. From `0022`, `ops.refresh_status()` leaves these rows out of `failed_jobs`, `stuck_running_jobs`, `queue_depth` and `oldest_pending_at`, so they do not trip the ops check and need no action, and `purge_done_jobs` deletes a failed one 7 days after it failed. Record them for the log:

   ```bash
   npx supabase db query --remote --read-only "select id, status, attempts, created_at from public.jobs where dedup_key like 'anon-check-selftest-%' order by id"
   ```

   Any status is fine. After section 2 (step 2.2, once `0022` is applied and the next `ops-status-refresh` has run), read back:

   ```bash
   npx supabase db query --remote --read-only "select failed_jobs, stuck_running_jobs, (select count(*) from public.jobs where status = 'failed' and coalesce(dedup_key, '') not like 'anon-check-selftest-%') as failed_not_selftest from public.ops_status"
   ```

   `failed_jobs` equals `failed_not_selftest` (it does not count these rows), and `stuck_running_jobs` counts none of them.

2. Nothing else unexpected is pending:

   ```bash
   npx supabase db query --remote --read-only "select kind, status, count(*) from public.jobs where status in ('pending', 'running') group by 1, 2 order by 1, 2"
   ```

   Expect only `renormalize_cve` (if a drain is under way) and the held `publish_*` jobs. A re-normalisation drain may stay under way: the worker claims `renormalize_cve` first, so publishing starts when it ends.

3. What hosted runs, read back before anything changes. Pick the deploy commit `<sha>`: the merge commit, or a later `main` commit that holds it. Every function is deployed from that one commit (step 2.3).

   ```bash
   npx supabase migration list
   git show <sha>:packages/matcher/src/version.ts
   npx supabase db query --remote --read-only "select normalizer_version, count(*) from public.affected_entries group by 1 order by 1"
   npx supabase functions list
   ```

   The first lists local and remote migrations; a row with no Remote version is not yet applied. The second gives `NORMALIZER_VERSION` at `<sha>`; the third, the versions the deployed functions wrote. When `<sha>` has a higher version than any stored one, this deploy also carries a normalizer bump: follow `docs/ops/renormalize.md` with it (deploy order below, then the drain and its read-back). The worker claims `renormalize_cve` first, so publishing waits for that drain (about 50 jobs a minute).

## 2. Apply and deploy

1. Apply the migrations: dry run first, `npx supabase db push --remote --dry-run`, then `npx supabase db push --remote --yes`. The migration queues the first publish (`ops.publish_bootstrap()`). What the dry run may list:
   - Only `0022`: apply it.
   - `0021` and `0022` (the `0021` PR merged first and is not applied yet): apply both, in that order, and do that PR's own steps (`docs/ops/renormalize.md`) together with these; its normalizer bump makes step 1.3's version check find a higher version at `<sha>`.
   - `0022` and `0023`, or `0023` only (`0022` already applied): apply them. `0023` redefines `publish_catalog_source()` and `publish_safe_versions_source()` to carry the end-of-life fields (U3.11); a worker from a `main` with U3.11 publishes `trains` and `hosts` as null without it. Read back that the catalog source has the new keys: `npx supabase db query --remote --read-only "select public.publish_catalog_source()->'vendors'->0 ? 'hosts' as has_hosts"` gives `true`.
   - `0024` after the others (KEV attributions, D-13 2026-12-14): apply it last, in the same push. It builds on `0021`'s `seed_catalog` and `0022`'s `ops_status`, and the functions from `<sha>` call `catalog_kev()` (and the worker `renormalize_cve_descope` and the 8-argument `renormalize_cve_apply`), so it must be on hosted before they are deployed. Functions deployed before it still run after it: the old worker calls 0012's 7-argument apply, and an old ingest sends no `kev_rev`, so neither is checked. Read back: `npx supabase db query --remote --read-only "select to_regprocedure('public.catalog_kev()') is not null and to_regprocedure('public.renormalize_cve_descope(bigint, integer, text, text, text, jsonb, text)') is not null and to_regprocedure('public.renormalize_cve_apply(bigint, integer, text, text, text, jsonb, jsonb, text)') is not null and exists (select 1 from pg_trigger where tgname = 'ingest_runs_kev_rev') as rpcs, (select count(*) from information_schema.columns where table_schema = 'public' and table_name = 'ops_status' and column_name in ('kev_not_pulled_in_over_24h', 'kev_not_pulled_in_bad_ids')) as cols"` gives `true` and `2`. The seed that merging the KEV attributions change triggers (`seed.yml`) fails on hosted until `0024` is there (the older `seed_catalog` refuses the `kev_attributions` key; nothing is written), and so does every later catalog seed. Approve it only after `0024` is applied; if it already ran and failed, dispatch `seed.yml` again after this step and read back `select count(*) from public.kev_attributions` (the rows in `catalog/vendors/*.json`).
   - `0026` (per-CVE unverified overrides, U2.16, D-47 2026-12-16): apply it before the functions from `<sha>` are deployed; they refuse a `catalog_kev()` result without `overrides`. Functions deployed before it still run after it: they ignore `overrides` and send back the `rev` they read (which `0026` changes once, so a write in flight may fail once with 40001 and is retried). Deploy `ingest-cves`, `ingest-kev` and the worker, then seed (`seed.yml`): the seed queues `renormalize_cve` for each listed CVE, and a worker older than `<sha>` would re-parse them without the override rule. Merging a change to `catalog/**` starts `seed.yml` at once; do not approve that run until the three functions from `<sha>` are deployed and read back. If it ran before the deploy, dispatch `seed.yml` again after it: every seed, and every 15-minute alias sweep (`alias-reconcile`), checks each listed CVE's current entries against its row and marks and queues any that lack the rule (or carry it on a product the row does not list), so the second seed re-queues at once what an old worker re-parsed, and the sweep re-queues anything an old worker still in flight stores later (for a listed product with no CNA entry, only from `0032`). The seed fails on hosted until `0026` is there (the older `seed_catalog` refuses the `unverified_overrides` key; nothing is written). Read back: `npx supabase db query --remote --read-only "select to_regclass('public.unverified_overrides') is not null as t, pg_get_functiondef('public.catalog_kev()'::regprocedure) like '%''overrides'', x.o%' as k"` gives `true` and `true`; after the seed, `select count(*) from public.unverified_overrides` gives the number of `unverified_overrides` rows in `catalog/vendors/*.json`, and once the jobs drain each listed CVE's entries on the listed products carry a rule with parser `u2-16:override`.
   - `0031` (override reach): apply it before the functions from `<sha>` are deployed; `ingest-cves`, `ingest-kev` and the worker refuse an override row in `catalog_kev()` that has no `vendor_id`. Seed a row that lists a product with no CNA entry on its CVE only after all three functions from `<sha>` are deployed and read back: until `0032` is applied, the seed and sweep check described under `0026` does not re-queue a record an older function stored without the override-only entry. Read back (the read-only role may not execute `catalog_kev()`, so this reads its definition): `npx supabase db query --remote --read-only "select pg_get_functiondef('public.catalog_kev()'::regprocedure) like '%''vendor_id'', o.vendor_id%' as v, exists (select 1 from pg_constraint where conname = 'product_aliases_product_string_not_blank') as c"` gives `true` and `true`.
   - `0029` (CVE text file `v1/texts.<sha16>.json`, U6.11, D-53): adds `publish_texts` to `jobs_kind_check`, `publish_queue`, `ops.refresh_status` and `ops.publish_bootstrap()`, widens `ops.publish_files.path` for `texts`, and adds `publish_texts_source(p_after, p_limit)`. Deploy order: `0029` before the worker; existing workers keep working unchanged after `0029` applies. Read back: `npx supabase db query --remote --read-only "select to_regprocedure('public.publish_texts_source(text, integer)') is not null as rpc"` gives `true`.
   - `0032` (override reach: drift check and no-effect issue, D-47 2026-12-21): apply it after `0031` and after `ingest-cves`, `ingest-kev` and the worker that build override-only entries are deployed and read back. Before them, the alias sweep queues each record that lacks such an entry again every 15 minutes, because the re-parse leaves the entry out. Step 2.1 applies every pending migration in one push, so apply `0031` before `0032` merges; otherwise one push applies both before the functions are deployed. The first sweep after it is applied queues one `renormalize_cve` job per record that lacks one. Read back: `npx supabase db query --remote --read-only "select pg_get_constraintdef(oid) like '%override_no_effect%' as kind from pg_constraint where conname = 'ingest_issues_kind_check'"` gives `true`. After that sweep, `npx supabase db query --remote --read-only "select cve_id, vendor_raw, raw_value from public.ingest_issues where kind = 'override_no_effect' and resolved_at is null order by cve_id"` lists the override rows with no effect (`docs/ops/unmapped-report.md`); once the jobs drain, `select count(distinct cve_id) from public.affected_entries where normalizer_version = 'unverified_override'` gives `0`, and still does after the next sweep.
   - `0033` (multi-product aliases, D-13 2026-12-21): apply it before the functions from `<sha>` are deployed. The functions run before and after it: older ones ignore `multi_product_aliases`, newer ones read a `catalog_kev()` result without the key as no rows (`0033` changes `rev` once, so a write in flight may fail once with 40001 and is retried). Deploy `ingest-cves`, `ingest-kev` and the worker and read them back before approving a `seed.yml` run that adds, changes or removes a row: the seed queues `renormalize_cve` only for a row that changed, so records an older worker re-parsed stay unmapped (`unverified`), and a second seed of the same rows does not queue them again. If that happened, change the row's `reviewed` date in the catalog and seed again. The seed fails on hosted until `0033` is there (the older `seed_catalog` refuses the key; nothing is written). Read back: `npx supabase db query --remote --read-only "select to_regclass('public.multi_product_aliases') is not null as t, pg_get_functiondef('public.catalog_kev()'::regprocedure) like '%multi_product_aliases%' as k"` gives `true` and `true`.
   - `0022` is already applied and an older-numbered migration such as `0021` merges later: the CLI refuses a local migration older than the newest remote one, so that later PR's step uses `npx supabase db push --remote --include-all --yes` (its dry run, also with `--include-all`, must list only that migration).
   - Anything else: stop and find out why before applying.
2. Read back:

   ```bash
   npx supabase db query --remote --read-only "select kind, count(*) from public.jobs where status = 'pending' and kind like 'publish_%' group by 1 order by 1"
   ```

   Expect one `publish_vendor` per vendor with a product not retired, one `publish_signals`, one `publish_catalog` and (from `0029`) one `publish_texts`.

   ```bash
   npx supabase db query --remote --read-only "select (select count(*) from ops.publish_lock) as lock_rows, (select count(*) from pg_indexes where indexname = 'products_slug_unique') as slug_index, (select queue_depth from public.ops_status) as queue_depth"
   ```

   Expect `lock_rows` 0, `slug_index` 1 and a `queue_depth` at least the publish jobs above.
3. Deploy every function from `<sha>`, in this order: `ingest-cves`, `ingest-kev`, `ingest-epss`, then `worker`, then `ops-status`. They share code (`_shared`, ingest's parser, the matcher's `NORMALIZER_VERSION`), so a function left on an older commit can write entries the version floor refuses (`affected_entries_version_floor`) or read a different contract. Never deploy `worker` alone from a commit whose `NORMALIZER_VERSION` differs from the deployed ingest functions'. Read back `npx supabase functions list`: each one's version went up and its status is `ACTIVE`. Record the `worker` deploy time: it is the release time, the start of the D-11 60-minute publish window that U3.8 measures.
4. Read back `GET <base>/functions/v1/ops-status`: `schema_version` is `"1.2"` and the body has `held_jobs`, `queue_depth`, `oldest_pending_at` and `stuck_running_jobs`. Until this deploy, the scheduled ops check reads a 1.1 server and prints a `NOTE ... skipped` line for `held-jobs`, `queue-stale` and `stuck-running`; from 1.2 they run. From a `<sha>` that has `0024` (applied first), `schema_version` is `"1.3"` and the body also has `kev_not_pulled_in_over_24h`; before that, `kev-not-pulled-in` prints a skip line. Once 1.3 is live, every KEV record still not pulled in fails that rule until its issue is resolved or acked (`docs/ops/unmapped-report.md`).
5. From a `<sha>` that has `0024`, re-pull the KEV records the new attribution rows and gate now take, at once rather than after 7 days. `ingest-kev` skips a CVE whose open `invalid_record` issue was seen in the last 7 days ("tried", `ingest_kev_held` in `0010`), so without this step those records stay out, and fail `kev-not-pulled-in`, for up to a week. With the maintainer's OK, after step 3 has deployed `ingest-kev`, resolve the open "not pulled in" issues:

   ```bash
   npx supabase db query --remote "update public.ingest_issues set resolved_at = now() where kind = 'invalid_record' and resolved_at is null and raw_value like 'record names no catalog vendor in its CNA data; not pulled in%' returning cve_id"
   ```

   Each hourly `ingest-kev` run then pulls in up to 20 of them (`MAX_PULL_INS`), so expect about three runs. A record that still has no catalog vendor fails again and its issue reopens with its old `first_seen_at` (`ingest_issues_reopen`, `0010`), so it is listed again at once. Read back after three runs: `npx supabase db query --remote --read-only "select count(*) from public.cve_records r join public.kev_attributions k using (cve_id) where r.in_scope <> 'none'"` gives the number of rows in `catalog/vendors/*.json` `kev_attributions`, and the first query of `docs/ops/unmapped-report.md` "KEV records not pulled in" lists only the CVEs left out on purpose.

## 3. While the first publish drains

The worker handles one vendor file, one vendor part, one safe-versions file or the texts file per run, then stops, and claims such a job only as a run's first. A vendor published as parts (Cisco, 8 parts; `VENDOR_PARTS` in `supabase/functions/worker/publish.ts`, U3.12) takes one run for its `publish_vendor` job, which only queues the `publish_vendor_part` jobs, then one run per part. Every safe-versions upload queues `publish_index`, which the next run takes first, so that run cannot claim the next safe-versions job. The first publish therefore takes about one minute per vendor and about two per product: about 3 hours for 95 products.

If a run is killed inside a publish job just before a re-normalisation drain starts (a deploy with a new `NORMALIZER_VERSION`, or a 546), the killed job stays `running` with an expired lease for the whole drain: `claim_jobs` reclaims only the kinds a claim names, and every claim during the drain names only `renormalize_cve`. After an hour the ops check reports `FAIL stuck-running`. No action is needed: it clears when the drain ends and the next publish claim takes the job back.

Expect these FAIL lines while a drain runs, and for the first publish:

- `queue-stale`: the held `publish_*` jobs were queued before the release and stay pending through the drain (about 3.5 hours for 10,000 jobs), then wait their own turn (about 2 minutes per safe-versions product). The oldest can pass 6 hours. It clears when the queue drains.
- `stuck-running`: as above.
- `publish-lag` and `index-stale` (from `ops-status` 1.4): publishing waits for the drain, so the oldest unpublished change and the newest index can pass 2 hours. They clear once the vendor files and the index go up after the drain.
- Do not dispatch `anon-check.yml` until the first publish has drained (`queue_depth` near 0): each upload queues `publish_index`, so its self-test precheck keeps failing meanwhile.

Every other rule still prints its own line, so read each line, not only the exit code.

1. Progress and failures:

   ```bash
   npx supabase db query --remote --read-only "select kind, status, count(*), max(attempts) from public.jobs where (kind like 'publish_%' or kind = 'collect_old_files') and coalesce(dedup_key, '') not like 'anon-check-selftest-%' group by 1, 2 order by 1, 2"
   ```

   Expect no `failed` row. A failed job's `last_error` names the cause. The query leaves out the anon-check self-test rows (step 1.1): `claim_jobs` fails each of those `publish_index` rows with `lease expired on last attempt` once the worker handles `publish_index`, which is expected and not a release fault.

2. The lock is held by one run at a time and released:

   ```bash
   npx supabase db query --remote --read-only "select holder, expires_at, expires_at > now() as live from ops.publish_lock"
   ```

3. CPU. An invocation killed by the platform answers HTTP 546:

   ```bash
   npx supabase db query --remote --read-only "select count(*) filter (where status_code = 546) as killed, count(*) as calls from net._http_response where created > now() - interval '2 hours'"
   ```

   This counts every scheduled function's calls, not only the worker's (`net._http_response` does not name the function; `ingest-cves` was killed this way under a backlog). For each killed call, check whether it was the worker: a publish job left `running` whose `started_at` is in that minute (step 3.1; its lease stays live for 420 s after the claim) points to the worker; an `ingest_runs` row started then with no `finished_at` points to ingest. Expect no worker kill while the `publish_vendor`, `publish_vendor_part`, `publish_safe_versions` and `publish_texts` jobs drain. The largest of each is the CPU test: the largest Cisco part file, Cisco's safe-version tables, and the full `texts` file (also check `publish_texts` job rows for `statement timeout` errors). If any invocation is killed, pause the worker schedule and record which job was running (`status = 'running'`):

   ```bash
   npx supabase db query --remote "select cron.alter_job((select jobid from cron.job where jobname = 'worker'), active := false)"
   npx supabase db query --remote --read-only "select jobname, active from cron.job where jobname = 'worker'"
   ```

   Read back `active` false. Resume with the same command and `active := true`.

4. File sizes. The bucket's per-file limit is 10 MiB (`0018`):

   ```bash
   npx supabase db query --remote --read-only "select kind, name, parts, bytes, round(bytes / 10485760.0 * 100, 1) as pct_of_limit from ops.publish_files order by bytes desc limit 12"
   ```

   The limit applies to each file, so a part set is checked part by part. Record the bytes of each Cisco part (`vendor-part`, `cisco.p1` to `cisco.p8`) and of the largest vendor file. When a vendor file passes 70% of the limit, publish that vendor as parts; when any one part passes 70%, raise that vendor's N ("Raising N" below). The worker also warns in its log when a file passes 70%.

## 4. The first index

`publish_index` writes nothing until catalog, signals and safe-versions each have a current file, so the first index comes after the first safe-versions job.

1. It names catalog, signals, safe-versions, every vendor, and (once `publish_texts` has run; optional for `publish_index`) `texts` after `safe-versions`:

   ```bash
   curl -s "<base>/storage/v1/object/public/published/v1/index.json" | jq -r '.files[] | "\(.kind) \(.name) \(.bytes)"'
   ```

   Compare the vendor names with the `publish_vendor` jobs queued in step 2.2. A vendor published as parts appears as `vendor-part` entries `<slug>.p1` to `<slug>.p<N>` and has no `vendor` entry; until all N parts are current it has no entry at all, and its devices are `unverified`.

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

1. List: when no publish job is pending or running (step 3.1), queue one run by hand, then read back that it is `done` and that the object count did not change. While other publish jobs run, their uploads change the count, so the check proves nothing then.

   ```bash
   npx supabase db query --remote --read-only "select count(*) from storage.objects where bucket_id = 'published'"
   npx supabase db query --remote "select public.publish_queue('collect_old_files', '{}'::jsonb, 'collect_old_files')"
   npx supabase db query --remote --read-only "select status, attempts, last_error from public.jobs where kind = 'collect_old_files' order by id desc limit 1"
   ```

2. Remove: no file is old enough until 7 days after the first replaced file. On or after that day, run step 1 again and read back that the replaced files are gone and the current ones are not:

   ```bash
   npx supabase db query --remote --read-only "select name, created_at from storage.objects where bucket_id = 'published' and created_at < now() - interval '7 days' order by name"
   ```

   That lists every object older than 7 days, including current files that have not changed. Two more reads separate them. Replaced files still present (expect only files no recent index names), and current files missing from the bucket (expect 0):

   ```bash
   npx supabase db query --remote --read-only "select o.name, o.created_at from storage.objects o where o.bucket_id = 'published' and o.created_at < now() - interval '7 days' and o.name not in (select path from ops.publish_files) order by o.name"
   npx supabase db query --remote --read-only "select count(*) from ops.publish_files f where not exists (select 1 from storage.objects o where o.bucket_id = 'published' and o.name = f.path)"
   ```

   Then fetch the live index's paths again (step 4.2): every one still returns 200.
3. Enable the daily schedule as in step 4.4, with `jobname = 'collect-old-files'`.

## 6. Size and change rate

Record both on release day and again after 7 days.

```bash
npx supabase db query --remote --read-only "select count(*) as objects, sum((metadata->>'size')::bigint) as bytes from storage.objects where bucket_id = 'published'"
npx supabase db query --remote --read-only "select regexp_replace(name, '\.[0-9a-f]{16}\.json$', '') as file, count(*) as versions, max(created_at) as newest from storage.objects where bucket_id = 'published' and (name like 'v1/vendors/%' or name like 'v1/vendor-parts/%') group by 1 order by 2 desc"
```

The second gives each vendor file's and each vendor part's versions in the bucket (one per change, kept 7 days after it was replaced), so its change rate. Parts are counted one by one: a change to one CVE rewrites only the part that holds it. For the bytes of each part, use section 3 step 4.

## Raising N

N is the number of parts a vendor is published as (`VENDOR_PARTS` in `supabase/functions/worker/publish.ts`, 2 to 64; D-53). Raise it when one part passes 70% of the 10 MiB limit (section 3 step 4), or when one part's `publish_vendor_source` call takes more than about 3 seconds. A part's call still builds the vendor's whole list of open unmapped-product issues (`ops.publish_unmapped`) before it keeps the part's CVEs, so that share of the time does not shrink as N grows: if a part's call stays slow after N is raised, time that list first. The same steps put a vendor into parts for the first time (N from none to 2 or more).

1. Change N in a PR and merge it. Nothing changes on hosted until the worker is deployed.
2. Deploy `worker` from the merge commit and read back its version.
3. Queue the vendor's publish: `npx supabase db query --remote "select public.publish_queue('publish_vendor', '{\"vendor\":\"<slug>\"}'::jsonb, 'vendor:<slug>')"`. It queues one `publish_vendor_part` job per part.
4. While the new parts are written (about N worker minutes, one part per run), the vendor has no complete set, so the index lists nothing for it from the deploy until the last new part is current, and its devices are `unverified` in the CLI: the index lists only parts recorded with the new N, and each new part replaces the old row of the same name. This holds also when it was one vendor file before: the index never lists the `vendor` file of a vendor in `VENDOR_PARTS`, since that file is no longer rewritten and would hold old rules. Plan the change for a quiet time.
5. Read back: `npx supabase db query --remote --read-only "select name, parts, bytes from ops.publish_files where kind = 'vendor-part' and name like '<slug>.p%' order by name"` shows parts 1 to N, each with `parts` = N; then section 4 steps 1 and 2 (the served index lists `<slug>.p1` to `<slug>.p<N>` and every path returns 200).

Lowering N leaves the rows of the parts above the new N in `ops.publish_files`; they are never listed, and part jobs for them complete with a warning and write nothing. Their files stay in the bucket too, since `collect_old_files` keeps the file of every row (unlisted, so no CLI reads them). To remove them, once the lower N's set is listed, delete those rows (a destructive write on hosted: only with the owner's go-ahead, D-70): `npx supabase db query --remote "delete from ops.publish_files where kind = 'vendor-part' and name ~ '^<slug>\.p[0-9]+$' and split_part(name, '.p', 2)::int > <N>"`; `collect_old_files` then removes their files 7 days after the last index that named them. The same applies to the `vendor` row of a vendor once it is published as parts: it is never listed again, and its file stays until that row is deleted.

## Changing safe-version logic

A change to how `buildSafeVersionTable` (`packages/matcher/src/safe-versions.ts`) builds rows, with no `NORMALIZER_VERSION` bump, rebuilds no published safe-versions file by itself: `publish_safe_versions` is queued only after a vendor publish (`afterVendor` in `supabase/functions/worker/publish.ts`), so the old rows stay published until each vendor next changes.

1. Deploy `worker` from the merge commit and read back its version. If the commit also carries a normalizer bump, follow `docs/ops/renormalize.md` first, then go on with step 2 after its drain.
2. Queue a publish for every vendor: `npx supabase db query --remote "select ops.publish_bootstrap()"`. It only adds `publish_vendor` jobs (one per vendor with a product not retired), `publish_signals`, `publish_catalog` and (from `0029`) `publish_texts`; each vendor publish queues its products' `publish_safe_versions`, and a file is uploaded only when its bytes change.
3. Read back once the queue drains (section 3's timing applies). A split vendor (`VENDOR_PARTS`) queues its `publish_safe_versions` only from its `publish_vendor_part` jobs, not from `publish_vendor`, so wait for all three kinds: `npx supabase db query --remote --read-only "select kind, status, count(*) from public.jobs where kind in ('publish_vendor', 'publish_vendor_part', 'publish_safe_versions') and (status in ('pending', 'running') or (status = 'failed' and coalesce(finished_at, created_at) >= '<step 2 time>')) group by 1, 2 order by 1, 2"` returns no rows when every vendor, part and safe-versions job is done (a job pending before step 2 takes the new queue and keeps its older `created_at`, so failed rows are filtered by when they finished). A table whose rows did not change keeps its file.
4. A new file is served only once `publish_index` lists it: read back the served index and the per-file GETs as in section 4 steps 1 and 2.

## Recovery: the bucket was wiped

A handler uploads a data file only when its bytes differ from the current file in `ops.publish_files`, so after a wipe it would skip every file the bucket no longer holds. The delete below is a destructive write on hosted: run it only with the owner's go-ahead (D-70). If the bucket `published` itself is gone, not just its objects, re-create it first as `0018_published_bucket.sql` does (same id, `public`, `file_size_limit` and `allowed_mime_types`); uploads fail until it exists. Clear the record, then queue one publish per kind (`publish_vendor` per vendor, `publish_signals`, `publish_catalog`, `publish_texts`; each vendor publish queues its products' `publish_safe_versions`, and each written file queues `publish_index`): `npx supabase db query --remote "delete from ops.publish_files; select ops.publish_bootstrap();"`. No index goes up until catalog, signals and safe-versions are all current again; read back `select kind, count(*) from ops.publish_files group by kind`. Then read the served index: `curl -s "<base>/storage/v1/object/public/published/v1/index.json" | jq -r '.files[] | "\(.kind) \(.name)"'` must name catalog, signals, safe-versions and one vendor file or one complete part set per vendor with a product not retired, and section 4 step 2's per-file GET loop must print 200 for every path.

## Rollback

Publishing cannot be unpublished by a deploy: files already in the bucket stay public. Files already written stay public. To stop further publishing:

1. Disable the schedules (writes): `npx supabase db query --remote "select cron.alter_job((select jobid from cron.job where jobname = 'publish-index'), active := false), cron.alter_job((select jobid from cron.job where jobname = 'collect-old-files'), active := false)"`, and read back `select jobname, active from cron.job where jobname in ('publish-index', 'collect-old-files')`.
2. Deploy the `worker` from a commit that has the deployed `NORMALIZER_VERSION` (step 1.3's commands) and `PUBLISH_RELEASED` false: a revert PR on top of `main`, deployed from its merge commit. The flip alone fails CI: test K4 in `supabase/functions/worker/publish_test.ts` asserts `PUBLISH_RELEASED` is true and every publish kind is registered, so the PR also changes K4 to match, in a `test: fix` commit. Never deploy a worker with an older `NORMALIZER_VERSION` than hosted runs: it fails every `renormalize_cve` job of the newer version. Read back `npx supabase functions list`.
3. Leave `0022` applied; its objects are harmless to that worker.

Once `ops.publish_files` holds a `vendor-part` row, never redeploy a worker from before U3.12 (migration `0025`) with `PUBLISH_RELEASED` true. Its index (schema 1.0) would list the part rows without `vendor`, `part` and `parts`, which a CLI from U3.12 on refuses (its whole sync fails), and its `publish_vendor` for a split vendor would go back to the whole-vendor source that cannot be published (Cisco: over the size limit and the statement timeout). To go back to an earlier behaviour, stop publishing as above (steps 1 and 2, from a commit that has U3.12), or fix forward in a new PR.

After the rollback the publish jobs are held again, but `held-jobs` does not count them (it treats every publish kind as handled). `queue-stale` reports it after 6 hours, and from `ops-status` 1.4 `publish-lag` (once the oldest unpublished change is over 2 hours old) and `index-stale` (2 hours after the last recorded index) FAIL too; no ack covers them, and that is expected while publishing is held. A publish job that was `running` when the rollback worker was deployed (a killed run, or the deploy itself) keeps its expired lease for good, since no claim names a publish kind any more; an hour later `stuck-running` FAILs and stays failing while publishing is held. List such rows with:

```bash
npx supabase db query --remote --read-only "select id, kind, dedup_key, attempts, locked_until from public.jobs where status = 'running' and (kind like 'publish_%' or kind = 'collect_old_files') and coalesce(dedup_key, '') not like 'anon-check-selftest-%' order by id"
```

They are claimed again, and the FAIL clears, when publishing is released again.
