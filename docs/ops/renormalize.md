# Normalizer version bump and re-normalisation (U2.12)

When `NORMALIZER_VERSION` in `packages/matcher/src/version.ts` changes, every stored `affected_entries` row must be re-normalised. The `worker` does that: each run calls `queue_renormalize` with its own version, then drains `renormalize_cve` jobs, at most 50 per run (`MAX_JOBS_PER_RUN`). See ARCHITECTURE, "affected_entries.normalizer_version is older than the deployed matcher".

## Deploy order

Every function that imports `NORMALIZER_VERSION` writes entries: `ingest-cves`, `ingest-kev` and `worker`. The backfill workflow runs from `main`, so it writes the new version as soon as the bump merges; do not dispatch it between the bump's merge and step 2 below, or the deployed ingest functions fail on the floor trigger until they are redeployed. (`ingest-epss` imports ingest's parser too but writes no entries.) Deploy all three from the same commit, in this order:

1. Apply any new migration.
2. Deploy `ingest-cves` and `ingest-kev`.
3. Deploy `worker`.

The database refuses an entry whose integer version is below the highest stored one (trigger `affected_entries_version_floor`, migration `0012`). If a function built before the bump is still deployed once newer entries exist, its writes fail with `normalizer_version N is older than stored version M`. The ingest run fails and its cursor stays where it was, so nothing is lost. Deploy that function from the current commit and the next run catches up.

Never roll the version back. To undo a normalizer change, revert the code and bump to a new, higher number.

Read back after the worker has drained (no pending `renormalize_cve` jobs):

```sql
select e.normalizer_version, count(*), count(distinct e.cve_id)
  from affected_entries e join cve_records r using (cve_id)
 where r.state = 'published'
 group by 1;
-- expect one row, the deployed version. Withdrawn CVEs are never re-queued
-- (queue_renormalize takes published records only), so they keep their old
-- version; that is expected and not counted here.
select status, count(*) from jobs where kind = 'renormalize_cve' group by 1;
```

## Catalog changes that need a bump (D-26, U2.10)

Stored rules now depend on `vendors.own_filer_org_ids`: an exact-only record from a filer that is not in a vendor's list gets an extra `unknown` rule. `queue_renormalize` only re-queues when `NORMALIZER_VERSION` changes. A catalog change to `own_filer_org_ids` therefore does not reach stored rules by itself, and they stay stale until the next bump.

A PR that changes any vendor's `own_filer_org_ids`, or adds a vendor file, must also bump `NORMALIZER_VERSION`. `npm test` has a tripwire for this: `packages/matcher/test/normalizer-version.test.ts` hashes every vendor's `vendor.own_filer_org_ids` in `catalog/vendors/*.json` and compares it with `own_filer_org_ids_sha256` in `test/normalizer-version.json`. On a mismatch it fails with `own_filer_org_ids changed (D-26): bump NORMALIZER_VERSION ...` and prints the new hash. Refreshing the hash without the bump would pass, so the reviewer checks that both changed together. Removing an id is the unsafe direction: stored entries from that filer keep their d26 rule missing, so they say `not_listed` where they should say `unverified`.

Follow-up F-U2.10-a (not built): the seed queues `renormalize_cve` for the vendor's CVEs when `own_filer_org_ids` changes, so no bump is needed.

## Version 5 (U2.10b)

`NORMALIZER_VERSION` "5" changes the rules below. Each item lists its moves against version 4, checked by running both normalizers and `evaluate` on the shapes named (defaults `affected`, `unaffected` and none). Most moves are toward `unverified` or `affected`. Three kinds of move go the other way, and each is listed where it happens: **`affected` to `unverified`** (an entry blocked by an `unparsed` or `unknown` rule), **`unverified` to `not_affected` or `not_listed`** (a short installed version, items 2 and 4), and **`not_affected` to `not_listed`** (item 4).

1. D-26 (2026-12-09 dated line): a non-vendor exact-only entry gets the `unknown` catch-all whatever its `defaultStatus`, except `affected`. Before, a default of `unaffected` still cleared every other version. An `unaffected` rule that evaluate ignores (`unparsed` or `unspecified`) does not stop the catch-all; the entry still needs at least one `exact` rule. Moves: the versions the entry does not list go from `not_affected` to `unverified` (default `unaffected`). With no default, an entry that has an inert `unaffected` rule beside its exact rules now gets the catch-all too, so the versions it does not list go from `not_listed` to `unverified`. No change with default `affected`.
2. An exclusive range whose lower bound is at or above its upper bound (Ubiquiti's `version` = `lessThan`, as in `4.1.13 .. < 4.1.13`), an inclusive range whose lower bound is above its upper bound (`7.4.5 .. <= 7.4.3`), and a range with no lower bound and an upper bound of `< 0` (`0 .. < 0`, `n/a .. < 0.0`) are `unparsed` with no bounds, not empty ranges. The moves depend on the rule's status:
   - `affected` or `unknown`: the `unparsed` rule blocks the whole entry, so every version the entry does not otherwise call `affected` goes to `unverified`: from `not_affected` (default `unaffected`), `not_listed` (no default) or **`affected` (default `affected`)**.
   - `unaffected`: evaluate ignores the rule, as it ignored the empty range before, so full versions do not move. But the rule no longer has bounds, and evaluate's short-version check (D-22: an installed version less precise than a bound is `unverified`) read them. So a short installed version in that train now falls to the default: Ubiquiti `4.1.13 .. < 4.1.13` unaffected, installed `4.1`, goes from `unverified` to **`not_affected`** (default `unaffected`) or **`not_listed`** (no default); the same for `7.4` against `7.4.5 .. <= 7.4.3`. No affected version is hidden by this: a short version can only be affected through an `affected` rule with a bound in its train, and that rule's bound still triggers the check or names it. Checked: adding `affected 0 .. < 4.1.13` or `4.1.0 .. < 4.1.13` beside the empty unaffected range keeps `4.1` `affected` in both versions; with only `affected 4.0.0 .. < 4.0.9` beside it, `4.1` moves to `not_affected`, and nothing in the entry names 4.1 as affected.
3. pfSense only: the profile shortens `X-RELEASE-pN` to `X`, which loses the patch level. Only that suffix (any case) counts; a bare `-pN` (`26.07.1-p2`) is not shortened, and is handled as in version 4 (an upper or lower bound with it is `unparsed`, an exact value is kept whole). Items 3 to 6 are pfSense only.
   - An `affected` upper bound `< X-RELEASE-pN` or `<= X-RELEASE-pN` reads as `<= X` (version 4 read them as `< X` and `<= X`). Moves, for `<`: `X` and its patch levels go from `not_affected` or `not_listed` to `affected` (this over-reports the fixed patch levels of `X`, the safe direction). A range `X-RELEASE .. < X-RELEASE-pN` was empty and is now the one version `X`, `affected`.
   - An `unknown` upper bound `< X-RELEASE-pN` or `<= X-RELEASE-pN` also reads as `<= X`. Moves, for `<`: `X` and its patch levels go to `unverified`, from **`affected`** (default `affected`), `not_affected` (default `unaffected`) or `not_listed` (no default). Versions above `X` keep their verdict. No change for `<=`.
   - An `affected` or `unknown` wildcard upper bound `<= X.x-RELEASE-pN` reads as the `X` train from the lower bound, as in version 4. No change.
4. An `unaffected` upper bound ending in `-RELEASE-pN` (a wildcard one included) is `unparsed`, and so is a range whose `unaffected` lower bound ends in it, and an `unaffected` single train ending in it (`26.07.x-RELEASE-p2`, which version 4 read as the whole 26.07 train). Evaluate ignores an `unparsed` `unaffected` rule, so the versions it named fall to the entry's default, and, as in item 2, its bounds no longer flag a short installed version. Moves:
   - `26.07 .. < 26.07.1-RELEASE-p2` unaffected: the full versions version 4 cleared (`26.07.0`, the range read as `< 26.07.1`) go from `not_affected` to `affected` (default `affected`) or `not_listed` (no default); no change with default `unaffected`. Installed `26.07` (short): from `unverified` to `affected` (default `affected`), **`not_affected`** (default `unaffected`) or **`not_listed`** (no default). A wildcard bound (`26.07.1 .. <= 26.07.x-RELEASE-p2` unaffected) moves the train's full versions from `26.07.1` up (`26.07.1`, `26.07.2`) the same way, and the short `26.07` as above.
   - affected `0 .. < X-RELEASE-p2` with unaffected `X-RELEASE-p2 .. *`: `X` and its patch levels go from `not_affected` to `affected` (version 4's unaffected `X ..` cleared the vulnerable p0). Versions above `X` go from `not_affected` to `affected` (default `affected`) or to **`not_listed`** (no default); no change with default `unaffected`.
   - unaffected `26.07.x-RELEASE-p2`: the train's versions go from `not_affected` to `affected` (default `affected`) or `not_listed` (no default); no change with default `unaffected`.
5. An `unaffected` exact value ending in `-RELEASE-pN` becomes `exact` with status `unknown` on `X`. Moves: `X` and its patch levels go from `not_affected` to `unverified`, whatever the default: the shortened value cannot tell p0 from pN.
6. An `affected` exact value or single train ending in `-RELEASE-pN` is unchanged (`affected` on `X` or the `X` train, which over-reports).

After the merge, the maintainer follows the deploy order above (`ingest-cves`, `ingest-kev`, then `worker`, from the merge commit) and lets the worker re-normalise every published CVE to "5", then runs the read-back.

## Failed renormalize_cve jobs

Failed jobs are never purged, so the daily ops check alerts on `failed-jobs` until they are deleted.

- **Version mismatch.** A job queued for one version and claimed by a worker of another fails after its retries with `last_error` starting `renormalize_cve job for normalizer version`. This happens to a backlog that is still pending when the next version deploys, and after a rollback. It does not stop the CVE from being queued again by a worker of the right version. Delete these rows once the current worker is deployed:

  ```sql
  delete from jobs
   where kind = 'renormalize_cve' and status = 'failed'
     and last_error like 'renormalize_cve job for normalizer version %';
  ```

- **Any other failure** (a record that no longer parses, an RPC refusal): read `last_error`, fix the cause, then delete the row. A failed job for the running version stops `queue_renormalize` from queuing that CVE again, so deleting it is what re-queues the CVE.
