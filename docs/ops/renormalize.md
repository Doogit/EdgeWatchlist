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

`NORMALIZER_VERSION` "5" changes these things. Each moves a verdict toward `unverified` (from `not_affected`, `not_listed` or, in one case, `affected`), never toward `not_affected` or `not_listed`:

- D-26 (2026-12-09 dated line): a non-vendor exact-only entry gets the `unknown` catch-all whatever its `defaultStatus`, except `affected`. Before, a default of `unaffected` still cleared every other version. An `unaffected` rule that evaluate ignores (`unparsed` or `unspecified`) does not stop the catch-all; the entry still needs at least one `exact` rule.
- An exclusive range whose lower bound is at or above its upper bound (Ubiquiti's `version` = `lessThan`), and an inclusive range whose lower bound is above its upper bound, are `unparsed`, not empty ranges.
- A pfSense upper bound ending in `-pN` (`< 26.07.1-RELEASE-p2`) is `unparsed`; the profile no longer shortens it to `< 26.07.1`. So is a range whose `unaffected` lower bound ends in `-pN`.
- A pfSense `unaffected` exact value ending in `-pN` (`26.07.1-RELEASE-p2`) becomes `exact` with status `unknown` on the shortened version (`26.07.1`), so that version is `unverified`. With a default of `affected` this moves 26.07.1 from `affected` to `unverified`: the shortened value cannot tell p0 from p2.

After the merge, HQ follows the deploy order above (`ingest-cves`, `ingest-kev`, then `worker`, from the merge commit) and lets the worker re-normalise every published CVE to "5", then runs the read-back.

## Failed renormalize_cve jobs

Failed jobs are never purged, so the daily ops check alerts on `failed-jobs` until they are deleted.

- **Version mismatch.** A job queued for one version and claimed by a worker of another fails after its retries with `last_error` starting `renormalize_cve job for normalizer version`. This happens to a backlog that is still pending when the next version deploys, and after a rollback. It does not stop the CVE from being queued again by a worker of the right version. Delete these rows once the current worker is deployed:

  ```sql
  delete from jobs
   where kind = 'renormalize_cve' and status = 'failed'
     and last_error like 'renormalize_cve job for normalizer version %';
  ```

- **Any other failure** (a record that no longer parses, an RPC refusal): read `last_error`, fix the cause, then delete the row. A failed job for the running version stops `queue_renormalize` from queuing that CVE again, so deleting it is what re-queues the CVE.
