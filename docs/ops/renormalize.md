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

## Version 6 (U2.10c)

`NORMALIZER_VERSION` "6" changes the rules below. Each item lists its moves against version 5. They were checked by running both normalizers, each with its own `evaluate`, on the shapes named, with defaults `affected`, `unaffected` and none. Most moves go from `unverified` (a statement that was `unparsed`) to the verdict the statement gives, or from `not_affected` or `not_listed` to `unverified` or `affected`. Two kinds of move go the other way, and each is shown in bold where it happens: **`affected` to `unverified`** (items 1, 2 and 7) and **`affected` to `not_affected` or `not_listed`** (items 4, 5 and 7).

1. A statement with both `lessThan` and `lessThanOrEqual` is `unparsed` (version 5 used `lessThan` and ignored the other). `affected` or `unknown`: every version the entry does not otherwise call `affected` goes to `unverified`, from **`affected`** (inside `lessThan`, or default `affected`), `not_affected` (default `unaffected`) or `not_listed` (no default). `unaffected`: evaluate ignores the rule, so the versions it cleared fall to the default: `not_affected` to `affected` (default `affected`) or `not_listed` (no default).
2. A wildcard lower bound whose upper bound does not go past the train's start (`7.0.x .. <= 7.0`, `7.0.x .. <= 7.0.0`) is `unparsed`. Version 5 read it as the one version `7.0`. `affected`: `7.0` goes from **`affected`** to `unverified`; other versions go from `not_affected` or `not_listed` (or `affected`, default `affected`) to `unverified`. `unaffected`: `7.0` goes from `not_affected` to `affected` (default `affected`) or `not_listed` (no default).
3. A strict wildcard upper bound with a lower bound in its train (Fortinet `7.4.0 .. < 7.4.*`, any vendor, `.*` or `.x`) is the train from the lower bound when the status is `affected` or `unknown`, as `<= 7.4.*` already was. Version 5 made it `unparsed`, so the whole entry was `unverified`. The train's versions from the lower bound go from `unverified` to `affected` (or stay `unverified` for an `unknown` rule). Other versions go from `unverified` to the entry's default: `affected`, **`not_affected`** or **`not_listed`**. An `unaffected` one, a lower bound outside the train and no lower bound all stay `unparsed`.
4. QNAP: a trailing release date `( YYYY/MM/DD )` is dropped from a version (`5.7.2 ( 2023/11/23 )` reads as `5.7.2`). Ranges with it were `unparsed`. Their versions go from `unverified` to the range's verdict, or to the default outside it (**`not_affected`**, **`not_listed`** or `affected`). An exact value with it never matched. An `unaffected` one now clears its version: **`affected` to `not_affected`** (default `affected`), and `unverified` to `not_affected` with default `unaffected` or none (a short-version check read the old value). `5.0.x.x .. < 5.0.0.0 ( 2025/06/13 )` stays `unparsed`.
5. SonicWall: a leading `SonicOS ` or `SonicOSv ` is dropped from a version. An exact value with it never matched. `SonicOS 7.1.1-7040` `affected` moves `7.1.1-7040` from `not_affected` or `not_listed` to `affected`. An `unaffected` one moves it from `affected` (default `affected`) or `not_listed` (no default) to **`not_affected`**.
6. SonicWall prose also reads "and earlier" without "versions" and a trailing period (`12.4.3-02804 (platform-hotfix) and earlier versions.`), and drops a letter suffix from its bound (Gen6 `6.5.4.15-117n` reads as `6.5.4.15-117`, SMA 100 `10.2.1.9-57sv` as `10.2.1.9-57`, as `clean` already did for installed versions). These were `unparsed`. Their versions go from `unverified` to `affected` inside the bound, and outside it to the default (**`not_affected`**, **`not_listed`** or `affected`). A bound with a letter inside the build (`6.5.4.4-44v-21-794`) stays `unparsed`.
7. A side effect of items 5 and 6 (D-24 train scoping): an entry with two or more prose bounds that now parse gets train scoping, as entries that already parsed do. It gets hard mode when every bound is a full build, and soft mode otherwise. On the hosted corpus, hard mode now covers the new train in CVE-2024-12802, -12803, -12805, -12806, -22396, -40766 and -53705 and CVE-2026-0204, -0205, -0206 and -0516 (Gen6 beside Gen7), and in CVE-2026-4112, -4113, -4114 and -4116 (SMA1000 12.4 beside 12.5). Soft mode now applies in CVE-2020-5135, CVE-2021-20035 and CVE-2021-20038. CVE-2024-12802, -22396 and -53705 and CVE-2026-0204, -0205, -0206 and -0516 were already hard-scoped in version 5 and only gain the Gen6 train. In those, Gen6 versions above the bound move from `unverified` (the `unparsed` Gen6 rule) to `not_listed`, not from `affected`. CVE-2024-12803 is pinned in `test/u2-10c.test.ts`. In the Gen6-beside-Gen7 shape (`6.5.4.15-117n and older versions` beside `7.0.1-5161 and older version`), version 5 read only `<= 7.0.1-5161`, unscoped, plus an `unparsed` rule, and version 6 has the trains `6` and `7`. Moves: Gen6 versions above `6.5.4.15-117` (`6.5.4.16-1n`, `6.5.5.1-1n`) go from **`affected`** to **`not_affected`** (default `unaffected`) or **`not_listed`** (no default). `7.1.1-7040` and `8.0.0-8035` go from `unverified` to the default. A version below the bounds in no stated train (`5.9.2`) goes from **`affected`** to `unverified`. With default `affected` the only moves are `unverified` to `affected`. SonicWall's own records carry no default or `unknown`, so the `not_listed` column applies to them.
8. Evaluation only (no re-normalisation needed): a train-scoped SonicWall statement whose qualifier excludes the installed platform (`7.3.3-7015 (TZ) and older versions` for an NSa user) no longer counts as a stated train. With `8.2.2-8015 and older versions` beside it, NSa `7.3.4` and `7.3.3-7015` go from `not_affected` or `not_listed` to `unverified`. This takes effect when the matcher is deployed; stored rules do not change.
9. SonicWall prose `(platform-hotfix) and older versions` no longer sets the qualifier `platform-hotfix`: it names a build type, not a platform. Without a stated qualifier there is no move. With a stated qualifier (`NSa`), versions inside the bound go from `not_listed` (no default or `unknown`) or `unverified` (a record that was `unparsed` in version 5) to `affected`. Nothing passes a qualifier for SonicWall today.

Hosted corpus check (4,291 in-catalog CNA entries in 2,557 CVEs, exported 2026-12-10, both normalizers): 77 entries in 73 CVEs change. By cause: QNAP release date 28 entries (QNAP); SonicWall prose period or "and earlier" 13 (SonicWall); Gen6 suffix in prose bounds 26 (SonicWall); Fortinet `< X.*` 8 entries in 4 CVEs (Fortinet); SonicOS prefix 2 (SonicWall). Item 7's train scoping falls within the SonicWall counts (18 CVEs, listed there). No entry has both bounds or a wildcard lower bound bounded at its train's start.

After the merge, the maintainer follows the deploy order above (`ingest-cves`, `ingest-kev`, then `worker`, from the merge commit) and lets the worker re-normalise every published CVE to "6", then runs the read-back.

## Failed renormalize_cve jobs

Failed jobs are never purged, so the daily ops check alerts on `failed-jobs` until they are deleted.

- **Version mismatch.** A job queued for one version and claimed by a worker of another fails after its retries with `last_error` starting `renormalize_cve job for normalizer version`. This happens to a backlog that is still pending when the next version deploys, and after a rollback. It does not stop the CVE from being queued again by a worker of the right version. Delete these rows once the current worker is deployed:

  ```sql
  delete from jobs
   where kind = 'renormalize_cve' and status = 'failed'
     and last_error like 'renormalize_cve job for normalizer version %';
  ```

- **Any other failure** (a record that no longer parses, an RPC refusal): read `last_error`, fix the cause, then delete the row. A failed job for the running version stops `queue_renormalize` from queuing that CVE again, so deleting it is what re-queues the CVE.
