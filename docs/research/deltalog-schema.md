# cvelistV5 `deltaLog.json` schema (U1.1, C17)

Status: complete, observed 2026-11-27.

All facts below come from the files fetched on 2026-11-27 local time (2026-11-28 UTC, after 04:56:36Z; the dates "2026-11-27" below mean this local day) and the Node script `scratchpad/u1-1/scripts/analyze.mjs`, run as `node analyze.mjs deltaLog-pinned.json sample.json`. The pinned commit is the cvelistV5 `main` HEAD at 2026-11-28T04:56:36Z. Hosts: raw.githubusercontent.com and `gh api`.

## Expected output (written before fetching)

- The real top-level shape of `cves/deltaLog.json`: array or object, and the fields of each delta entry (`fetchTime`, `numberOfChanges`, `new`, `updated`, `error`, or whatever is actually there).
- The fields of each item inside the `new` / `updated` / `error` lists.
- Which field is the upstream change time, and whether it is per delta or per record.
- What `publish_log.upstream_at` (in `supabase/migrations/0001_init.sql`) should hold, which clears its **verify** marker.
- Any column `0001` lacks for the real data, listed as an input for U1.2 (no migration here).

## Source

Fetched 2026-11-27 with `curl`:

| File | URL | Bytes | sha256 |
|---|---|---|---|
| `deltaLog.json` at pin | `https://raw.githubusercontent.com/CVEProject/cvelistV5/49db688bbb1fbfe6bfda301eeb4e305e8173b117/cves/deltaLog.json` | 26959447 | `9d72646cb7d8a75bc43c82f31b636221e2d7db73f036799fde85b0caaa44318a` |
| `deltaLog.json` at `main` | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json` | 26959447 | `9d72646cb7d8a75bc43c82f31b636221e2d7db73f036799fde85b0caaa44318a` |
| `delta.json` at pin | `https://raw.githubusercontent.com/CVEProject/cvelistV5/49db688bbb1fbfe6bfda301eeb4e305e8173b117/cves/delta.json` | 404 | `3987a31da1088186cf527bca8d2803d12b2122a8957cadfce7562b95f048421a` |

`main` and the pin were identical at fetch time (same hash).

## Top-level shape

A JSON array of 3770 delta entries, ordered newest first (checked: `fetchTime` never increases down the array). File size is about 27 MB. Across all entries: 17068 `new` items, 71710 `updated` items, 0 `error` items. `numberOfChanges` equals `new.length + updated.length + error.length` in every entry. No entry has zero changes. Entries with a non-empty `error` list: 0, so the shape of `error` items is **unverified** (never observed non-empty).

`cves/delta.json` is the same object as `deltaLog[0]` (one delta entry, not wrapped in an array). At the pin it was exactly the first entry, `fetchTime` 2026-11-28T04:56:32.627Z, 1 change.

## Delta entry fields

| Field | Type | Example | Meaning observed |
|---|---|---|---|
| `fetchTime` | string (ISO 8601, ms, Z) | `2026-11-28T04:56:32.627Z` | Inferred from the field name (no upstream source cited): when the cvelistV5 job ran the fetch for this delta. Per delta. Usually after the item `dateUpdated` values: lag median 3.5 min, p99 13.6, max 54.2, min -0.15 (so it can be slightly before). |
| `numberOfChanges` | number | `1` | Count of items across the three lists. |
| `new` | array of items | `[]` | CVEs first added to the repo in this delta. |
| `updated` | array of items | see sample | CVEs whose record changed in this delta. |
| `error` | array | `[]` | Always empty in this file; item shape not observed. |

No other keys exist on entries (script output: keys are exactly these five, each with one type).

## Item fields (`new`, `updated`, `error`)

`new` and `updated` items have the same four string fields:

| Field | Type | Example | Meaning observed |
|---|---|---|---|
| `cveId` | string | `CVE-2026-136716` | CVE id. |
| `cveOrgLink` | string | `https://www.cve.org/CVERecord?id=CVE-2026-136716` | Link to cve.org. Do not use as a fetch path. |
| `githubLink` | string | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/136xxx/CVE-2026-136716.json` | Raw URL of the record on `main`. Same path rule as `cves/<year>/<floor(n/1000)>xxx/CVE-<year>-<n>.json`. |
| `dateUpdated` | string (ISO 8601, ms, Z) | `2026-11-28T04:55:26.492Z` | Per record. Equal to the record's `cveMetadata.dateUpdated` as of that delta (checked on 3 newest listings only; older listings of the same CVE carry older values, see below). |

Items carry no state, no title and no change reason. A rejected or withdrawn CVE is not marked here, so the record must be fetched to learn its state.

## Trimmed real sample

First entry in the file that has both `new` and `updated` items (`fetchTime` 2026-11-28T02:28:09.321Z, 16 changes), cut to at most 2 items per list. (The very first entry has one `updated` item and no `new`; see the `delta.json` section above.) Values are verbatim.

```json
{
  "fetchTime": "2026-11-28T02:28:09.321Z",
  "numberOfChanges": 16,
  "new": [
    {
      "cveId": "CVE-2026-138158",
      "cveOrgLink": "https://www.cve.org/CVERecord?id=CVE-2026-138158",
      "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/138xxx/CVE-2026-138158.json",
      "dateUpdated": "2026-11-28T02:21:56.791Z"
    },
    {
      "cveId": "CVE-2026-138159",
      "cveOrgLink": "https://www.cve.org/CVERecord?id=CVE-2026-138159",
      "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/138xxx/CVE-2026-138159.json",
      "dateUpdated": "2026-11-28T02:21:55.662Z"
    }
  ],
  "updated": [
    {
      "cveId": "CVE-2024-9355",
      "cveOrgLink": "https://www.cve.org/CVERecord?id=CVE-2024-9355",
      "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/9xxx/CVE-2024-9355.json",
      "dateUpdated": "2026-11-28T02:22:43.539Z"
    },
    {
      "cveId": "CVE-2026-111126",
      "cveOrgLink": "https://www.cve.org/CVERecord?id=CVE-2026-111126",
      "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/111xxx/CVE-2026-111126.json",
      "dateUpdated": "2026-11-28T02:25:23.574Z"
    }
  ],
  "error": []
}
```

## Upstream timestamp for `publish_log.upstream_at`

Compared three items with their records fetched at the pinned commit (`.../49db688.../cves/<year>/<n>xxx/CVE-...json`, fetched 2026-11-27), field `cveMetadata.dateUpdated`:

| CVE | deltaLog `dateUpdated` | Record `cveMetadata.dateUpdated` | Same |
|---|---|---|---|
| CVE-2026-136716 (updated) | 2026-11-28T04:55:26.492Z | 2026-11-28T04:55:26.492Z | yes |
| CVE-2024-9355 (updated) | 2026-11-28T02:22:43.539Z | 2026-11-28T02:22:43.539Z | yes |
| CVE-2026-138158 (new) | 2026-11-28T02:21:56.791Z | 2026-11-28T02:21:56.791Z (also `datePublished`) | yes |

Conclusion:

- The upstream change time is the per-record item field `dateUpdated`. It is not per delta. `fetchTime` is per delta and is the cvelistV5 job's fetch time, which lags `dateUpdated` (across 88778 items: min -0.15 min, median 3.5 min, p99 13.6 min, max 54.2 min).
- An older listing of a CVE carries an older `dateUpdated`: CVE-2024-9355 appears at indexes 15, 573, 2198, 2856 and 3661 with `dateUpdated` 2026-11-28T02:22:43.539Z, 2026-11-24T06:23:07.974Z, 2026-11-10T17:49:15.914Z, ...; only the newest equals the record at the pin (reviewer run over the pinned file, 2026-11-27). Ingest that fetches the record later must store the record's own `cveMetadata.dateUpdated` as `record_updated_at`; it may be newer than the item's value.
- `publish_log.upstream_at` should hold the item's `dateUpdated` (equal to the record's `cveMetadata.dateUpdated` for the newest listing). The comment in `0001_init.sql` ("the cvelistV5 deltaLog time for the change (**verify** field name in Phase 1)") can be replaced with "deltaLog item `dateUpdated`" and the marker removed. Using `fetchTime` would under-measure end-to-end delay by the median 3.5 minutes.
- This matches `cve_records.record_updated_at` (timestamptz), which should hold the same value.

## Inputs for U1.2

Observations only; no migration written here. Read from `0001_init.sql`: `ingest_state(source, cursor text, locked_until, last_ok_at)` with `source = 'cvelist'` allowed; `cve_records(... record_updated_at timestamptz ...)`; `publish_log(cve_id, upstream_at not null, ingested_at, published_at)`.

- No new column looks required. `ingest_state.cursor` is `text` and can hold the newest processed `fetchTime` string (the log is ordered newest first, so a `fetchTime` cursor is possible). Checked: `fetchTime` is unique across all 3770 entries (0 duplicates, reviewer script `dupFetchTime: 0`, 2026-11-27); no documented upstream rule guarantees uniqueness, so U1.2 should not depend on it alone.
- A CVE appears in several entries: 31764 distinct CVEs, 21322 of them in more than one entry. Ingest must be idempotent per CVE and may dedupe within one run by keeping the latest `dateUpdated`. `publish_log` has no unique key, so one row per (cve_id, upstream_at) change needs a guard against re-run duplicates (a U1.2 decision).
- A CVE can be listed in an earlier `new` and in later `updated` entries (15413 CVEs have a `new` entry and at least one other).
- The file is about 27 MB. Parsing all of it in one Edge Function call against the 2 second CPU limit is a risk. Not measured here. `delta.json` holds only the latest entry, so it cannot recover a missed run.
- Items hold no record content, so each record is fetched separately from `githubLink` (or the pinned equivalent) and `raw_sha256` is computed on that.
- Entries with `error` items were never seen, so U1.2 should treat a non-empty `error` list as an `ingest_issues` or run-failure signal rather than ignore it (shape unverified).

## Retention and cadence observed

- Window: `fetchTime` from 2026-10-29T05:18:20.975Z to 2026-11-28T04:56:32.627Z, about 30 days, 3770 entries. Retention rule not documented in the file; this is only what the 2026-11-27 fetch shows.
- Gap between consecutive entries (minutes): min 2.3, median 6.5, p90 20.4, p99 70.2 (70.4 with nearest-rank `a[floor(0.99*n)]`; quantile method differs), max 192.6.
- Entry size (`numberOfChanges`): min 1, median 6, p99 484, max 3024.
- Commit rate: `gh api "repos/CVEProject/cvelistV5/commits?path=cves/deltaLog.json&per_page=5"` on 2026-11-27 returned 5 commits at 04:56:36Z, 04:06:39Z, 03:57:47Z, 03:52:06Z and 03:46:13Z on 2026-11-28, with messages such as "1 changes (0 new | 1 updated)". The file is committed after each delta, and the latest commit time was 4 seconds after that entry's `fetchTime`.
