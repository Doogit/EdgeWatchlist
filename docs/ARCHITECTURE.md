# Architecture

Status: draft for review (rewritten 24 Nov 2026 for local-first matching, D-38). The matcher exists and is tested; everything else here is a design. Items marked **verify** were not checked against a primary source. Items marked **Proposed (D-5x)** are open design choices recorded in `docs/DECISIONS.md`; they need a yes or no before code depends on them.

## 1. Shape

```
  CVE List (cvelistV5)      CISA KEV        FIRST EPSS
        | deltaLog, 15 min     | hourly         | daily
        v                      v                v
  +---------------------------------------------------+
  | Supabase Edge Functions, started by pg_cron        |
  |   ingest-cves   ingest-kev   ingest-epss   worker  |
  +---------------------------------------------------+
        |  catalog vendors only, normalised once
        v
  +---------------------------------------------------+
  | Postgres (public data only, rebuildable)           |
  |   catalog:   vendors, products, product_aliases    |
  |   vulns:     cve_records, cve_signals,             |
  |              affected_entries (rules as JSON)      |
  |   ops:       jobs, ingest_state, ingest_runs,      |
  |              ingest_issues                         |
  +---------------------------------------------------+
        |  worker publishes static files
        v
  +---------------------------------------------------+
  | Public data host (Proposed D-50)                   |
  |   v1/index.json  v1/catalog.json                   |
  |   v1/vendors/<vendor>.json  v1/safe-versions.json  |
  +---------------------------------------------------+
        |  plain HTTPS GET of whole files, no query
        v                                v
  +-----------------------+   +----------------------------+
  | CLI (MSPs)            |   | In-browser page (small     |
  | packages/cli          |   | shops), apps/web           |
  | inventory: CSV or     |   | list kept in a file the    |
  | console connector     |   | user saves                 |
  | matcher runs locally  |   | matcher runs in the tab    |
  +-----------------------+   +----------------------------+
     user's machine only         user's browser only
```

Three ideas carry the design:

1. **Normalise once, match on the user's side.** Turning a CVE record into rules happens once, on the server. Comparing a device's version against those rules happens in the user's CLI or browser. The server never learns what anyone runs.
2. **The verdict path is deterministic.** `packages/matcher` decides, in the CLI and in the browser. No model, no network call during matching.
3. **The server holds only public data.** Everything in the database can be rebuilt from cvelistV5, KEV, EPSS and `catalog/`. There are no user tables, tokens or write endpoints.

## 2. Components

| Component | Runs on | Does |
|---|---|---|
| `ingest-cves` | Supabase Edge Function, pg_cron every 15 min | Reads cvelistV5 `deltaLog.json`, fetches the changed record files, keeps records in scope (section 3.4), normalises CNA `affected` entries into rules, resolves product aliases, logs issues, queues `publish_vendor` |
| `ingest-kev` | Edge Function, hourly | Updates KEV fields in `cve_signals`. A new KEV entry for a catalog vendor older than the coverage window pulls that record in. Queues `publish_vendor` |
| `ingest-epss` | Edge Function, daily | Updates EPSS for CVEs we hold; queues `publish_vendor` |
| `worker` | Edge Function, every minute | Drains `jobs` in small batches: `renormalize_cve`, `publish_vendor`, `publish_index`, `publish_safe_versions` |
| Backfill | Node script, locally or in GitHub Actions | Loads the coverage window from a cvelistV5 baseline or shallow clone. Also the recovery procedure (D-44) |
| Ops check | GitHub Actions, daily | Makes a real database request (keepalive, D-44); fails the run (GitHub emails the owner) when ingestion is more than 2 hours behind or an unmapped product is older than 24 hours (D-13) |
| Public data host | Proposed D-50 | Serves the published files over HTTPS |
| `packages/matcher` | Library | Normalise CNA data to rules; evaluate a version against rules. Used by ingestion, the CLI and the browser page |
| `packages/cli` | The user's machine, one binary (Proposed D-51) | Sync public data, read inventory, match, prioritise, keep local history, write per-client JSON/CSV and an exit code |
| `apps/web` | Netlify, static files only | The in-browser page and the coverage page (Phase 6) |
| `catalog/` | Files in the repo (CC0) | Vendors, products, aliases, version patterns. Seeded into Postgres; the repo is the source of truth. Aliases are edited by hand (D-48) |

There are no Netlify Functions in v1 (Proposed D-52).

Edge Functions limits. Free plan: 150 s wall clock, **2 s CPU time per request**, 256 MB memory. Pro: 400 s wall clock, same CPU and memory. Source: supabase.com/docs/guides/functions/limits, checked 24 Nov 2026. Every function therefore works in small batches and resumes from a stored cursor. Batches are sized by CPU, not wall clock, and each run records CPU and duration in `ingest_runs.stats`.

## 3. Data model

The SQL is in `supabase/migrations/0001_init.sql`. Every table holds public data (D-47: catalog, vulnerability and operations tables only).

### 3.1 Catalog

| Table | Key columns | Notes |
|---|---|---|
| `vendors` | `slug`, `name`, `profile`, `own_filers[]`, `own_filer_org_ids[]`, `status` | `profile` names the matcher profile. `own_filer_org_ids` holds CVE `assignerOrgId` values that are the vendor itself; `own_filers` keeps short names for display (review C7) |
| `products` | `vendor_id`, `slug`, `name`, `kind`, `version_pattern`, `version_hint`, `platforms[]`, `reviewed`, `retired_at` | `version_pattern` is a regular expression; a version that fails it is `unverified` (D-22). `platforms` is the closed list of models the vendor distinguishes (review C3) |
| `product_aliases` | `product_id`, `source`, `vendor_string`, `product_string`, `reviewed` | Maps the strings filers and consoles use to one product. This is identity resolution |

### 3.2 Vulnerabilities

| Table | Key columns | Notes |
|---|---|---|
| `cve_records` | `cve_id`, `state`, `withdrawn_at`, `filed_by`, `filed_by_org_id`, `in_scope`, `published_at`, `record_updated_at`, CVSS fields, `raw`, `raw_sha256`, `change_seq` | One row per in-scope CVE. `state` is `published` or `withdrawn`; a REJECTED record is kept and published as `withdrawn` (D-47). `in_scope` is `since_2024` or `kev` (D-13) |
| `cve_signals` | `cve_id`, KEV fields, EPSS fields, SSVC fields | Changes independently of the record |
| `affected_entries` | `cve_id`, `container`, `vendor_raw`, `product_raw`, `vendor_id` (from the loose vendor match, so unmapped entries still know their vendor file), `product_id`, `default_status`, `platforms[]`, `rules` (JSON), `has_unparsed`, `exact_only`, `matcher_version` | One row per entry in a CNA or ADP `affected` array. Only `container = 'cna'` decides a verdict; ADP entries are published as notes (D-47). Replaced wholesale, in one transaction with the record upsert, when the record changes |

`rules` is JSON, not rows, because matching runs in TypeScript and one Cisco entry can hold hundreds of enumerated versions.

`change_seq` comes from a database sequence and is set whenever a record, its rules or its signals change. It orders changes without relying on clocks (replaces review C5's feed cursor).

### 3.3 Operations

| Table | Purpose |
|---|---|
| `jobs` | Work queue. Claimed with `FOR UPDATE SKIP LOCKED` and a lease (`locked_until`); `dedup_key` unique among pending rows, and a pending job is not claimed while the same key holds a live lease; capped attempts, then `failed` (including a lease that expires on the last attempt) and an alert; done jobs purged (review C8, re-review A3) |
| `publish_log` | One row per record change: upstream time, ingest time, publish time. The ops check reads it for the 60-minute p95 target (D-11) |
| `ingest_state` | One row per source: `cursor`, `locked_until`, `last_ok_at`. The cursor moves in the same transaction as the batch (review C9) |
| `ingest_runs` | Log only: one row per run with counts, CPU, duration and errors. Gaps here trigger the backfill |
| `ingest_issues` | The maintainer's to-do list: `unparsed_version`, `unmapped_product` (D-13), `vendor_near_miss` (D-13). Unique per issue so re-ingest does not duplicate rows (review C12). `alerted_at` for the 24-hour alert |
| `download_counts` | Aggregate downloads per day and file (D-49). No IP address or user agent. How counts are collected depends on the host (D-50) |

### 3.4 Coverage window (D-13)

A record is in scope when it names a catalog vendor (by profile pattern or known assigner, matched loosely) and either was published on or after 2024-01-01 or is in KEV. Near-misses (a vendor string close to a catalog vendor but not matched) are logged in `ingest_issues`, not dropped. Every published file and every CLI output states the window.

### 3.5 When files are republished

| Trigger | Job | Scope |
|---|---|---|
| A record is new, changed or withdrawn | `publish_vendor` | Each vendor the record names, before and after the change |
| KEV or EPSS changed for a CVE | `publish_vendor` | That CVE's vendors |
| An alias is added or a `product_id` resolves | `publish_vendor` | That vendor |
| `affected_entries.matcher_version` is older than the deployed matcher | `renormalize_cve`, then `publish_vendor` | Queued in batches (review C10) |
| Any vendor file changed | `publish_index`, `publish_safe_versions` | Deduplicated, so one run per batch |

A file is rewritten only when its content hash changes.

## 4. Published data contract (D-47)

All files are static JSON under a version prefix (`v1/`). The CLI and the browser page fetch whole files only; there is no query interface, so a fetch never says which product or version a user runs. Format and incremental fetch are **Proposed D-53**; the shape below is the recommendation.

### 4.1 Rules

| File | Contents |
|---|---|
| `v1/index.json` | `schema_version`, `generated_at`, `seq` (highest `change_seq` published), `matcher_version`, `coverage` (`since`, `plus_kev`), `status` (`last_ingest_at`, `ingest_lag_minutes`), `attribution`, and `files[]` with `path`, `sha256`, `bytes`, `seq` per file |
| `v1/catalog.json` | Vendors, products, aliases, version patterns, version hints and platforms. Used to resolve CSV and console strings to products |
| `v1/vendors/<vendor>.json` | Every in-scope CVE for that vendor: id, `state` (`published` or `withdrawn`), title, dates, `filed_by`, `filed_by_vendor`, signals (KEV, EPSS, CVSS, SSVC; **Proposed D-54**), `http`/`https` references, CNA entries with `product`, `default_status`, `platforms`, `rules`, `has_unparsed`, `exact_only`, ADP notes; plus `unmapped_products[]` (D-13) |
| `v1/safe-versions.json` | Section 4.2 |

The CLI keeps a local copy. Each run it fetches `index.json` (conditional on `ETag`) and then every file whose `sha256` differs from its copy. It always fetches every vendor file, not only the vendors in the inventory, so the request pattern reveals nothing about what the user runs. There is no per-vendor option. Every `files[].path` must match `^v1/(vendors/[a-z0-9-]+|catalog|safe-versions)\.json$` or the sync fails, so a hostile index cannot write outside the data folder.

Contract rules:

- Every file, and the CLI's own output, carries `schema_version`. Within `1.x` only fields are added; anything else is `v2/`.
- Consumers ignore unknown fields and unknown enum values, **except** in the verdict path: a rule kind, status, comparison or vendor profile id the CLI does not know makes that entry `unverified` for every device of that product ("update the CLI"). Ignoring it would be a silent "not affected" (D-22). The matcher's fallback to the generic profile for an unknown id applies only on the server.
- A withdrawn CVE stays in its vendor file with `state: "withdrawn"`. The CLI moves any local match to withdrawn in its history.
- If the CLI's matcher major version is older than `index.json`'s `matcher_version` major, the CLI reports every device `unverified` ("update the CLI") rather than matching with rules it may not understand.

### 4.2 Safe-version table (D-39 (1))

One row per product and release train. The train is the matcher's train prefix for that vendor (major.minor by default; vendor profiles may differ).

| Field | Meaning |
|---|---|
| `product`, `train` | Which line of firmware |
| `lowest_clear` | The lowest version in this train with no known `affected` or `unverified` rule, or `null` |
| `lowest_clear_kind` | `first_fixed` (an exclusive bound: this exact version is clear) or `later_than` (an inclusive bound: any version after this one), as in section 5.1 |
| `status` | `clear_from` (a version is given), `no_fix` (a CVE with no fixed version in this train), `enumerated_only` (only exact versions listed, so nothing can be called clear), `unparsed` (data we could not read), `unmapped` (vendor has unmapped product strings), `no_data_in_window` (no CVE in the coverage window mentions this train; not a claim that it is clear) |
| `cves`, `not_listed` | How many CVEs decided the row; how many did not mention this train |
| `as_of`, `coverage` | Data date and window |

Wording is fixed: "lowest version with no known affected rule", never "safe". `not_listed` counts as "not mentioned", not clear (D-21).

### 4.3 CLI output

Per client, one JSON file and one CSV file. Each row is one device and one CVE whose verdict is `affected` or `unverified`, with `verdict`, `reason`, `note`, `fix`, `priority`, `priority_reasons`, `change` (`new`, `verdict_changed`, `priority_changed`, `record_updated`, `withdrawn`), `first_seen`, `acknowledged_at`. Each device also carries counts for all four verdicts, including `not_listed` (D-21). The file header carries `schema_version`, `generated_at`, data `seq` and age, `matcher_version`, coverage and attribution.

| Exit code | Meaning |
|---|---|
| 0 | Ran; nothing new at `act` |
| 1 | Ran; at least one new or changed `act` item, or new `unverified` item |
| 2 | Could not run (bad input, no data, data older than the stale limit) |

## 5. Matching

Implemented in `packages/matcher`. Read `src/types.ts` first.

1. `normalizeEntry(cnaAffectedEntry)` returns rules. Each rule is one of `range`, `exact`, `all`, `unspecified`, `unparsed`.
2. `evaluate(entries, { version, platform?, qualifier? })` returns a verdict:

| Verdict | Meaning | In CLI output |
|---|---|---|
| `affected` | A rule with status affected contains the version, or the vendor default is affected and no fixed version matched | Yes |
| `unverified` | A rule could not be parsed, the version could not be compared or fails the product's pattern, the platform is ambiguous, the train was not mentioned (D-24), the record is exact-only from a non-vendor filer (D-26), or the product string is not mapped (D-13) | Yes |
| `not_listed` | Outside every stated rule and the vendor declared no default | Counted per device, with drill-down; never called noise (D-21) |
| `not_affected` | The vendor says so | Counted; the only verdict "noise removed" counts |

### Matcher changes owed

None of these are built. Each needs fixtures and a matcher version bump.

| Change | Source | Phase |
|---|---|---|
| Export `MATCHER_VERSION`; bump on every normalisation change | review C2 | 2 |
| A hit on a status-`unknown` rule is `unverified`; a wildcard upper bound (`7.0.*`) is a train prefix; a non-empty `changes` array or unknown `versionType` is `unparsed` | review C1 | 2 |
| Version pattern per product; failing or less precise than the rule bounds is `unverified` | D-22 | 2 |
| SonicWall asymmetric train scoping: below the lowest or between stated trains is `unverified` | D-24 | 2 |
| Exact-only record from a non-vendor filer makes other versions `unverified`. Check CVE-2026-92182's `defaultStatus` and confirm `own_filer_org_ids` for all seven vendors first | D-26, review C4 | 2 |
| Platform from the catalog's closed list; a platform matching no entry while model-specific entries exist is a note, and a differing verdict is `unverified` | D-25, review C3 | 2 |
| Unknown rule kind, status or profile id from published data is `unverified` | D-47, section 4.1 | 3 |
| Fix hints | section 5.1 | 4 |
| Safe-version computation per train | D-39 (1) | 3 |

Property check (D-45): no `not_affected` or `not_listed` may come from an entry with unparsed data.

### 5.1 Fix hint

When the matching rule has an upper bound: an exclusive bound (`< 4.3.24`) gives `fix.kind = first_fixed`, `fix.version = 4.3.24`. An inclusive bound (`<= 7.4.12`) gives `fix.kind = later_than`, `fix.version = 7.4.12`. Enumerated versions give no hint.

### 5.2 Known gaps (D-49)

Stated on the coverage page and in launch notes, not coded around yet:

- Fortinet "all versions" ranges freeze at the newest release when the record was filed.
- Flaws in bundled components (OpenSSH, OpenSSL, FreeBSD) are filed against the upstream project, not the appliance.

## 6. Priority (D-34)

Computed in the CLI from published signals and the user's own tags (D-48). A fixed table, evaluated top to bottom, first match wins. Applies to `affected`; for `unverified` the same table runs but the result is always `check`, with the would-be level in `priority_reasons`.

| # | Condition | Priority |
|---|---|---|
| 1 | In CISA KEV | `act` |
| 2 | Device is internet-facing and (EPSS >= 0.10 or CVSS >= 9.0) | `act` |
| 3 | Device criticality is 3 (high) and CVSS >= 9.0 | `act` |
| 4 | CVSS >= 7.0 or EPSS >= 0.10 | `schedule` |
| 5 | Anything else | `track` |

`priority_reasons` records which inputs fired, for example `["kev", "internet_facing"]`. The thresholds are a first guess (Q-02), tuned after the Phase 4 pilot sessions. CVSS comes from the CNA when present, then from the CISA ADP container.

## 7. CLI (Phase 4 onward)

Packaging: one binary per OS that needs nothing installed (**Proposed D-51**).

| Command | Does |
|---|---|
| `sync` | Fetch `index.json` and changed files into a local data folder (section 4.1) |
| `check --inventory <csv>` | Sync if needed, resolve devices, match, prioritise, update history, write per-client output, set the exit code |
| `check --connector <name>` | Same, reading devices from a vendor console (Phase 5) |
| `ack <client> <device> <cve>` | Mark a match acknowledged in local history |
| `safe-versions` | Print the safe-version table for the catalog products |

### 7.1 Inventory

| Source | Notes |
|---|---|
| Canonical CSV | Columns **Proposed D-55**. Vendor and product strings resolve through `catalog.json` aliases |
| Console connector | Reads the MSP's own vendor console with their read-only key. First connector is whichever console the Phase 4 pilot MSPs run; WatchGuard if there is no signal, Meraki second (D-39). See `docs/research/console-apis.md`. Console firmware labels (for example Meraki `wireless-25-14`) need a per-vendor mapping to CVE versions. A console sees only part of the estate (WatchGuard: devices in WatchGuard Cloud; UniFi: consoles the key owner owns or is super admin on), so the output states scope per client account: accounts seen and devices returned. Devices returned with no firmware, or not cloud-managed, are `unverified` |
| Safe-version table | Needs no inventory at all |

A device the CLI cannot resolve to a catalog product and a version that passes the product's pattern is `unverified`, with the reason. It is never dropped.

### 7.2 Local state

Per client: first seen, verdict and priority changes, and acknowledgements for each device and CVE (D-35). Client names come from untrusted CSV or console data, so state and output file names are a slug of the name with a collision check; the real name is kept inside the file. Format and location **Proposed D-56**. The history is the evidence trail for "identify and rank" requirements (Q-04).

## 8. In-browser page (Phase 6)

A static page on Netlify. It fetches `index.json` and every vendor file whatever the user picks, so the set of files fetched does not depend on the device list. It runs `packages/matcher` in the tab, and keeps the device list in a file the user saves and reopens. No inventory leaves the browser; there is no upload endpoint to send it to. A coverage page beside it shows vendors, the coverage window, accuracy per vendor (D-45) and the known gaps (section 5.2).

## 9. Security

The server holds no user data. What is sensitive now lives on the user's side, so most rules are about what the CLI and the browser page must never do.

**User side**

- Inventory, local state and output files are sensitive: they list what each client runs and what is unpatched. They live only on the user's machine. The CLI writes them with user-only permissions where the OS supports it, and the docs say so.
- The CLI and the browser page never send inventory, versions, client names or device names anywhere. No telemetry. The CLI's `User-Agent` carries only its own version.
- Console API keys are read from an environment variable or a file readable only by the account running the CLI. They never appear in logs, output, state, error messages or test snapshots. The docs tell users to create a read-only credential (WatchGuard has one; Meraki needs a read-only admin).
- Data from consoles (device names, model strings) is untrusted input, like CVE data.

**Published data**

- CVE records, KEV, EPSS and console responses are untrusted. They are parsed, never executed, and never treated as instructions.
- Only `http` and `https` reference URLs are kept; others are dropped at ingest (review C23).
- CLI CSV output neutralises cells starting with `=`, `+`, `-`, `@`, tab or carriage return, so a hostile CVE title cannot become a spreadsheet formula. JSON output holds plain strings.
- The browser page renders CVE text as text only: no `dangerouslySetInnerHTML`, a strict Content Security Policy, and `connect-src` limited to the data host.
- A hostile-record fixture test covers all three.
- Integrity: the CLI checks each file against the `sha256` in `index.json`. That catches corruption, not a compromised host. Signing the index is cut from v1: anyone who could replace files on the host could also replace the index, so signing only helps once the signing key lives off the host, which is more machinery than one maintainer should run before the pilot. Revisit at Phase 7.

**Server**

- Row-level security is on for every table with no policies. All privileges on `public` tables, sequences and functions are revoked from `anon` and `authenticated`, with default privileges to match, and EXECUTE on future functions is revoked from PUBLIC globally (review C24, re-review A4). A CI test with the anon key reads, inserts, updates and deletes on every table, calls every function through RPC, and uploads or overwrites an object in the data bucket; it expects every attempt denied.
- The data bucket is public-read with no insert, update or delete policies; only the service role writes to it.
- The service role key lives only in Supabase Edge Function secrets and the GitHub Actions secret used by the backfill and ops check. It never reaches the browser or the CLI. A CI step scans the CLI binaries (Phase 4) and the web bundle (Phase 6) for the key and any `SERVICE_ROLE` variable.
- The data host must send CORS headers allowing the browser page's origin, and cache headers suited to a short-lived `index.json` (part of the D-50 verify list).
- Edge Functions accept only calls carrying a dedicated shared secret header, stored in Supabase Vault and read by pg_cron, never written in plain text into `cron.job` (review C20).
- Download counts (D-49) are aggregated per day per file; no IP address is kept.

## 10. Not in v1

Server-side watchlists, tokens, feeds or any write endpoint (D-38). Sign-in and email. Webhooks, Slack, Teams (D-48). A hosted push feed. SBOM or package matching. General-purpose Linux. Scraping vendor advisories. Any model in the verdict path. npm/JSR publishing of the matcher before the pilot ends (D-48). Signed data files.
