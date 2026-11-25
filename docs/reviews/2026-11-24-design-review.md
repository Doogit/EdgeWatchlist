# Design review, 24 Nov 2026

A review of the design documents before the execution plan is written. Eight reviewers each read the docs from one angle. Their findings were merged, and every P0 and P1 claim was checked against the files cited.

## Header

| Persona | Raw findings |
|---|---|
| adversarial | 12 |
| feasibility | 12 |
| security | 10 |
| data-integrity | 12 |
| coherence | 12 |
| scope | 11 |
| product | 11 |
| fact-check | 11 |
| **Total** | **91** |

All eight returned findings. After merging duplicates and verifying:

| Severity | Count |
|---|---|
| P0 | 6 |
| P1 | 23 |
| P2 | 25 |
| P3 | 9 |

Severity means: P0 can tell a user "nothing applies" when something does, or loses data, with no signal. P1 is a real defect or gap that must be settled before the phase that depends on it. P2 and P3 are smaller.

Files checked during verification: `docs/DECISIONS.md`, `docs/ARCHITECTURE.md`, `docs/PRD.md`, `docs/ROADMAP.md`, `docs/DATA-SOURCES.md`, `docs/COSTS.md`, `docs/research/pilot-proof-results.md`, `supabase/migrations/0001_init.sql`, `packages/matcher/src/{evaluate,normalize,compare,profiles,types}.ts`, `packages/matcher/test/fixtures.test.ts`, `catalog/vendors/*.json`.

## Dropped or downgraded on verification

Nothing was dropped outright. Every P0 and P1 claim checked out in the files. Changes:

- **Coverage gap of the seven vendors** (product, P1 to P2). True that Sophos, Synology and others are missing, but no evidence yet that target users run them. It is a pilot-planning question, not a defect.
- **No distribution plan for 25 lists** (product, P1 to P2). True, but it does not affect correctness. Merged into B17.
- **"Identity layer drops records"** (feasibility P0) merged into the data-integrity and adversarial findings as one P0 (see B3 and C3).
- **"200 Cisco entries with defaultStatus unknown"** (adversarial). The number was not recounted. The finding stands on the code: `evaluate.ts:61` returns `not_listed` for any version outside an entry with no default.
- **"Supabase Free has no backups"** (COSTS). Fact-check could not confirm it from a primary page. Kept, with the **verify** marker.
- **Supabase CLI cannot bundle `../../packages/matcher`** (feasibility, P2). Not confirmed; kept as a Phase 0 proof task (C10).

## What the verification showed

These were confirmed by reading the code and running the logic by hand:

- `evaluate.ts:19-22`: an exact rule only matches an equal string. Cisco `9.3(7a)` is not orderable, so a user who types `9.3.7a` gets `not_listed`.
- `compare.ts:22-41`: missing trailing parts count as zero, so `7.4` sorts as `7.4.0`, below a range starting at `7.4.1`. With Fortinet's default `unaffected`, the answer is `not_affected`.
- `normalize.ts:82-98` with `profiles.ts:43` (`scopeTrains: "hard"`): statements `7.3.3-7015 and older` and `8.2.2-8015 and older` get prefixes `7` and `8`. A Gen6 `6.5.4` device fails both prefixes (`evaluate.ts:26`), and SonicWall declares no default, so it is `not_listed`.
- `evaluate.ts:46-55`: a rule with status `unknown` that contains the version is neither a hit nor a blocker. It falls through to the vendor default.
- `profiles.ts:31` strips `.*` and sets `wildcard`, but `normalize.ts:46-54` uses only `hi.value`, so `<= 7.0.*` becomes `<= 7.0`.
- `types.ts:8` declares `changes`; nothing in `src/` reads it. No `MATCHER_VERSION`, `first_fixed` or `later_than` exists in `src/`.
- `0001_init.sql:162`: `changed_at default now()` is transaction start time. `0001_init.sql:182-194`: jobs have no lease, retry cap or dedup key. `0001_init.sql:72`: `raw` is nullable. `0001_init.sql:184`: no job kind for re-normalising.
- `catalog/vendors/*.json`: `own_filers` are NVD-style emails (`psirt@fortinet.com`) and, for WatchGuard and Ubiquiti, UUIDs. cvelistV5 records identify the CNA by `assignerOrgId` (UUID) and `assignerShortName`.
- `pilot-proof-results.md:10`: all pilot data came from the NVD API, not cvelistV5.
- `ARCHITECTURE.md:104-107`: no recompute trigger for "alias added" or "product removed from a record".
- `PRD.md:88`: `not_listed` is counted as "noise removed".
- `ROADMAP.md:89`: Phase 7 exit needs a tested restore; `COSTS.md:24` says Free has no backups.

---

## A. Factual and coherence fixes (no judgment needed)

Apply these as one doc commit on `main`.

| # | Doc | Edit |
|---|---|---|
| A1 | `docs/ARCHITECTURE.md:58`, `docs/COSTS.md:25` | Replace the "reported to stop after 150 seconds with 256 MB (**verify**)" text with: "Free plan: 150 s wall clock, **2 s CPU time per request**, 256 MB memory. Pro: 400 s wall clock, same CPU and memory. Source: supabase.com/docs/guides/functions/limits, checked 24 Nov 2026." Remove the marker. Add one sentence: "Batches are sized by CPU, not wall clock." |
| A2 | `docs/COSTS.md:23` | Replace with: "Pauses after too little database activity over 7 days (supabase.com/docs/guides/platform/free-project-pausing). A paused project can be restored for up to a year. Whether pg_cron activity alone counts is not documented: **verify** by test." Leave line 24 (Backups: None) with a **verify** marker; no primary source confirmed it. |
| A3 | `docs/COSTS.md:35-40` | Update rates: 10 credits per GB-hour of compute (not 5), 2 credits per 10,000 web requests, 20 per GB bandwidth, 15 per production deploy, 300 on Free. State: "Free has no overage; when credits run out the feeds stop." Add: "720,000 requests a month is about 144 credits before compute." Source: docs.netlify.com credit-based pricing page. Remove the marker. |
| A4 | `docs/DATA-SOURCES.md:9-11` | Row 1: delta layout per the cvelistV5 README is a daily `YYYY-MM-DD_all_CVEs_at_midnight.zip` plus hourly `YYYY-MM-DD_delta_CVEs_at_HH00Z.zip` that are cumulative since midnight, and `deltaLog.json` holds about 30 days of changes. Keep **verify** on the `deltaLog.json` schema only. Row 2: KEV JSON is at `cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, schema alongside; CISA states no update cadence; the CC0 licence says it does not allow use of the CISA logo or DHS seal or imply endorsement. Row 3: bulk EPSS is the daily `epss.empiricalsecurity.com/epss_scores-current.csv.gz`; the API at `api.first.org/epss/` is for one CVE or a small batch, not bulk. Cite `first.org/epss/data` instead of the scancode page. |
| A5 | `docs/PRD.md:86` | Change `first_matched_at` to `first_shown_at`. `first_matched_at` is set on the first evaluation of any verdict, including `not_listed` (`0001_init.sql:160-161`). |
| A6 | `docs/PRD.md:91`, `docs/research/pilot-proof-results.md:5` | Use one count: "3 disagreements and 1 partly checkable record out of 33". In the PRD: "D-26 addresses one of the three disagreements." In pilot-proof line 5, replace "Four kinds of error" with "Three disagreements and three other findings (sections 3 and 4)". |
| A7 | `docs/PRD.md:12`, `docs/RESEARCH.md:26` | Soften "Greenbone's community feed excludes Cisco and Palo Alto" to "Greenbone's community feed has limited coverage of enterprise appliances compared with its paid feed", citing greenbone.net/en/feedvergleich. |
| A8 | `docs/PRD.md:13`, `docs/RESEARCH.md:27` | Cite "At-Bay 2026 InsurSec Report (2025 claims)" with its URL, marked **verify** until the PDF is read. |
| A9 | `docs/PRD.md:11` | Replace with: "Since 15 April 2026 NIST enriches only a priority subset of CVEs (KEV, federal and critical software). In our measurement only 4.3% of recent edge-vendor CVEs carry NVD CPE data." |
| A10 | `docs/RESEARCH.md:42` | Say which population the "8 to 10%" covers, because `data-coverage-measurements.md:50` gives 19.8% CNA CPE for edge vendors. Note that pfSense is 20 in the coverage table and 19 in the pilot results because the windows differ (or correct whichever is wrong). |
| A11 | `docs/ARCHITECTURE.md:123` | Add to "Rules still to add": fix hints (Phase 4) and an exported `MATCHER_VERSION` constant in `packages/matcher/src/` (neither exists yet). |
| A12 | `docs/ROADMAP.md:42` | Phase 2 exit: "every in-scope affected entry resolves to a product; entries for out-of-scope products are marked excluded". The catalog review step drops products, so "every entry resolves" cannot hold. |
| A13 | `docs/ROADMAP.md:51` | Phase 3 exit: add "except where D-26 is expected to change them; the changed counts are listed in the PR". |
| A14 | `docs/ROADMAP.md:46-49`, `docs/PRD.md:75` | Add `GET /api/catalog/vendors` and `POST /api/catalog/requests` to Phase 3. Change PRD S7 "(after the web app)" to "(after the feeds)" to match Phase 6 depending on Phase 4. |
| A15 | `docs/DECISIONS.md:78` | Q-03 "Needed by": Phase 0 (Phase 0 creates the project; see B7). |
| A16 | `docs/research/pilot-proof-results.md:10`, `docs/research/data-coverage-measurements.md` | Add: "The NVD API passes through the CNA `affected` block; that this matches cvelistV5 field for field is **verify** (see C7)." |

---

## B. Decisions for the maintainer (grill-me queue)

Hardest and most consequential first.

### B1. Should `not_listed` stay hidden and count as "noise removed"? (P0)
*Raised by adversarial; product (trust). Touches D-21, D-22, D-26, PRD S3 and success measures.*

`not_listed` means "the vendor did not say". D-21 exists because that is different from "unaffected". But the feed hides it and the PRD counts it as noise removed. Every too-narrow vendor list lands here: Cisco exact lists that skip old trains, SonicWall versions outside a scoped train, user typos.

- **Option 1: keep as is.** Least noise. Risk: a real miss is presented as filtered noise.
- **Option 2: separate count, not noise.** Show "N CVEs the vendor did not mention for this version" per device in the UI and as its own field in feed `counts`. Not in default feed items. Small cost.
- **Option 3: show as low-priority feed items.** Most honest, most noise. Cisco alone would add many items per device.

**Recommendation: Option 2.** Change the PRD "noise removed" measure to count only `not_affected`. Combine with B2 and B5, which shrink how often `not_listed` hides a real hit.

### B2. Should SonicWall "hard" train scoping stay for all record shapes? (P0)
*Raised by adversarial. Touches D-24, D-22.*

Hard scoping makes a Gen6 SonicWall (`6.5.4`), or a version between two stated trains, `not_listed`, even though it sorts below the stated bound. Two advisories confirmed only the "patched Gen7 under a Gen8 statement" case. Small organisations still run end-of-life Gen6 gear.

- **Option 1: keep hard.** Matches the two advisories.
- **Option 2: asymmetric.** Inside another stated train (with its own bound): not matched. Below the lowest train, or between trains: `unverified`, reason "vendor did not mention this train".
- **Option 3: soft everywhere.** More `unverified` noise for patched Gen7.

**Recommendation: Option 2**, with Gen6 and between-train fixtures. This is what CLAUDE.md already says about heuristics that could hide a device.

### B3. What happens when a CVE names a catalog vendor but the product string is not mapped? (P0)
*Raised by data-integrity, adversarial, feasibility. Touches D-13, D-22.*

`affected_entries.product_id` stays null and `evaluate_cve` reaches nobody. When an alias is later added, nothing re-queues the CVE. Vendor strings that do not match exactly (`Fortinet, Inc.`) are discarded at ingest under D-13. New product strings will keep arriving.

- **Option 1: maintainer queue only.** Silent to users until reviewed.
- **Option 2: `unverified` for every watch item of that vendor** ("product name not yet mapped: X"), plus an alert, until resolved. Noisy for a day or two per new string.
- **Option 3: block feed freshness** for that vendor until resolved.

**Recommendation: Option 2**, plus: match vendors loosely at ingest (profile regex or known assigner) and log near-misses rather than dropping them; queue `evaluate_cve` when an alias resolves; alert on unresolved entries older than 24 hours from Phase 1, not Phase 7.

### B4. How far back does the data go? (P0)
*Raised by adversarial, scope. Touches D-13, PRD Goal 1 and S3, ROADMAP Phase 1.*

The only backfill is 1 Oct to 24 Nov 2026. A FortiOS 7.0.12 or old SonicWall owner sees "nothing applies" while carrying KEV-listed CVEs from 2024 and 2025.

- **Option 1: new CVEs only.** Matches Goal 1's wording. Must be stated loudly, or an empty result reads as all clear.
- **Option 2: every KEV CVE for catalog vendors, any year.** Small set, high value.
- **Option 3: all catalog-vendor CVEs since a fixed date** (for example 1 Jan 2024). Storage is fine (`COSTS.md`: about 30 MB a year for seven vendors).

**Recommendation: Option 3 with a date chosen now, plus Option 2 for older KEV entries.** Either way, add `coverage_since` to the feed and state the window in S3.

### B5. Should a version that does not fit the product's format become `unverified`? (P0)
*Raised by adversarial. Touches PRD S2, D-22.*

PRD S2 says a badly formatted version is "accepted with a warning". The matcher then gives a clean-looking `not_listed` or `not_affected` (verified: `9.3.7a` vs `9.3(7a)`, `2.3.7.0` vs `2.3.7.0-VA`, `7.4` vs `7.4.1..7.4.12`).

- **Option 1: UI warning only** (current). The warning is lost in feeds.
- **Option 2: matcher-level check.** Store a version pattern per product in the catalog. A version that fails it, or is shorter than the rule bounds, gives `unverified` ("version format not recognised"). For exact-only entries, a version whose shape differs from every listed value is `unverified`, not `not_listed`.

**Recommendation: Option 2.** Still accept the input (S2 stands), but the verdict is honest. Bump the matcher version.

### B6. Settle the Proposed decisions before Phase 0 applies the schema (P1)
*Raised by coherence, scope. Touches D-13, D-26, D-32, D-34, D-35, D-36, D-42; also D-20, D-22 vs CLAUDE.md rules.*

The schema, PRD stories and phase exits already assume seven Proposed decisions. Phase 0 applies `0001_init.sql`, and an applied migration cannot be edited. CLAUDE.md calls rules 1, 2 and 4 "rules that do not bend", but D-20 and D-22 are "Accepted default" (cheap to revisit) and D-42 is Proposed. The feed-contract rule (rule 6) has no decision row.

- **Option 1: yes or no on each row now**, then apply the full migration.
- **Option 2: same, but apply a trimmed migration** with only catalog, vulns and ops tables in Phase 0; tenant tables arrive with Phase 3 after B9, B10 and B13 are settled.

**Recommendation: Option 2.** Upgrade D-20 and D-22 to Decided. Add a D-row for the feed contract and `schema_version` policy.

### B7. Supabase Free or Pro, and from when? (P1)
*Raised by feasibility, coherence, fact-check, product, scope. Touches Q-03.*

Free pauses after low activity (whether pg_cron counts is undocumented) and may have no backups. A pause stops ingestion silently; if the gap outlasts `deltaLog.json`'s 30 days, recovery needs a backfill. Phase 7's exit requires a tested restore.

- **Option 1: Pro ($25/month) from Phase 1.** Simple, removes both risks.
- **Option 2: Free while building**, with a GitHub Actions job that runs a nightly `pg_dump` to private storage (a real backup to test) and makes a real DB request (keepalive). Pro before public launch.

**Recommendation: Option 2**, decided in Phase 0. Reword the Phase 7 exit to name which backup is tested.

### B8. Freshness target vs ingest cadence (P1)
*Raised by feasibility, coherence. Touches D-11, PRD S4 and success measures.*

60 minutes at p95 does not fit hourly delta zips plus a 30-minute cron plus the worker. D-11 also allows 60-minute polling. The clock start ("reaching the CVE List") is undefined.

- **Option 1: keep 60 min**, poll `deltaLog.json` every 10 to 15 minutes and fetch changed files by path. Measure from first appearance in the repo, and only for items that existed before the record.
- **Option 2: relax to 2 hours** and keep 30-minute polling.

**Recommendation: Option 1.** Pin D-11 to 15 minutes. Store `cve_records.first_seen_at` (already in the schema) so ingest lag and match lag are measured separately.

### B9. How are tokens carried? (P1)
*Raised by security. Touches D-32, PRD S1, ROADMAP Phase 3 and 5 exits.*

Feed token: in the URL path, it lands in Netlify's own logs, RSS readers and proxies, so "never appear in logs" cannot be met. Manage token: the docs never say where the "manage link" puts it. In a path or query string it leaks through logs, history, and the Referer header on CVE reference links (untrusted third-party URLs).

**Recommendation:**
- Feed: accept the path form for RSS as a recorded residual risk next to D-32. JSON feed header-only. Send `X-Robots-Tag: noindex` and `Referrer-Policy: no-referrer`. Reword the Phase 3 exit to "app code never logs tokens; platform log retention and access reviewed".
- Manage: token in the URL fragment (`/manage#<token>`), moved to memory or sessionStorage, sent only in `Authorization`. `Referrer-Policy: no-referrer` site-wide and `rel="noreferrer noopener"` on external links. Phase 5 exit: no request URL contains a token.
- Consider dropping `internet_facing` and `criticality` from feed items; they add little and make a leaked feed worse.

### B10. Watchlist lifecycle: expiry, lost manage links, stale versions (P1)
*Raised by product, security, data-integrity, adversarial, scope. Touches D-36, D-30, D-33, PRD S5 and S6.*

Any feed fetch renews expiry, so a list with a lost manage link is polled forever and can never be corrected or deleted. `ARCHITECTURE.md:145` ("the list then expires on its own") is false while anything polls. The 90-day "still on 7.4.8?" prompt only reaches people who open the web app; feed and kit users never see it.

- **Option 1: as designed.**
- **Option 2: expiry renews only on manage-token actions** (edit, confirm version), with a hard cap. Feed carries a warning item 30 days before expiry, and a "versions unconfirmed for N days" item after 90 days. Add `version_confirmed_at` to the feed device object.
- **Option 3: fetches renew, with a hard 12-month cap** after the last manage action.

**Recommendation: Option 2.** Fix the sentence at `ARCHITECTURE.md:145`. Consider a feed-derived export so a user who lost the manage link can recreate the list.

### B11. What does the accuracy target mean? (P1)
*Raised by adversarial, scope, product. Touches Q-05, PRD success measures, ROADMAP Phase 7.*

29 of 33 gives a 95% interval of roughly 72% to 97%. Ubiquiti and QNAP had 1 checkable record each. 100 labelled CVEs still cannot show "95% or more". The 98% normalisation target counts silent mis-parses as success. The labelled set arrives in Phase 7, so Phases 1 to 6 are graded only by the author's own fixtures.

**Recommendation:** measure the false-negative rate per vendor (affected per advisory, but not `affected` or `unverified` here), report it with an interval and a minimum checked count; vendors below it are "unvalidated" on the coverage page. Make 95% a reported number, not a launch gate. Start a 30 to 40 record labelled set in Phase 2 and run it in CI. Add a property check: no `not_affected` or `not_listed` may come from an entry with unparsed, `unknown` or unsupported fields.

### B12. How to handle the limits of D-10 (frozen "all versions" ranges, bundled components) (P1)
*Raised by adversarial. Touches D-10, D-13, D-23.*

Fortinet encodes "7.0 all versions" as 7.0.0 to 7.0.19 (4 of 7 Fortinet samples). A later unfixed 7.0.20 gets `not_affected` with nothing to flag it. Flaws in bundled OpenSSH, OpenSSL or FreeBSD are filed against upstream and never reach the watchlist.

- **Option 1: state the gaps** in S3, the coverage page and launch notes. No code.
- **Option 2: also add a profile rule:** when an affected range ends at the newest known release of an end-of-life or "all versions" train, versions above it in that train are `unverified`. Needs a known-latest-release field per train.

**Recommendation: Option 1 now, Option 2 for Fortinet only if the pilot shows 7.0.20-style cases.**

### B13. Freeze the feed-contract enums before 1.0 (P1)
*Raised by data-integrity, feasibility, coherence. Touches CLAUDE.md rule 6, D-21, D-26.*

Within 1.x only fields may be added; it is unclear whether a new enum value counts. Open points: no `withdrawn` change for REJECTED records; `match_events` says `created` where the feed says `new`; `version_changed` has no feed value; nothing says which events bump `changed_at`; ADP and CNA entries share `affected_entries` with no rule for which feeds the verdict (and `ARCHITECTURE.md:78` says CNA only while the schema allows ADP).

**Recommendation:** add `withdrawn` now (REJECTED record or vanished entry moves the match to a terminal state, shown once in `since` results); map `created` to `new`; report `version_changed` as `verdict_changed` when the verdict moves, otherwise no feed change; state that consumers must tolerate unknown `change` values; CNA entries only decide verdicts, ADP data shown as a note. Record this as the new feed-contract D-row (see B6).

### B14. Rate limiting: mechanism and phase (P1)
*Raised by security, scope, coherence. Touches CLAUDE.md rules 3 and 7, ROADMAP Phases 3 and 7.*

"Rate-limited per IP at the edge" names no mechanism, Cloudflare is ruled out, and rule 3 forbids storing IPs with a watchlist. `POST /api/watchlists` goes public in Phase 3; limits arrive in Phase 7. Each list can hold 200 items with a `matches` row per verdict, so scripted creation fills the 500 MB database.

- **Option 1: Netlify's function rate-limit config**, if the plan offers it (**verify**).
- **Option 2: a counter table keyed on a salted, daily-rotated IP hash**, wiped every 24 hours, recorded as a documented exception to rule 3.

**Recommendation: Option 1 if available, else Option 2**, plus a global cap on lists created per hour. Ship in Phase 3, along with the expiry job and a log-redaction test. Phase 7 keeps only the final review.

### B15. Re-cut the roadmap for an early end-to-end slice? (P1)
*Raised by scope. Touches ROADMAP Phases 3 to 6.*

Nobody sees a real verdict on a real watchlist until Phase 5. The riskiest assumptions (users know their versions, `unverified` noise is tolerable, ingest holds on Free) are tested last.

**Recommendation:** end Phase 3 with create-watchlist via API plus a minimal JSON feed (verdict, reason, fix hint), used on the maintainer's own gear and two or three outside users with `curl`. Move the priority table, RSS, ack and the kit after that feedback.

### B16. Trim v1 scope (P2)
*Raised by scope, security, product. Touches D-35, D-37, D-08, Q-04, ROADMAP Phases 2, 5, 6.*

Candidates to cut or defer:
- **Kit (D-37):** one script first, append-to-file plus exit code. Defer the webhook action and ticketing guide (webhooks leak the attack-surface map to a chat service). Rules either way: never `eval` or `source` feed content; token from a file, never a command-line argument.
- **Alias tooling (Phase 2):** edit `catalog/*.json` by hand and use a saved SQL query for unresolved strings. No write-back from DB to repo.
- **`product_requests` endpoint:** replace with a link to a GitHub issue template for the pilot.
- **Match history (D-35):** keep as designed until Q-04 is answered, but write events only on real changes (C18).
- **MSP persona:** move to "after the pilot" in the PRD.
- **Reuse (D-08):** no publish step exists. Defer npm/JSR publish and catalog release tags to after the pilot, and say so.

**Recommendation:** accept all six.

### B17. Pilot users: measures, recruitment and vendor mix (P2)
*Raised by product. Touches PRD success measures, D-05, Q-06.*

"25 lists fetched in 30 days" does not test whether anyone acts on the feed, and no channel to find users is named. The seven vendors may miss what target users run (Synology, Sophos).

**Recommendation:** add retention (lists fetched at day 60 and 90), devices per list and ack rate. Name the recruitment channel (for example r/sysadmin and MSP communities). Run 3 to 5 sessions with sole-IT users against the Phase 3 JSON feed (B15), and ask what gear they run before Phase 5. No vendor change now.

---

## C. Carry into the execution plan

Not decisions: risks, prerequisites and design fixes with an obvious answer.

**Matcher**
- **C1 (P1).** Fix silently ignored shapes: a hit on a status-`unknown` rule becomes a blocker (`unverified`); a wildcard upper bound (`7.0.*`) becomes a train prefix; an entry with a non-empty `changes` array or an unknown `versionType` becomes `unparsed` until supported. Synthetic fixtures for each.
- **C2 (P1).** Export `MATCHER_VERSION` from `packages/matcher/src/`; bump on every normalisation change.
- **C3 (P2).** Platform comes from the catalog's `products.platforms[]`, not free text. If a given platform matches no entry while model-specific entries exist, add the note and treat a differing verdict as `unverified` (D-25).
- **C4 (P2).** Before building D-26: check CVE-2026-92182's `defaultStatus` (pfSense Plus 26.07.1 currently gives `not_affected`, `fixtures.test.ts:47`, so D-26 as worded may not change it); confirm `own_filers` for all seven vendors first.

**Data and jobs**
- **C5 (P0).** Feed cursor: use a monotonic change sequence (or `clock_timestamp()` with a safety lag), make `next_since` opaque, and when `since` is set return oldest-first with `has_more`. Fix before freezing 1.0.
- **C6 (P0).** Stale matches: `evaluate_cve` covers the union of products named before and after a record change, plus every existing `matches` row for that CVE; rows that no longer apply move to a terminal verdict with an event. `evaluate_watch_item` re-evaluates all existing matches for the item. Add an "alias added or `product_id` resolved" trigger.
- **C7 (P1).** Filer identity and source parity: re-key `own_filers` on `assignerOrgId` (keep `assignerShortName` for display); re-pull the 402 fixture records from cvelistV5 and diff the `affected` blocks; add one raw CVE JSON 5 record per vendor as a fixture; decide whether feed `source.filed_by` carries the short name. The Phase 1 exit ("same 330 counts") compares two sources until this is done.
- **C8 (P1).** Jobs: a `claim_jobs(batch, lease)` SQL function with `FOR UPDATE SKIP LOCKED`, `locked_until`, a max-attempts cap with an alert, a `dedup_key` with a partial unique index on pending and running rows, and a purge of done jobs. (D-40's "existing job-queue pattern" is not described anywhere in the repo.)
- **C9 (P1).** Ingest state: one row per source (`cursor`, `locked_until`), cursor advanced in the same transaction as the batch. `ingest_runs` becomes a log only.
- **C10 (P1).** Re-normalisation: a `renormalize_cve` job kind queued in batches when `affected_entries.matcher_version` is old; `cve_records.raw` NOT NULL; write `changed_at` and events only when verdict, priority or reason actually changes.
- **C11 (P1).** Store `last_change` on `matches`, written with `changed_at`, so the feed does not join to the latest event.
- **C12 (P2).** Record upsert, `affected_entries` replacement and job enqueue in one transaction. Unique key on `parse_issues` so re-ingest does not duplicate rows.
- **C13 (P2).** Public match id derived from (watch item UUID, CVE), not the global bigint; every manage query scoped by `watchlist_id` from the token.
- **C14 (P2).** Compute expiry from `last_seen_at` in the purge job; write `last_seen_at` at most once a day; enforce `item_limit` in SQL.
- **C15 (P3).** `match_events` append-only (trigger or revoke); events only on real change; a retention period.
- **C16 (P3).** Catalog seed upserts by slug and never hard-deletes; `products.retired_at`; renames become an alias plus a re-pointing migration.

**Ingestion and platform**
- **C17 (P1).** Ingest from `deltaLog.json` plus per-file fetches, not release zips. Fetch and check the real `deltaLog.json` schema first. Hourly deltas repeat records, so ingestion must be idempotent.
- **C18 (P1).** Backfill runs as a Node script (locally or in GitHub Actions) from a shallow clone or baseline zip, not in an Edge Function. Document "gap longer than the delta window means run the backfill" as the recovery procedure; `ingest_runs` detects gaps.
- **C19 (P1).** Size batches by the 2 s CPU limit; record CPU and duration per run in `ingest_runs.stats`.
- **C20 (P1).** Edge Function auth: a dedicated shared secret in a header (not the anon key), stored in Vault and read by pg_cron, never written in plain text into `cron.job`. Other callers rejected.
- **C21 (P2).** A migration or setup step that enables pg_cron and pg_net and registers schedules. pg_net's default timeout is 2 s; the worker must return fast or set a longer timeout. Alert on non-2xx rows in `net._http_response`.
- **C22 (P2).** Phase 0 proof that a stub Edge Function importing `packages/matcher` deploys, or vendor it into `supabase/functions/_shared` at build. Only the worker writes verdicts.

**Security**
- **C23 (P1).** Untrusted CVE text: allow only `http`/`https` reference URLs (drop others at ingest); XML-escape all RSS fields as plain text; no `dangerouslySetInnerHTML` and a strict CSP in the web app; kit webhook payloads JSON-encoded with mentions neutralised. A hostile-record fixture test. Add the rule to ARCHITECTURE §6.
- **C24 (P2).** In the migration, revoke all on `public` tables, sequences and functions from `anon` and `authenticated`, and set default privileges to match. CI test that queries every table with the anon key. Build check that the bundle contains no service-role key or `SERVICE_ROLE` variable.
- **C25 (P3).** Prune finished jobs; keep watch-item data out of `jobs.last_error`; state backup retention in the privacy notes and word the delete promise to match.
- **C26 (P3).** Prefix tokens (`ewf_` feed, `ewm_` manage) so secret scanners catch them; a manage token sent to a feed endpoint gets the same 404.

**Feed and monitoring**
- **C27 (P1).** Feed status block (additive, in 1.0): `last_ingest_at`, `matcher_version`, `coverage_since`. Emit a staleness item when ingestion lags. Move a minimal lag alert into the Phase 1 exit.

**Prerequisites and verify items**
- **C28 (P1).** CVE Terms of Use (Q-07): a person copies the full text and copyright line from the live cve.org page into `NOTICE` with the retrieval date, cross-checked against SPDX `cve-tou`. Do not paraphrase. The feed `attribution` holds a short pointer to `NOTICE`.
- **C29 (P2).** Remaining verify items as dated Phase 0 tasks: KEV update cadence (watch `ETag`/`Last-Modified`), Supabase Free backups, whether pg_cron activity prevents pausing (test it), Netlify function timeout and memory, Netlify rate-limit availability (B14).
- **C30 (P2).** Phase 0 task: hands-on test of SecAlerts (trial) and OpenCVE on the sample watchlist against the pilot results. Write down the wedge (appliance firmware accuracy, guest feed, published accuracy).
