# Site pivot plan review, 2026-12-02

Document: `docs/plans/2026-12-02-site-pivot-plan.md`, plus the uncommitted site pivot lines in `docs/ROADMAP.md` and the "Site pivot" bullet in `CLAUDE.md`.

## Reviewers

Seven document reviewers ran: coherence, feasibility, scope guardian, security lens, product lens, design lens and adversarial. Their models were not recorded in the digest this pass received. All 7 returned findings; none failed.

A separate pass merged duplicates, checked each finding against the files, and applied the fixes. It also brought the plan up to date with facts settled after drafting: the rule 3 edit is done (73e2565), the subscription terms check is done, and the priority-table measurement is done but not independently checked.

## Counts

71 raw findings, merged into 41.

| Severity | Found | Applied | Applied in part | Rejected | Deferred |
|---|---|---|---|---|---|
| Must-fix | 6 | 6 | 0 | 0 | 0 |
| Should-fix | 30 | 22 | 8 | 0 | 0 |
| Nit | 5 | 4 | 1 | 0 | 0 |

"Applied in part" means the defect is closed but one sub-suggestion was rejected, deferred or left to a the owner decision. Those parts are listed in the reason column. One nit part is logged in `docs/reviews/nits.md`.

## Findings

| # | Finding | Reviewers | Severity | Outcome | Reason |
|---|---|---|---|---|---|
| 1 | Terms check, run mode, fallback and USD 20 cap are stale | coherence, feasibility, scope, security, product, adversarial | must-fix | Applied | Section 3 records the outcome; hand-run is the only pilot mode; fallback and USD 20 removed; API-key mode costed as given |
| 2 | U4.17 would re-add the rule 3 sentence | coherence, feasibility, scope, security, product, adversarial | must-fix | Applied | Rule 3 edit removed from units and section 8; U4.16 checks the doc matches rule 3 |
| 3 | `trains` and `upgrade_url` have no database columns; "no migration" test is wrong | feasibility | must-fix | Applied | Checked `0001_init.sql`: no such columns. U3.9 adds a new migration and seed changes; rule 4 row rewritten |
| 4 | No published file carries the CVE description | feasibility | must-fix | Applied | Checked ARCHITECTURE 4.1: vendor files have a title only. New unit U6.11 publishes it |
| 5 | Where vendor free text is published is undecided | feasibility, security | must-fix | Applied | Site-only `texts` file; the CLI accepts its path but never fetches it (U4.3 addition), before the first CLI release |
| 6 | Stale rule turns a known end-of-life train into "unknown", dropping the banner | adversarial, design | must-fix | Applied | `eolDisplay` returns status plus a stale flag; end of life never expires |
| 7 | Measurement status and its single-script oracle | coherence, scope, product, adversarial | should-fix | Applied in part | Marked Done, not checked; independent re-computation and a no-SSVC re-run are blockers; synthetic fixture added. How a no-SSVC record ranks is left to the owner's D-34 line |
| 8 | U4.18 timing differs between section 6 and risk 8 | coherence, scope | should-fix | Applied | Lands only after pilot write-ups and Q-02, in all three places |
| 9 | Phase 4 and 6 units use a Phase 7 fixture | coherence, feasibility | should-fix | Applied | They use U3.7's fixture; U7.6 extends it |
| 10 | Eligibility "at act" cannot be computed on the site | coherence, feasibility, design, adversarial | should-fix | Applied in part | U7.6 eligibility Blocked on a dated D-65 line with a proposed public-data reading; D-65 itself not changed here |
| 11 | `upgrade_url` is never filled or published | coherence | should-fix | Applied | U3.10 fills it, U3.11 publishes it, U4.14 depends on both |
| 12 | ROADMAP states as settled what the plan holds open; no done state for agent units | coherence, product | should-fix | Applied | ROADMAP says "Proposed, pending the owner"; units must be Done or cut before Phase 7 launch notes |
| 13 | Model-text gates differ between plan and ROADMAP; 50-item check | coherence, scope, product | should-fix | Applied in part | 50-item check dropped to match D-65; PR review added to ROADMAP pending a dated D-65 line. Folding U7.8 into U7.7 rejected: U7.8 is the owner's oracle with its own done state |
| 14 | Vite SPA cannot read model text at build time as written | feasibility | should-fix | Applied | Files bundled; browser recomputes the hash; hash route needs no SPA fallback |
| 15 | U4.12 duplicates U3.4's CLI output schema; agent units can merge | feasibility, scope | should-fix | Applied | U4.12 reuses U3.4's schema and absorbs U4.15; U4.16 absorbs U4.17 |
| 16 | U4.14 is on the pilot path while Blocked on D-69 | scope, product, feasibility | should-fix | Applied | Pilot path is U4.13 only; U4.14 after the first session; vector count goes into the D-69 confirmation |
| 17 | U3.10 manual fill gates the pilot with no cut rule | scope, product, adversarial | should-fix | Applied | Pilot trains first, others explicit `unknown`; U3.10 never blocks U3.11 or U4.13; "a few dozen" replaced by the real count |
| 18 | U6.10 mismatch flag parses vendor quotes | scope, security | should-fix | Applied | Deleted; contradicts D-69 and principle 2 |
| 19 | Generator tool lock-down and output path are unspecified | security | should-fix | Applied | Empty cwd, no tools, empty strict MCP config, no settings or hooks (flags marked verify); CVE ID and path checks |
| 20 | The owner's PR review is not enforced | security | should-fix | Applied | Model-text paths are gate files classed as code, merged only by the owner |
| 21 | Per-CVE page requests reveal what the user runs | security | should-fix | Applied | Client-side hash route; `Referrer-Policy: no-referrer`; route test on click-through |
| 22 | Agent-mode versions and URLs have no format limits | security | should-fix | Applied | Version pattern with `unprintable` fallback; https vendor-host URLs; hostile fixtures |
| 23 | Condition line: vector source, mapping and "needs login" wording | security, adversarial, design | should-fix | Applied in part | Full mapping, CNA then ADP, v3 and v4, "(sources differ)". Wording departs from D-69's example and goes into the owner's D-69 confirmation |
| 24 | Reject list too short; injection set never run on the real model | security | should-fix | Applied | Comfort words added; the owner runs the set through the real generator before switch-on |
| 25 | No stated primary use case; CLI does not link to the CVE page | product | should-fix | Applied in part | Use case added to section 2; hash route made stable. CLI link deferred: the page does not exist until Phase 6 |
| 26 | Pilot subline ambiguous; method link has no owner | product | should-fix | Applied | Subline reworded per D-68; method section on the coverage page, link tested |
| 27 | Upkeep relies on memory; status and `eol_date` can disagree | adversarial | should-fix | Applied | Past `eol_date` reads as end of life; lint rejects `supported` with a past date; daily ops check warns |
| 28 | Checker has no end-of-life banner | design | should-fix | Applied | U6.7 checker states include the banner and the unknown line |
| 29 | Per-CVE page has no section order or states | design | should-fix | Applied | Order and a state list added, with a synthetic "not assessed" fixture |
| 30 | Home table has no loading, error or empty-cause states | design | should-fix | Applied in part | States added. Vendor filter rejected: seven vendors fit one page; add it if the U6.5 tester struggles |
| 31 | Checker result states not listed | design | should-fix | Applied | Eight states with fixed copy |
| 32 | No mobile or accessibility commitments | design | should-fix | Applied | Principle 7, small-screen layout, keyboard and axe checks; Phase 6 exit covers three pages |
| 33 | "none listed by vendor" reads as "no workaround exists" | design | should-fix | Applied in part | Proposed wording in U6.10, pending the owner's D-69 confirmation, since D-69 fixes the current wording |
| 34 | Several oracles are authored by the implementer | adversarial | should-fix | Applied | Wider adversarial review for U4.12; fresh-agent test for `SKILL.md`; tester acts on 3 CVE pages |
| 35 | Per-CVE page has no reason to exist beyond what others offer | adversarial, product | should-fix | Applied in part | EOL added to the page's top blocks and tested; usage is recorded before U7.7. Not made a gate, because D-65 is the owner's decision |
| 36 | Model-key rule is vague ("naming a model key") | security | should-fix | Applied | Named token, key and action checks, environment split, gitleaks rule |
| 37 | "Pilot mode" clashes with "the pilot"; stale as state or flag | coherence | nit | Fixed | Renamed "hand-run mode" and "API-key batch mode"; stale is a flag |
| 38 | Home page built twice; section 14 order | coherence, scope, product | nit | Fixed | U6.8 merged into U6.7 |
| 39 | U4.19 `mcp serve` is a full unit with no demand | scope | nit | Fixed | Kept only as the ROADMAP "After the pilot" line |
| 40 | CVE page scope, unknown ID, hard-coded subline | design | nit | Fixed in part | Scope and unknown-ID state added; generated subline logged in `nits.md` |
| 41 | PR-review gate recorded only as an open item | product | nit | Fixed | U7.7 depends on the dated D-65 line |
