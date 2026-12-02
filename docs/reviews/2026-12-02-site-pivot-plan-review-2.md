# Site pivot plan review 2, 2026-12-02

Scope: `docs/plans/2026-12-02-site-pivot-plan.md` after commit 1ae662d, its fold-in a076a9d, and the design choices U7.7 left uncovered.

## Method

Four lenses ran: conformance (opus), coherence (sonnet), security (opus) and feasibility (opus). A separate opus agent adversarially verified each lens. The reviewers did not write the plan. Where a verifier changed a severity, the verifier's severity is used. Findings that two or more lenses raised are merged and list every source ID.

## Counts

| Severity | Count |
|---|---|
| Must-fix | 2 |
| Should-fix | 23 |
| Nit | 14 |
| Refuted | 0 (some sub-claims refuted, see the last section) |

## Must-fix

| ID | Where | Finding | Proposed fix | Status |
|---|---|---|---|---|
| C-02 / F-02 | Plan U4.18 (line 173), ROADMAP:96, `docs/research/2026-12-02-priority-table-recheck.md:7` | The U4.18 oracle (53/115/234, 8/160/234, the 21 IDs) and the Phase 4 exit need inputs that are not in the repo. The `priority-measure` cache (EPSS, KEV, 402 CVE JSON 5 records) exists only in another session's scratchpad, which can be wiped. EPSS drifts daily, so a re-download gives different counts. `pilot-cves.json` has no CVSS, ADP or SSVC. | Do now, on `main`, as a docs-lane commit: freeze the cache as a committed fixture under `docs/research/` (not `packages/cli`, which does not exist yet). Trim to the fields the table reads. Either keep the raw cache layout or add a converter, and re-run `priority_table_recheck.mjs` to show the 26 figures still match. Record the cvelistV5 commit or fetch date and the EPSS attribution. Name the fixture in U4.18's Check and the ROADMAP Phase 4 exit. Say the oracle test calls the priority function per record. | Open |
| S-02 | Plan U7.7 (lines 269, 271), D-58 (2026-11-27 line), D-70, `scripts/check-workflows.ts` | U7.7 adds a scheduled `model-text.yml` job `publish` in the `supabase-prod` environment with the service role key. D-58 and D-70 allow only the seed, backfill and `anon-check` workflows. The plan adds no dated D-58 line and builds no allowlist. | Before U7.7 builds, add a dated D-58 line and a D-70 note adding `model-text.yml` job `publish` (triggers `schedule` and `workflow_dispatch` only). U7.7's `check-workflows` change enforces both allowlists (`supabase-prod` and `environment: model-text`), with fixtures for each. In `dry-run`, part two runs with no environment. | Open |

## Should-fix

| ID | Where | Finding | Proposed fix | Status |
|---|---|---|---|---|
| C-01 / F-01 | ARCH:133, :245, plan U4.14 (129), U4.18 (169), `0001_init.sql:86-90`, D-54 | D-34 and U4.14 need the CNA and ADP CVSS with vectors, but the schema holds one `cvss_*` set with `cvss_source`, and D-54 and ARCH 4.1 publish no vector. No unit owns it. Verifier: not blocking. The pilot corpus has no record with both, so U4.18's counts hold, and U3.5 can build from `raw`. Only U4.14's "(sources differ)" needs both. | Decide server-picks versus publish-both on `main` now. Server-picks: name `cvss_vector` in ARCH 4.1 and D-54, and fold into U1.4 (do not edit U1.4's in-flight files from another lane). Publish-both: new migration (0001 is applied) plus additive `cvss_cna` and `cvss_adp` objects in U3.5 or U3.11. Add the owner to U4.14 and U4.18 Depends on. | Open |
| C-03 / F-03 | ARCH:245, plan U4.14, U4.18, recheck:10-11 | The oracle uses the first metric in the order v3.1, v3.0, v4.0, v2.0 per container, and CNA wins a tie. The checker chose this on its own. 95 records use v4.0, so a different choice moves the counts. | Add the order and tie-break to ARCH 6, U4.14 and U4.18. v2.0 never matches PR:N. Add a synthetic test with v3.1 and v4.0 in one container. | Open |
| C-05 / S-03 | Plan U7.7 (268, 269, 287), ROADMAP Phase 7 exit | The 30-item real-model injection dry run has no path. Part one reads published files only, part two refetches the published record and fails on hash mismatch, and the key exists only in the `model-text` environment. Zero passing outputs would hold without testing anything. | Add a `workflow_dispatch` input (for example `source: fixtures`, allowed only with `dry-run`) that runs over `fixtures/hostile-cve-text.json`. Part two checks against the fixture input and never publishes. Upload outputs and each item's reject class as an artifact. Add a check-workflows fixture and a test that this path cannot reach publish. | Open |
| C-06 | Plan U7.7 (268, 272, 384) | In `dry-run` nothing is published, so part one's "skip hashes that already have text" never skips. Up to 20 model calls repeat every hour and can drain the USD 5 key. | Run `dry-run` only on `workflow_dispatch`, never on the schedule. Add a test: two scheduled runs in dry-run make zero model calls in the second. | Open |
| C-07 / F-10 / X-07 | Plan section 7 (314), exec plan:313, :365, U7.7 (273), ROADMAP Phase 7 exit | Three ops-check changes have no owning unit: the D-67 train warning (as_of over 9 months, eol_date within 60 days), the U7.7 model-text run check, and the `sk-ant-` gitleaks rule's config file. U1.8 is built before the data exists. U7.4 owns `scripts/ops-check.ts` with lag and backlog scope only. | Give the train warning to U3.11 (reads `catalog/vendors/*.json` or the published `catalog.json`), with a fixture row of each kind. Give the model-text check and `.gitleaks.toml` to U7.7, depending on U7.4. Add `scripts/ops-check.ts` to Files lists and update the exec plan Phase 3 note and OP-3. | Open |
| C-08 | D-66, plan section 6 (307), ROADMAP:96 | The plan lets U4.12 and U4.16 be "cut with a reason", but D-66 has no dated line. It cites a D-65 line. Rule 8 is not met. | Add a dated D-66 line on `main`: `--json`, agent mode and SKILL.md do not gate the Phase 4 exit or Phases 5 and 6, and each is Done or cut with a reason before Phase 7 launch notes. | Open |
| X-02 | Workflows plan (142-147, 422-463, 488-513) | No entry for U4.11, U6.6, U2.14 or U2.15, though pivot checks rely on U4.11 and U6.6. | Add them to the session map, wave tables, dispatch headers and Phase 4 and 6 exit gating. | Open |
| X-03 | Plan U6.7 (198), U6.9 (227), section 7, workflows plan W4 | U6.7 and U6.9 use U6.5 (first-time tester) and U6.6 (route tests) as oracles, but U6.5 and U6.6 do not depend on them and U6.5 runs earlier. The Phase 6 accessibility check would miss the home page and CVE page. | Order U6.5 and U6.6 after U6.7, U6.9 and U6.10. Add them to the dependencies and the W4 row. The tester covers the home page and one CVE page. (The U6.4 dependency for U6.7 is weak and can be skipped.) | Open |
| X-04 | Exec plan U4.5/U4.18, workflows plan (429, 433, 447-448), plan:160 | U4.5 is said to use U4.18's table but does not depend on it, and no call signature exists. U4.5 may rebuild the old table inside `check*`. | Add U4.18 to U4.5's Depends on and export `priority(item, device, signals)`. Or have U4.5 own an empty interface. Update U4.5's dispatch header. | Open |
| X-05 | Workflows plan human gates (99-120), exec phase map rows 3, 4, 7 | No gate for the owner's steps: U3.10 source checks, U4.14's 20 vector labels, the model key and `model-text` environment, and the U7.8 read. Label-before-code for U4.14 cannot be enforced. | Add K-EOL, K-VECTORS (blocks U4.14's test stage), K-MODELKEY (gates U7.7 switch-on) and K-MODELREAD (gates `MODEL_TEXT=on`). | Open |
| X-06 | Workflows plan (392, 433, 498, 524), plan section 7 | Pivot rows cite sections 5 and 14 only. The section 7 scenarios for U4.3, U6.1, U6.3, U6.4, U6.5, U6.6 and U7.1 never reach the work orders. | Append section 7 to the Phase 4, 6 and 7 pivot rows and the affected units' Spec lines. | Open |
| X-08 | Plan (406), workflows plan (147, 524), ROADMAP:15-16, exec phase map row 7 | U7.6 to U7.8 are said to run beside Phase 5, but ROADMAP and the phase map start Phase 7 after Phases 5 and 6. The checklist lists them as plain boxes with no cut allowance. | Either add them as an early OP-7 wave with the exception written into ROADMAP and the phase map, or drop "beside Phase 5". State that they are optional and the Phase 7 exit needs them only if `MODEL_TEXT` is on. | Open |
| X-09 / F-09 | Plan U3.11 (79-81), U4.13 (116), U6.7, U6.9, U7.6 (249), U7.7 (269), workflows plan:490 | Shared helpers have no home: `eolDisplay` (CLI and web), the condition mapping (U4.14 and U6.9), and the reject check and hash (apps/web and scripts). The matcher is off-limits. | Name one dependency-free shared module per concern with an owner unit (for example `packages/display`). Record the choice against F-13. Schedule any new workspace outside waves that own the root lock. | Open |
| X-10 | Plan U6.9 (216, 226, 307) | U6.9 uses U4.14's mapping but does not depend on it, and U4.14 may be cut. (The vector is published; that sub-claim is refuted.) | Make the mapping a shared module owned before both consumers. Add U4.14 to U6.9's dependencies. | Open |
| X-11 / F-05 | Plan U3.9 (55-61, 66-73), U3.10, ROADMAP:76 | U3.9 lint requires a vendor-host `source_url` and an `as_of` per row, but U3.10 and the Phase 3 exit require an explicit `unknown` row, which has no train and no vendor statement. | Define the product-level unknown row (for example `train: "*"`, `status: unknown`, `source_url: null`, `as_of` required). Add its pass case to U3.9. Or drop explicit unknown rows and fix the ROADMAP exit. Say whether the owner's check covers it. | Open |
| S-01 | Plan U7.7 (272, 292-293), D-65 | `MODEL_TEXT=off` stops new generation but leaves the published model-text file and deployed bundle live until a rebuild. The rehearsal has no expected result or time limit. | When not `on`, publish an empty model-text file and index and trigger a site rebuild. Add an Exp. line with a timed result, check it in the U7.8 rehearsal, and say only the owner sets `on` after the read. | Open |
| S-04 | Plan U7.7 (268, 269, 273) | Rejected items are never remembered, so one stuck item is retried every hour. When it is the only pending item, every run fails and the ops check stays red. | Record each rejection (input hash, prompt version, class) as `rejected`, not published. Skip those hashes until input or prompt changes. Fail only on new rejections or hostile-artifact classes. Test: a repeat run makes no model call. | Open |
| S-06 | Plan U6.11 (205, 208), U7.6 (251), U7.7 (268) | U6.11 cuts fields at the cap with `truncated: true`, so U7.6's "larger input means no text" never fires. The model may summarise cut-off text and drop scope conditions. | Make any `truncated: true` field or a field at U6.11's cap make the CVE ineligible. Keep U7.6's caps at or below U6.11's. Add a fixture. | Open |
| S-08 | D-53, plan U4.3 (313), U6.11 (205, 209) | The CLI skipping the `texts` and `model-text` files contradicts D-53 ("every file whose hash changed") with no dated line. Rule 3 still holds. | Add a dated D-53 line: site-only kinds are indexed and never fetched by any CLI. Cite it in U4.3 and U6.11. | Open |
| F-04 | Plan U4.14 (135, 138), U6.10 (237, 239), U7.6 (255) | Checks "over the 402 records" read fields the fixture lacks (CVSS, ADP, SSVC, solutions, workarounds, configurations). Palo Alto is not a catalog vendor, so the configurations case must be synthetic. | One pinned raw-record or compact fixture with one owner (it can share the C-02 freeze). Record that the records are cvelistV5 `main` as fetched on 2026-12-02, not pin 49db688. Mark U6.10's configurations case synthetic. | Open |
| F-06 | Plan U3.9 (60) versus (81, 371) | "supported with an eol_date in the past fails" lint is a time bomb in required CI. Every PR fails on the day an announced EOL passes, though the plan says no edit is needed. | Apply the rule only when `as_of` is on or after `eol_date`, or make it a warning in the daily ops check. | Open |
| F-07 | Plan U3.9 (55), U3.10 (67, 72), U4.12 (101), U4.13 (116), `check-catalog.ts:51` | Later units read vendor `hosts[]` and a hardware EOL page that no unit defines. U3.10 owns only catalog JSON and cannot add a lint. | Add vendor `hosts[]` and optional `hardware_eol_url` to U3.9 with lint and seed support, publish them in U3.11, and move the host-allowlist lint into U3.9. | Open |
| F-08 | Plan U3.9, U4.13, U6.7, ARCH:161, `normalize.ts:82` | Nothing owns the device-version to catalog-train mapping. The matcher exports no train function. A mismatch reads as "unknown" and hides the banner. | Name the owner of `trainOf(product, version)` (U3.6's builder, exported pure). Add a U3.9 or U3.11 test that catalog train keys match it, and a U4.13 test that a device version reaches the right row. | Open |

## Nits

| ID | Where | Finding | Proposed fix | Status |
|---|---|---|---|---|
| C-04 | Plan U4.14 (129) versus ARCH:245 | Condition line and priority table can pick different vectors when CNA and ADP differ. Verifier: chosen on purpose, labelled, and no corpus record has both. | Optionally show which vector priority used, with a synthetic test. | Open |
| C-09 | Plan:277 | Model-text label is credited to D-68, but the wording is in the panel record (QE item 8). | Cite the panel record plus D-65 and D-68. | Open |
| C-10 | Plan U6.7 (187-188) | The "deployed before U6.3 merges" fallback cannot happen, since U6.7 depends on U6.3. | Drop U6.3 from Depends on or delete the fallback. | Open |
| X-01 | Exec plan:367, :396, :435, :456 | "Phase N exit (from ROADMAP)" paragraphs lack the pivot clauses. Verifier: a note above each points to ROADMAP. | Copy the ROADMAP exit text or point to it. | Open |
| X-12 | Plan:68, :301 | "Trains the owner and the pilot MSPs run" in Phase 3 conflicts with MSP recruitment after Phase 3. | Phase 3 covers the owner's trains only. MSP trains come later as a catalog-only PR. | Open |
| X-13 | Workflows plan:146, section 12, :498 | OP-6 isolation says `apps/web` only, but U6.11 is publish code. The row already says so. | Update the isolation line or move U6.11 to the Phase 3 and 4 side. | Open |
| X-14 | Workflows plan section 14 | Cross-phase map has no pivot nodes. Most edges are covered by existing phase edges. | Add U4.13 to U4.10's row and the beside-Phase-5 exception to the map. | Open |
| X-15 | `CLAUDE.md:11` | "H4 waits on PR #33" is stale. | "H4 passed 2026-12-02 (PR #33 merged)." | Open |
| S-05 | Plan U4.12 (101, 108) | A vendor-host URL can carry payload in path or query. The hostile-URL test would already fail it. | Limit agent URLs to a catalog host and `^[A-Za-z0-9/._~-]{1,200}$`, no query or fragment. Make the fixture use a catalog host. | Open |
| S-07 | Plan U7.7 (268-272, 384) | The 720 Actions minutes figure is a minimum even when the feature is off. | Use a job-level `if: vars.MODEL_TEXT != 'off'` and record measured minutes. | Open |
| S-09 | Plan:262, :267 | The rule 1 tripwire covers only `packages/matcher` and `packages/cli`, not `supabase/functions`. | Extend the check so only `publish_model_text` touches model-text code or `model_texts`. | Open |
| S-10 | Plan U7.7 (268, 269, 271) | Part two sets no `permissions:`. Rule 4 matches a key by name fragment. | `permissions: {}` at workflow level. Fix the secret name. | Open |
| S-11 | Plan:269, ARCH:118, D-53 | `publish_model_text` is described as writing the index too. `publish_index` should stay the only index writer, run last. | Reword: it writes the file and queues `publish_index`. | Open |
| F-11 | Plan U7.6 (249) | `fixtures/hostile-cve-text.json` is at a repo-root `fixtures/` that does not exist. | Put it beside U7.6's tests or U3.7's fixture and say which. | Open |

## U7.7 uncovered choices

Sound:
- Two parts, with the model key only in the `model-text` environment and part one limited to `contents: read` over public files.
- Part two re-fetches the record and recomputes the input hash, so a wrong or forged ID cannot publish.
- A hard cap of 20 items a run.
- The ops check reads the last runs of the workflow and fails when none succeeded in 25 hours.
- The rule 4 check-workflows idea (model key only in `model-text` jobs).

Need change:
- Off switch (S-01): flipping `MODEL_TEXT` must take published text off the live site within one run. Add a timed expected result.
- Injection dry run (C-05 / S-03): add a fixtures dispatch path that never publishes.
- Dry-run cost (C-06): dry-run must not run on the schedule.
- Rejections (S-04): remember them so one stuck item does not fail every hour or burn the key.
- Environment allowlist (S-02): add a dated D-58 line and enforce both allowlists.
- Truncated input (S-06): truncated fields make a CVE ineligible.
- Cost (S-07): skip the job when off. Describe 720 minutes as a floor.

## Pull-forward

Applies the verifier's notes. "Start now" means an executor can begin the stated slice without waiting on another unit.

| Unit | Slice | Start now or wait | Files | Missing prerequisite | Risk |
|---|---|---|---|---|---|
| U4.18 oracle input | Freeze the 2026-12-02 priority-measure cache as a committed fixture and re-run the recheck against it | Start now, first | `docs/research/data/priority-corpus-2026-12-02.json` (or trimmed cache layout), `docs/research/scripts/priority_table_recheck.mjs` read-only | The cache lives only in another session's scratchpad (`C:/Users/user/AppData/Local/Temp/claude/3db25b4fb6990961/006f82c4-b7ff-482e-a94a-7f490b7443a9/scratchpad/priority-measure`). Scripts read the raw layout, so keep it or add a converter. | Can be wiped at any time. Do not put it under `packages/cli`, which does not exist and would collide with U4.2. Check EPSS attribution. |
| U3.9 | Lint-only slice in `check-catalog.ts` for `trains[]` and `upgrade_url` (and `hosts[]` if F-07 is adopted), tests first | Start now, once F-05, F-06 and F-07 are settled on `main` | `scripts/check-catalog.ts`, `scripts/test/check-catalog.test.ts`, `scripts/test/fixtures/catalog-*` | U3.4 for the 1.1 schema and a free migration number. Migration, seed and schema wait. | Low. Run the seed tests, since `seed-catalog.ts` runs the lint. U2.4 edits the same file later. |
| U3.10 | Train rows and `upgrade_url` for the owner's own gear only | Wait | `catalog/vendors/fortinet.json`, `catalog/vendors/watchguard.json` | U3.9 lint merged, train-key rule (F-08), MSP trains after recruitment | The 12-month stale clock starts early. Rows may be re-keyed. |
| U3.11 | The pure `eolDisplay(row, today)` helper only | Start now, once F-09 names a home | A shared module such as `packages/display/src/eol.ts` and its test | A named home. The publish part needs U3.4, U3.5, U3.6. | A new workspace touches the root lock that Phase 1 W4 owns. Schedule outside that wave. |
| U4.12 | None | Wait | none | `packages/cli`, U4.7 output, U3.4, catalog hosts (F-07) | Anything built now is rewritten around U4.7. Not on the pilot path. |
| U4.13 | Only `eolDisplay` (see U3.11) | Wait | none | U4.5, U4.7, U3.11 publish, train mapping (F-08) | None if F-08 is fixed before Phase 3. Pilot path. |
| U4.14 | (1) Vector fixture for the 402 IDs from the cache, no re-download. (2) the owner labels 20 vectors. (3) Pure parse-and-map function after both. | Start now for the fixture. The labels are a gate. | Shared module path (F-09), fixture, `condition.ts` and its test | The owner's 20 labels, a named home, the CLI print path, `upgrade_url` publishing, dual vectors if publish-both (C-01) | Wording may change after pilot feedback. Share the fixture with C-02 and F-04 under one owner. |
| U4.16 | None | Wait | none | U4.12, U4.9 | Docs would describe a mode that does not exist. |
| U4.18 | (1) Commit the fixture (above). (2) Tests first: per-row, missing-SSVC floor, untagged device, urgent badge, KEV sort, CNA vs ADP, oracle counts at 9.0 and 7.0. (3) Pure table function over an internal input type, threshold as a named constant. | Start now (steps 1 and 2 at minimum) | Fixture; `packages/cli/src/priority/*` and `packages/cli/test/priority/*` only if U4.2's dispatch is told the folder exists, else a neutral shared path | U3.4 signals shape (adapter only), U4.2 scaffold, U4.5 wiring, C-01 | Collides with U4.2 if the folder is created first. Adapter reworked once the signals shape is fixed. Do not edit `packages/matcher`. |
| U6.7 | None | Wait | none | Q-01, U6.1, U6.3, U3.11 | No code home yet. |
| U6.9 | None beyond the U4.14 condition module and U6.11 measurement | Wait | none | U6.1, U6.2, U6.11, U3.5, U3.11 | None. |
| U6.10 | None. Pilot vendors' records carry almost no quote text. | Wait | none | U6.9, U6.11 | None. |
| U6.11 | Docs-only size measurement of a texts file for in-scope CVEs of the 7 catalog vendors since 2024, and its share of Supabase Free egress per visit | Start now, optional, measurement only | `docs/research/<date>-texts-file-size.md` plus a script under `docs/research/scripts` | Builder needs U3.5, U3.7, U3.4. The measurement needs a fresh pinned download (the cache covers only 402 IDs). | Low. Numbers grow, so record the date. |
| U7.6 | Optional `check-no-model-in-verdict-path.ts` tripwire with a mutation test | Wait. The reject check and injection set could be wasted if per-CVE pages go unused. | `scripts/check-no-model-in-verdict-path.ts` and its test | apps/web (U6.1), U6.9, the per-CVE usage record before U7.7 | Little value until `packages/cli` exists. `check-matcher-purity.ts` already covers the matcher. |
| U7.7 | check-workflows rule 4 (model key only in `model-text` jobs, no other secret in them, `CLAUDE_CODE_OAUTH_TOKEN` banned) with failing fixtures first, plus an `sk-ant-` gitleaks rule | Start now, after S-02's D-58 line is written so the allowlist work matches | `scripts/check-workflows.ts`, `scripts/test/check-workflows.test.ts`, `scripts/test/fixtures/workflows/*`, `.gitleaks.toml` | The rest needs U7.6, U6.9, U6.11, the `model_texts` migration and the owner's key | Low. Rule number 4 is free. The `model-text` name may be reviewed in Phase 7. Default gitleaks rules may already cover Anthropic keys (verify). |
| U7.8 | None. This is the owner reading real output. | Wait | none | U7.7 and the model API key | None. |

## Refuted

No finding was refuted in full. The verifiers refuted these sub-claims only.

| Finding | Refuted part | Reason |
|---|---|---|
| X-10 | "No unit publishes the vector for the site" | ARCH:133 and :231 show vendor files carry CVSS from the record. The fix is only a shared mapping module and the dependency. |
| X-03 | "U6.7 also needs U6.4" | U6.7 follows U6.3, which already comes after U6.4. |
| C-01 / F-01 | Severity must-fix | Downgraded to should. The pilot corpus has no record with both CNA and ADP CVSS, and U3.5 can publish both from `raw`. |
