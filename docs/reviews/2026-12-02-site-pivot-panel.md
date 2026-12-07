# Site pivot panel: agents, model text, priority, lifecycle fields, pitch

Date: 2 Dec 2026. Source of truth: `docs/DECISIONS.md`. Nothing in this record is applied yet.

## Panel and method

| Item | Detail |
|---|---|
| Personas | `msp-technician`, `adversarial-security`, `maintainer-cost`, `product-adoption`. 4 of 4 returned |
| Inputs | `docs/research/2026-12-02-site-pivot-research.md` (r1 to r7), D-65 and the 2026-12-02 dated line on D-34, `CLAUDE.md` rules |
| Method | Each persona took a position (accept, amend, reject) on a strawman per question, with a recommendation, reasons and a biggest risk. The recorder built each outcome from what the most personas could accept. Where personas conflicted on a point that `CLAUDE.md` rule 1, 3, 4 or 5 governs, the stricter reading won; the outcome says so. Points only one persona raised, and none opposed, are adopted and marked "uncontested" |
| Result | 5 questions, all 4 personas voted amend on each. Items for the owner are listed per question |

## QA. Agent access and rule 3

**Strawman.** Phase 4 ships `--json`, a JSON Schema and `SKILL.md`; a local stdio `mcp serve` after the pilot; no hosted MCP ever. Output meant for agents swaps client and device names for local aliases by default.

**Votes.** 4 amend.

**Outcome.**

1. Phase 4 ships `--json`, a published JSON Schema and `SKILL.md`. All four agree.
2. `mcp serve` comes after the pilot, and only if pilot MSPs ask (3 of 4). It is stdio only and read-only. Tools take no secrets as arguments; connector keys come from env or the keyring. No tool takes a URL or a path from the model. No hosted MCP, ever. (Rule 4 and rule 5; uncontested.)
3. Names. Plain `--json` keeps real client and device names, because technicians need them in tickets (3 of 4). Agent mode (`--json --for-agent`, and every `mcp serve` tool) replaces client and device names with stable local aliases by default. The alias map lives only in local state and never appears in output. Three personas wanted aliasing opt-in only; adversarial-security wanted it default in agent mode. This point is governed by rule 3, so the stricter reading wins for agent-facing output. `SKILL.md` examples use agent mode (msp-technician).
4. Agent mode carries no free text from CVE records (description, solutions, workarounds, configurations) and no `priority_reasons` prose. Only IDs, enums, versions, dates, numbers and advisory URLs. Governed by rule 5 (an attacker-written CVE description could steer an agent that also holds a PSA tool); uncontested.
5. Docs call this "name hiding", not anonymisation. Vendor, model, version and CVE set can still fingerprint a client, and the docs say so (msp-technician, adversarial-security).
6. Docs gain a section "What leaves your machine when an agent reads this": output is local; a hosted model's provider sees what you give it; use a local model for real client data. `SKILL.md` says the same, and says `unverified` and `not_listed` are never "fine".
7. `SKILL.md` ships inside the release and is listed in `SHA256SUMS` (D-51 dated line, B9).
8. When `--json` or human output goes to a pipe rather than a terminal, the CLI prints a one-line stderr notice about hosted models (maintainer-cost, product-adoption, adversarial-security).
9. Rule 3 is reworded (all four asked for it). Proposed text below.

**Dissent.**

- maintainer-cost and product-adoption: aliasing in any default mode adds local state, collision bugs and support work, and should ship only if the pilot asks. Overruled under rule 3 for agent mode only.
- msp-technician: aliases give false comfort because versions and the unpatched list still leak. Answered by item 5.

**Needs the owner.** The rule 3 rewording in `CLAUDE.md` (rule change).

**Proposed DECISIONS.md text.**

```
| D-66 | Agent access (Phase 4): `--json`, a published JSON Schema and `SKILL.md` ship with the CLI. A read-only stdio `mcp serve` follows the pilot only if MSPs ask; no hosted MCP. Agent mode (`--for-agent` and every MCP tool) emits only IDs, enums, versions, dates, numbers and advisory URLs, never CVE free text, and replaces client and device names with local aliases by default; the alias map stays in local state. Plain `--json` keeps names. MCP tools take no secrets, URLs or paths as arguments. Docs say what leaves the machine and call aliasing "name hiding". `SKILL.md` is listed in `SHA256SUMS`. | Rule 3 covers what our software sends; an agent harness the user runs is the user's act, but agent-facing defaults should not hand names or attacker-written text to a hosted model. | Proposed (panel), 2026-12-02. Rule 3 rewording needs the owner. |
```

Proposed rule 3 wording (for the owner): "The CLI and the in-browser page send inventory, versions, client or device names nowhere, and have no telemetry. Output files stay local. If the user passes output to a third party, a hosted model included, that is the user's choice; the docs list exactly which fields that output contains." The rest of rule 3 (whole-file fetches, secrets never in logs or output) is unchanged.

## QB. Design of model-written text (D-65)

**Strawman.** A scheduled CI job writes a fixed-section JSON per CVE (summary, who is affected, what to do) from CVE record fields and our rule output only. Numbers come from templates. Guards: no tools, schema output, a version and CVE-ID post-check, no invented workarounds, labelled with the source quote.

**Votes.** 4 amend.

**Outcome.**

1. Generated in a scheduled GitHub Actions job at publish time. Never at request time, never in the CLI or browser. All four accept.
2. Input: CVE record fields (description, solutions, workarounds, configurations) plus our structured rule output. No vendor CSAF or advisory text in v1 (r7). All four accept.
3. The model writes one field only: "what the bug is", at most 280 characters. "Who is affected" and "what to do" come from templates over our rules, plus verbatim CNA quotes labelled "vendor text". adversarial-security proposed this; product-adoption asked for the "affected" sentence to be a template. The others accepted the guards without objecting. A sentence saying who is affected is close to a verdict, so rule 1 governs and the stricter reading wins.
4. Guards. All strawman guards stay. Added (rule 5, stricter reading): the post-check also rejects any URL, IP, path or command-like token not in the input; any HTML or markdown; and scope-narrowing or safety words (only, not affected, safe, no action, unless, requires, disabled) not present in the input. The page renders the text as a text node only.
5. Inputs are hashed. Text is generated once per CVE per input hash. If the record changes, the text is hidden until regenerated. Rejected and withdrawn CVEs get no text.
6. Fail closed. Any check failure, cap hit or job error means no text and a template-only page, never a fallback text. (3 of 4 said this; none opposed.)
7. Scope: CVEs that are in KEV, or that reach "act" under the QC table, for at least one catalog product (3 of 4 narrowed scope; this is their common core). Other CVEs get template-only pages.
8. Review. No blocking per-item review (all four). Before text is first enabled, and on every prompt or model change, someone reads 20 outputs (product-adoption). After that, the owner reads a random 30 plus every new KEV item each month and logs it in `docs/reviews/` (adversarial-security; maintainer-cost and msp-technician also asked for KEV or weekly sampling). A kill switch unpublishes all model text (msp-technician).
9. Key. The model API key lives only in a new GitHub environment `model-text`, deployment branch `main`. Never in Supabase, Edge Functions or the CLI (all four). That job holds no Supabase key and hands text to the publish job as an artifact (rule 4, stricter reading). The key is a separate provider key with a hard spend cap.
10. Cost ceiling: USD 20 a month, hard cap at the provider, the job aborts at the cap and fails closed (3 of 4).
11. Page layout: template facts first; model text below, labelled, beside the source quote (msp-technician). Label wording is in QE.
12. Phase. The per-CVE page is not v1 core for the pilot. It ships template-only in Phase 6, linked from table rows. Model text switches on later (Phase 7 target), after a measured error rate on 50 labelled items (adversarial-security; maintainer-cost "added later").

**Dissent.**

- adversarial-security: wanted text for all in-scope CVEs, since a narrow set still needs every guard.
- maintainer-cost: wanted a USD 10 cap and to drop KEV review if the post-check rejects under 2 percent in month one.
- msp-technician: wanted the per-CVE page in Phase 5. product-adoption: wanted model text live in Phase 6.

**Needs the owner.** Spend of up to USD 20 a month; a model provider account and a new secret in a new GitHub environment `model-text`; adding the per-CVE page to Phase 6 and model text to Phase 7 in `docs/ROADMAP.md`; agreeing to the monthly review time.

**Proposed DECISIONS.md text.**

```
D-65 dated line: 2026-12-02 (panel, proposed): A scheduled GitHub Actions job writes one model field per CVE, "what the bug is", at most 280 characters, from CVE record fields and our rule output only; no vendor CSAF in v1. Who is affected and what to do come from templates and labelled CNA quotes. Text only for CVEs in KEV or at "act" for a catalog product. Post-check rejects versions, CVE IDs, URLs, IPs, paths, command tokens, markup and narrowing words not in the input; rendered as text only; regenerated per input hash; none for rejected or withdrawn CVEs; fail closed. No blocking review: 20 read before enabling and on each prompt or model change, then a monthly sample of 30 plus every new KEV item in `docs/reviews/`; a kill switch. Key in GitHub environment `model-text` (branch `main`), no Supabase key in that job, USD 20 a month hard cap. Per-CVE page template-only in Phase 6; model text in Phase 7 after a measured error rate on 50 labelled items. Spend, account, secret and roadmap need the owner.
```

## QC. Revised priority table (D-34)

**Strawman.** The 8-row table at the end of r4. Questions: rows (6 or fewer), CVSS >= 7 in "schedule", missing SSVC, "act (urgent)" as level or display, and what to measure first.

**Votes.** 4 amend.

**Outcome.** Five rows, three levels, first match wins.

| # | Condition | Level |
|---|---|---|
| 1 | In KEV, or SSVC Exploitation = active | act |
| 2 | Internet-facing and Automatable = yes and Technical Impact = total | act |
| 3 | Internet-facing and (Exploitation = active or EPSS >= 0.10) | act |
| 4 | Automatable = yes, or Exploitation = poc, or EPSS >= 0.04, or (CVSS >= 9.0 with AV:N and PR:N) | schedule |
| 5 | Otherwise | track |

Notes on the table:

- Row 1 takes adversarial-security's "or Exploitation = active". The other three tables had no row for active exploitation on gear not marked internet-facing, so it fell to the lowest level. No persona argued for that.
- Row 2 follows three personas. adversarial-security's looser row (Automatable = yes alone, with a vector fallback when Automatable is not assessed) was not adopted; its own biggest risk was flooding "act".
- Row 4: EPSS 0.04 (3 of 4; maintainer-cost wanted 0.10). The CVSS clause: three personas used CVSS >= 9.0 with network vector and no login. Whether it also needs internet-facing split 2 to 2; it is left without that condition so the row errs towards showing an item.
- CVSS >= 7 no longer puts an item in "schedule" (3 of 4). CVSS is shown beside every item.
- Device criticality is not a row in v1 (3 of 4). It stays a user sort key.
- "Urgent" is a display badge and sort key, not a level (all four). Shown on row 1 items that are also internet-facing, Automatable = yes or Technical Impact = total. Row 1 items sort first by KEV dueDate and show the ransomware flag.
- Missing SSVC shows "not assessed" beside the level. It never counts as "no" and never lowers the level (all four).
- When the CNA and CISA-ADP vectors or scores differ, the more severe one is used (adversarial-security; uncontested).
- The level names are act, schedule, track (2 of 4 used "track"; the others used "low" or "lower").

Measure on the 402-record corpus before any threshold moves (Q-02 stays open until the Phase 4 pilot):

1. Items per row and per level, per product. "act" must stay a minority.
2. Share of KEV items that land in "act" by rows 2 to 4 with the KEV flag hidden (recall before CISA reacts).
3. SSVC coverage per field and per vendor; how often "not assessed" shows.
4. How many items that CVSS >= 7 used to put in "schedule" now land in "track".
5. The EPSS v5 score distribution, since its thresholds are not calibrated.

**Dissent.**

- adversarial-security: keep CVSS >= 7 as a "schedule" safety net and a criticality row; add a CVSS vector fallback when Automatable is missing, because Vulnrichment gaps can quietly drop an exposed, unauthenticated bug.
- maintainer-cost: EPSS 0.10 in row 4.

**Needs the owner.** None. Q-02 thresholds stay with the owner after the pilot, as already recorded.

**Proposed DECISIONS.md text.**

```
D-34 dated line: 2026-12-02 (panel, proposed): Table replaced by five rows, first match wins. 1 In KEV or SSVC Exploitation = active: act. 2 Internet-facing and Automatable = yes and Technical Impact = total: act. 3 Internet-facing and (Exploitation = active or EPSS >= 0.10): act. 4 Automatable = yes, or Exploitation = poc, or EPSS >= 0.04, or CVSS >= 9.0 with AV:N and PR:N: schedule. 5 Otherwise: track. CVSS >= 7 and device criticality are no longer rows; criticality is a sort key. "Urgent" is a badge on row 1 items that are internet-facing, Automatable = yes or impact total; they sort by KEV dueDate and show the ransomware flag. Missing SSVC shows "not assessed" and never lowers a level. Where CNA and CISA-ADP differ, use the more severe. Before thresholds move, measure on the 402 records: counts per row and product, KEV recall of rows 2 to 4 with KEV hidden, SSVC coverage, items moved from schedule to track, EPSS v5 distribution. Q-02 stays open.
```

## QD. End of life, upgrade target, workaround, condition

**Strawman.** (1) End of life is display only, hand-curated with `source_url` and `as_of`; endoflife.date only after a written licence. (2) Upgrade target from CVE `solutions`, else our fixed-in. (3) Workaround from CVE `workarounds`, else "none listed by vendor". (4) Condition: a "reachable remotely with no login" line from the CVSS vector.

**Votes.** 4 amend.

**Outcome.**

1. End of life.
   - Display only, never a verdict input (all four). Hand-curated rows in `catalog/vendors/*.json` with `source_url` and `as_of`. endoflife.date only after its data licence is confirmed in writing (all four).
   - "Unknown" is never blank and never green. A row whose `as_of` is over 12 months old shows "unknown (stale)" (adversarial-security; msp-technician also asked for a visible stale date).
   - When a train is end of life and the verdict is `not_listed`, show: "Vendor may no longer assess this release for new CVEs. No listing is not evidence of safety." The verdict does not change (adversarial-security; uncontested).
   - Phase and hardware: the panel split. msp-technician and adversarial-security want rows in Phase 3 (CLI display Phase 4) with hardware end of life in scope, keyed on the optional `model` column. maintainer-cost (Phase 5 or later, at most 10 rows) and product-adoption (Phase 7 or later) want it later and hardware out of v1. The owner decides; see below.
2. Upgrade target, Phase 3 table and Phase 4 CLI (3 of 4).
   - The fixed-in version from our rules comes first, for every vendor (msp-technician).
   - The CVE `solutions` text appears as a labelled vendor quote and is never parsed into a value. Rule 5 governs, so the stricter reading wins.
   - "Fixes this CVE" is shown apart from "lowest version with no listed CVE in this train". When our fixed-in differs from the quote, flag the mismatch (adversarial-security; uncontested).
   - Link the vendor's upgrade tool. Intermediate hops and regressions are out of scope (all four).
3. Workaround, Phase 3 table and Phase 4 CLI (3 of 4).
   - CVE `workarounds` text, verbatim, labelled "mitigates, does not fix". Otherwise "none listed by vendor" with the advisory link.
   - It never lowers priority or changes a verdict. Rule 1 governs; uncontested.
4. Condition, Phase 4 CLI and Phase 6 page (2 of 4 placed the page at Phase 6).
   - Show attack vector and privileges as neutral, labelled facts, for example "CVSS vector: network, no login" or "needs login (PR:L)". Never "not remotely exploitable", and no claim on whether a feature is enabled (all four).
   - Palo Alto `configurations` text is quoted with "the verdict assumes this applies to you" (adversarial-security; uncontested).
5. Cut from v1: intermediate upgrade hops, regression notes, any feature-enabled claim, and any promise of per-vendor coverage of `solutions` (SonicWall, Cisco and Netgate fill it 0 of 75 times). Where text is empty, the page says so plainly with a footnote.

**Dissent.**

- maintainer-cost: the CVSS-vector line belongs in Phase 3; end of life at most 10 rows, hardware out.
- product-adoption: end of life Phase 7 or later, hardware out.
- adversarial-security: upgrade and workaround text in Phase 6, not Phase 3.

**Needs the owner.** Roadmap placement: adding upgrade-target and workaround fields to Phase 3 and 4, and the condition line to Phases 4 and 6. Pick the end-of-life phase and whether hardware end of life is in scope (panel split 2 to 2).

**Proposed DECISIONS.md text.**

```
| D-67 | Lifecycle and remediation fields. End of life is display only, hand-curated in `catalog/vendors/*.json` with `source_url` and `as_of`; over 12 months old shows "unknown (stale)"; "unknown" is never blank or green; an end-of-life train with a `not_listed` verdict shows a banner that no listing is not evidence of safety. endoflife.date only after a written licence. Upgrade target: our fixed-in version first, CVE `solutions` as a labelled quote never parsed into a value, "fixes this CVE" kept apart from "lowest version with no listed CVE", mismatches flagged, vendor upgrade tool linked (Phase 3 table, Phase 4 CLI). Workaround: CVE `workarounds` verbatim, labelled "mitigates, does not fix", else "none listed by vendor" with the advisory link; never changes priority or verdict (Phase 3, Phase 4). Condition: neutral facts from the CVSS vector, never "not remotely exploitable" or feature-enabled claims (Phase 4 CLI, Phase 6 page). Cut: upgrade hops, regressions. | Technicians need the fix and any stopgap first; these come from fields we already ingest. Vendors often stop assessing end-of-life trains, so `not_listed` there is the quietest false negative. CNA text is untrusted (rule 5). | Proposed (panel), 2026-12-02. End-of-life phase and hardware scope: the owner. |
```

## QE. Site orientation and pitch

**Strawman.** Checker first, lowest-clear-version table under it, CLI secondary; the Phase 3 table leads until the Phase 6 checker exists. Hero: "10 CVEs name your FortiOS. 1 applies." Three claims; avoid "AI-powered", "safe" and absolute accuracy claims.

**Votes.** 4 amend.

**Outcome.**

1. Order. Until the checker exists, the Phase 3 table leads. After Phase 6, the checker leads, the table sits under it, and the CLI download is the secondary button (all four).
2. The checker stays in Phase 6 (3 of 4). Built before the Phase 2 version patterns, it would show mostly `unverified` or wrong results.
3. Checker privacy (rule 3, stricter reading; uncontested): it runs fully in the browser; the version is never in the URL or query string; no third-party scripts; CSP `connect-src` limited to the data host; no analytics.
4. Every checker result shows: "not_listed means no CVE record names this version, not that it is safe. Unverified means we could not decide." (adversarial-security; uncontested.)
5. Hero: "Which CVEs apply to the exact version you run." The pilot figure goes in the subline as a dated example, never alone: "Pilot, 2026-11, two products, 402 records: FortiOS 7.6.8 is named in 10 CVEs; 1 applies. WatchGuard 2026.4: 17 named, 0 apply. Not an accuracy measure. Method." All four allow the pilot figure before the labelled-set accuracy exists only with its date, sample size and method link.
6. Rename "lowest clear version" to "lowest version with no listed CVE". "Clear" makes the same promise as "safe" (adversarial-security; uncontested).
7. Claims: version-level verdicts instead of mentions; one cross-vendor ranking where "unverified" is shown with its reason, never hidden; nothing about clients leaves the machine, with open data. The "published miss rate" claim waits until Phase 7 publishes the rate (adversarial-security, product-adoption).
8. D-65 text is described on each text block, not site-wide. No AI wording in the hero or nav, and never "AI-powered" (all four). Label: "Plain-English summary written by a language model from the CVE record. It can be wrong. Verdicts, versions, fixes and priorities never come from it. Source text below."

**Dissent.**

- msp-technician and maintainer-cost: wanted the pilot number in the hero line itself, because a concrete figure sells better. Overruled because "1 applies" as a headline trains readers to dismiss the other nine.
- msp-technician: wanted a minimal one-product checker in Phase 3, since it reuses the matcher.

**Needs the owner.** None.

**Proposed DECISIONS.md text.**

```
| D-68 | Site orientation. The Phase 3 table leads until the Phase 6 checker exists; then checker first, table under it, CLI download secondary. Hero: "Which CVEs apply to the exact version you run." The pilot figure appears only in a dated subline with sample size, "not an accuracy measure" and a method link. "Lowest clear version" is renamed "lowest version with no listed CVE". Every checker result explains `not_listed` and `unverified`. The checker keeps the version out of the URL, loads no third-party scripts, limits CSP `connect-src` to the data host and has no analytics. No miss-rate claim before Phase 7 publishes it. Model text is labelled per block; no AI wording in the hero or nav. | The audience distrusts AI claims and accuracy claims; a two-product figure is not a rate, and a headline "1 applies" teaches dismissal. Rule 3 covers anything typed into the checker. | Proposed (panel), 2026-12-02. |
```
