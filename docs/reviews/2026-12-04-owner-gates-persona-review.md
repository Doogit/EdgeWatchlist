# Persona panel on the owner's open gates (2026-12-04)

The owner asked what his sign-off on K-CSV (#56), K-LABELS (#61) and the prep drafts (#60) actually needs, and asked for a review from the users' point of view.

Panel: 5 personas, all sonnet, each reading only the files under review.
- **Sam:** small-MSP technician.
- **Dana:** MSP owner.
- **Priya:** solo IT admin at a nonprofit.
- **Morgan:** privacy skeptic.
- **Lee:** vulnerability analyst.

Each item had 2 or 3 of them. A fresh opus agent per item merged the reviews, checked them against the files, and dropped any finding that was wrong. Workflow `w1x83y4c5`.

How to use this: each section lists at most 5 decisions. Most are marked "fine to accept as recommended", so a reply such as "csv: 1A 2B 3 4B 5 yes" is enough. The "Fix before sign-off" items are agent work on the PR, done after your answers.

## K-CSV: CSV spec 1.0 (PR #56)

**What sign-off means.** You accept `docs/csv-spec.md` as the 1.x contract for the file MSPs feed the CLI. After that, within 1.x we can only add optional columns and new accepted values. The device key, column meanings and current values are fixed until a 2.0. Message wording, CLI flags and summary lines can still change later.

**Panel verdict**
- MSP technician: sign off with changes. Usable from a PSA export, but blank `internet_facing`, the device key and exit 0 on unchecked rows would mislead a first real file.
- MSP owner: not as is. The criticality scale and the device key must be settled first, and Excel files need clearer handling.
- Privacy reviewer: not as is. Agent-mode messages repeat cell text, and the first-row-wins duplicate rule can hide an affected device.

**Decisions for the owner**
1. **Device key.** A: keep (client, device), as D-55 says, and document how to name HA pairs and second components (`fw-01-a`, `fw-01-vpn`) and sites (`site1-fw-01`). B: key on (client, device, vendor, product). Panel recommends A (technician; privacy did not object). Dissent: the owner wants B because one box can carry two watched products. B changes D-55 and needs a dated line. This cannot change after 1.0.
2. **Criticality scale.** Drafted: `1`, `2`, `3` with 3 = high, plus `low`/`medium`/`high`. Many PSAs use P1 = most critical, so a `1` would silently rank a core firewall lowest. Options: A keep as drafted; B keep it, state the direction in the column table and print a one-line note when numbers are used ("criticality 1 read as low"); C words only. Panel recommends B (the owner prefers C). B matches the merged `packages/display` code. Fine to accept as recommended.
3. **Duplicate device rows with different versions.** Drafted: the first row gets a verdict and later rows are `unverified`. If the first row is the old version, the device can show "not affected" when it is affected (rule 2). Recommend: mark every row in the conflict `unverified`, and treat an exact repeat as a warning only. Fine to accept.
4. **Exit code when some rows are `unverified`.** Drafted: exit 0. A scheduled job then shows green while devices went unchecked. Options: A exit 0; B a `--strict` flag gives a distinct non-zero code; C non-zero by default. Recommend B, plus a summary line on every run, and list all exit codes in the spec. Technician and owner chose B; privacy chose C. Fine to accept B.
5. **Rules that cost nothing now and cannot be added later.** (a) Reserve headers starting `x_` for users, so a later 1.x column never clashes with their own columns. (b) Promise that values in unknown columns are never read into output, logs or state. (c) Define how keys are compared: Unicode NFC, trim non-breaking spaces, case-insensitive the same way in every locale. (d) Say whether `model` (hardware model) may ever affect a verdict in a later 1.x release. Recommend yes to (a) to (c), and "allowed in a minor version" for (d). Fine to accept.

**Fix before sign-off** (all three agree, or one raised it and the file confirms it)
- Run summary (section 5): print counts of unverified rows, warnings, out-of-scope rows, devices assumed internet-facing, merged spellings, and the top unmatched vendor/product pairs.
- `internet_facing` (section 2 table): say in the table that blank means "ranked as internet-facing". Keep the D-34 (c) rule.
- Delimiter and Excel (sections 3 and 9): say comma only. If the header holds semicolons or tabs, say so. UTF-8 error text: "In Excel choose CSV UTF-8 (Comma delimited)".
- Lone CR (section 3): inside a quoted field, keep it as text, so an ignored notes column cannot fail the whole file. The error for CR-only line endings should name the line and the Excel save option.
- Missing column (section 9): list the headers that were found. A `--map customer=client` option is CLI work and not a contract change.
- Version (section 5): warn that Excel turns `10.10` into `10.1` before the CLI reads the file. Tell users to format the column as Text.
- Agent mode (sections 1 and 9): the vendor/product, `internet_facing` and `criticality` messages repeat cell text, which can hold a client name. In agent mode, print only the line number and a fixed code.
- One bad tag (section 5): keep the valid tag. Today a bad `criticality` throws away a valid `internet_facing=no` and raises priority. This needs the U4.18 change the spec already flags.
- Missing-product link (section 5): add "This goes to a public issue. Use the vendor's product name, not your client's."
- Top of the file: list the 5 decisions above as "cannot change in 1.x". Mark everything else "changeable".

**Can skip.** The other "Proposed" items: BOM, header required, empty file is an error, trimming, RFC 4180 quoting, blank lines, size and row limits, the quote prefix in CSV output, and no version field in the CSV. All three personas would accept them as a block. They fail loudly and only limits are binding, which may rise in 1.x but never fall. Also skip `--map`, `--assume-internal` and the Excel apostrophe. They are CLI or doc details, not contract.

**Time.** About 15 minutes: read decisions 1 to 5 and answer each with a letter. Then about 5 minutes on the fixed spec after the fixes land.

## K-LABELS: labelled set (PR #61)

**What sign-off means.** You agree that these 47 labels (35 CVEs, 7 vendors) are correct answers taken from the vendors' own advisories, so they can be used as ground truth. After that, CI uses the `affected` labels to catch the matcher getting worse (D-63). Later, the same set feeds the miss rate on the coverage page (D-45, Phase 7). Signing off now does not mean the set is big enough to publish a number.

**Panel verdict**
- Analyst: sign off with changes. The labels are right, but the set leans toward easy advisories, and the docs don't say so.
- MSP tech: sign off with changes. Good as a seed, but it barely covers FortiGate, Meraki, SonicOS and UniFi gateways, which is the gear MSPs run.
- My check: 4 of 4 labels match their advisories (Cisco APIC 6.0(6b), QNAP File Station 5.5.0.0 and 5.5.6.4847, FortiSandbox 4.4.9, pfSense SA-26_35). The SonicWall and UniFi pages need a browser to load, so a plain fetch could not check them.

**Decisions for the owner**
1. **Accept now as a seed, or top up first?** Options: accept as is; accept now and top up before any number is published; redo. Recommend: accept now for the CI regression check, and top up before Phase 7 publishes a rate. The top-up adds edge products (FortiOS, Meraki MX/MR/MS, SonicOS, UniFi gateway or switch, Firebox), a fixed-version label for each Cisco and WatchGuard CVE (they have no `not_affected` labels today), and a few versions on trains the advisory doesn't list. Both personas agree. *Fine to accept.*
2. **How many labels before a vendor counts as "validated"?** D-45 says there is a minimum but gives no number. Options: 5 (today's set), 10, or 20 `affected` labels. Recommend: 20 `affected` labels per vendor. Until then all 7 vendors show "unvalidated". The tech chose 20. The analyst only said "above 5", so there is no real dissent. *Fine to accept.*
3. **What does `affected` mean?** Recommend: the version is inside the advisory's stated range. Settings, platform and feature conditions are ignored. An optional free-text `conditions` field records them where the advisory has some. Both personas agree. *Fine to accept.*
4. **What about CVEs whose advisory gives no version range?** Options: leave them out and publish how many were skipped; or add a third label value meaning "the matcher must say unverified". Recommend: leave them out and publish the skip count. The tech wanted the third value. We reject it because a CVE record can carry a range even when the advisory has none, so "must be unverified" would sometimes be a wrong label.
5. **Pin each label to the advisory's revision?** Recommend yes: add the page's revision or last-updated date and `retrieved_on`. Vendors edit their advisories, and without this nobody can tell a matcher miss from an advisory edit. Two vendors' pages also need a browser to read, which makes rechecking harder. Both personas agree. *Fine to accept.*

**Fix before sign-off** (small doc and field edits on PR #61)
- `README.md`: give the counts: 35 CVEs, 47 labels (36 `affected`, 11 `not_affected`). D-45 counts records, so its "30 to 40" reads differently.
- `README.md`: define `affected` (decision 3). Say `not_affected` means "at or above the stated fixed version in the same train". Today every negative sits on the fixed version, and none is a version the vendor never listed.
- `README.md`: add a limits paragraph. The set covers only advisories that state a version range. 13 candidates were skipped (2 Cisco advisories defer to the Software Checker, and several pfSense and QNAP CVEs have no usable advisory). Cisco and WatchGuard have no negatives. About 5 CVEs per vendor, and pfSense's 12 labels come from 5 CVEs, 4 of them with the same range line.
- `labelled-set.json`: fill `conditions` where the advisory has them. Known cases: CVE-2024-20509 (AnyConnect VPN enabled), CVE-2026-4266 (Access Portal only; not T15/T35), CVE-2023-25610 (Fortinet's "special note"), and CVE-2026-138722 and CVE-2026-142041 (Windows only).
- `labelled-set.json` and `README.md`: add the revision field and `retrieved_on` (decision 5).
- `SAMPLING.md`: one line saying each vendor got the same number of random picks, not weighted by what MSPs run. Also say the loose product match let in a wrong vendor product once (CVE-2024-45319, SMA 100 vs SMA 1000), so the pool sizes include some false matches.

**Can skip**
- The 47 entries in `labelled-set.json`. Eight checks across the panel and me all matched, so rereading the quotes adds little.
- The SKIPS.md rows and the reproduction steps in SAMPLING.md. The limits paragraph sums them up.
- Two panel numbers were wrong and have been corrected above: the tech said 51 labels with 12 negatives (it is 47 and 11) and 6 QNAP skips (it is 5).

**Time.** About 10 minutes to read this and reply "accept 1 to 5 as recommended". The fixes are agent work on the PR. The top-up in decision 1 is a later unit, not part of this sign-off.

## CP-1: pilot recruitment note and intake form (PR #60)

**What sign-off means.** You agree to send the note and the form to real MSPs under your own name. After that, every claim in them is a promise from you: the privacy line, the time asked, and what they get back. Answers then feed the first console connector choice (Q3, Q4) and the end-of-life catalog work (Q1, Q2).

**Panel verdict**
- MSP owner: not as is. Fine to send after three fixes: name the form tool, give a date or wait for a build, and say who you are and that there is no sales follow-up.
- Solo IT person: not as is. Fill every placeholder, state the AI-assistant caveat, and say who can join.
- Privacy skeptic: not as is. The form itself leaks nothing; the note's privacy wording overpromises in two places.

**Decisions for the owner**
1. **When to send?** A) now, saying the program is coming; B) only once a release with first-run steps and checksums exists; C) a short "interested?" note now to a small trusted group, the full ask later. Panel: C, or B if the build is about a month away. All three agree. *Fine to accept as recommended.*
2. **Where do answers go, and for how long?** A) hosted form tool; B) plain email reply, no form; C) privacy-focused or self-hosted form. Panel: B for this size of pilot, else C; delete answers when the pilot ends, sooner on request. Mild split: owner and solo prefer email, privacy prefers an EU-hosted form. *Fine to accept: email, delete after the pilot.*
3. **State the AI-assistant caveat (D-66) in the note?** Yes in one sentence, or only in the program's docs. Panel: yes, in the note. All three agree. Rule 3 already says the docs must say products and versions leave the machine. *Fine to accept.*
4. **What do pilot MSPs get, and do you promise no sales contact?** Panel: yes to both, in writing (early use, a say in which vendors come first, contact details used only for the pilot). Costs nothing for a non-commercial tool. *Fine to accept.*
5. **Who and how many?** Note says "2 or 3 MSPs"; D-49 counts 3 to 5 sessions. Panel: MSPs only (say small in-house IT gets the browser page later); say "2 or 3 MSPs, about 3 to 5 sessions in total"; reply to everyone either way. *Fine to accept.*

Also confirm the drafter's own suggestion in the form's note: Q4 "Not sure" counts as no signal (WatchGuard first by default, D-39).

**Fix before sign-off** (panel agrees; checked against the files)
- Note line 35 and form Q8, "[form tool] ... I am the only person who reads them": name where answers sit, say only you read them, and give the delete date.
- All placeholders ([30 minutes], [20 minutes], [recipient], [intake form link], [the owner's name], [contact details], form Q7): fill them; time the run on a real build, and say the 30 minutes excludes making the CSV.
- Note line 21, "Your inventory never leaves it": add "The program downloads only whole public data files and sends nothing about your gear. If you paste its output into an AI chat, that company sees it."
- Note line 31, "is meant to be marked unverified": drafting text a reader would see. Say "this is an early build" and explain "unverified" means "check by hand, never safe".
- Note line 33, unsigned program: say it comes from the GitHub release page, with checksums published there (D-51), not mailed with the file. Check the SmartScreen wording on a real build first.
- Note line 19: add one sentence on who you are and "no sales, no upsell, no mailing list". Correction to the panel: it asked you to link the open repo, but the repo is private today. Either make it public before sending or drop that link.
- Note line 26: say what the CSV needs (vendor, product, version columns) and that you will send a template.
- Note line 27, the call: say it is not recorded, nothing is quoted by name without asking, and no screen-sharing of real client data.
- Form Q4: add "The key stays on your machine and is never sent to me. No connector exists yet; this is interest only." Meraki has no read-only key and the connector refuses write keys (D-57), so a Meraki "yes" needs that line.
- Form Q2, Q3, Q6: mark optional; say "release line (for example FortiOS 7.2)" instead of "train".

**Can skip**
- The source lists and URLs at the top of both files and the "Note for the owner" block: internal, not sent. Just make sure they are not pasted into the real form (split them out before building it).
- Nits (QNAP missing from Q3 is on purpose, as there is no public QNAP API; macOS chip hint; "Hi [group]" wording): log in nits.md, no decision needed.

**Time.** About 15 minutes to accept the five decisions as recommended. Filling placeholders and the real timing run need a built release, so they come later.

## CP-6 U2.4 catalog review packet and CP-8 K-EOL source packet (PR #60)

**What sign-off means.** For the catalog packet, you pick, product by product, what goes into the catalog fields: the version format check, platforms, which filers count as "the vendor", and aliases. Each part then becomes its own PR that changes `catalog/vendors/*.json`, and users see the result. For the EOL packet, you agree which vendor pages may be used as sources for end-of-life dates. Later, at K-EOL, you open each source link yourself before any date is shown to users.

**Panel verdict**
- MSP technician: not as is. Neither packet shows what a user will see, and the names techs type (FortiGate, Meraki MX, UniFi gateways) are missing.
- Security analyst: not as is. Approve the EOL packet as a list of leads only. Approve the catalog packet once it has tested patterns and a recommendation in the Part 3 boxes.

**Decisions for the owner**
1. *Cut the review down?* Options: review all 108 products; review only the 15 to 20 products MSPs run (FortiOS, Meraki, ASA, FTD, SonicOS, pfSense, Fireware, UniFi) and leave the rest at "keep none" for now; or accept "keep none" everywhere until after the pilot. Panel: the short list. **Fine to accept as recommended.**
2. *Who counts as "the vendor filed this" (Part 3)?* Options: only the vendor's own id; also HackerOne for Ubiquiti; also VulnCheck for Cisco. Panel: only the vendor's own ids (Cisco, Fortinet, SonicWall, QNAP, WatchGuard, Ubiquiti `fe490ce8`). Exclude VulnCheck and HackerOne. Netgate: keep none. Why: trusting a re-filer could mark a vulnerable version "not affected". Excluding only gives more "unverified", which is the safe side. **Fine to accept as recommended.**
3. *Version format check: who writes it?* Options: you write a pattern for each product from the 3 sample strings; an agent proposes a pattern tested against every version string seen, and you accept or reject it; or no pattern for v1. Panel: the agent proposes tested patterns. Use "keep none" where there are too few samples. Dissent: the technician would set patterns only for the short list. Note: this needs you to waive the packet's "nothing proposed" rule.
4. *Which end-of-life date do users see?* Vendors publish several dates (Fortinet: end of engineering support, then end of support about 18 months later). Options: the date security fixes stop; the final support date; or both, labelled. Panel: show "fixes stop" as the main date, and show both where a vendor gives two. Showing the later date makes a device look safe for longer than it is. (Analyst only; the technician did not raise it.)
5. *Allowed hosts and "unsupported" with no date.* Panel: do not allow forum hosts (community.fortinet.com, community.ui.com); keep those posts as leads only. Show pfSense releases that Netgate marks "unsupported" as "unsupported, no date stated", not as "unknown". This needs the U3.10 row to allow a status with no date. **Fine to accept as recommended.**

Smaller one-line calls the panel also made: add `Gen5` and `Gen6` to SonicOS platforms (CVE-2024-40766 names them); decide once whether endpoint apps (FortiClient, Secure Client, Jabber, WatchGuard Agent) stay in scope; merge `pfsense` into `pfsense-ce`/`pfsense-plus`.

**Fix before sign-off** (both reviewers agree)
- Catalog packet, "How to use it": say whether the pattern checks what the user types or the vendor's CVE string. Samples like `MR 33.1.2`, `7.3.3-7015 and older versions` and ASA `9.16(1)` show that the two can differ.
- Catalog packet, aliases: add the names users type now: FortiGate, Meraki MX/MR, UDM/USG. Grep finds no "FortiGate" in the catalog. Say plainly that Meraki MS is not in the catalog.
- Catalog packet, Part 1: `kind` and `version_hint` show "no source found" on every row. Draft sourced hints for the short-list products only, and mark the rest as deliberately empty.
- Catalog packet, Part 3: next to each include/exclude box, write one plain sentence on what each choice does.
- Catalog packet: mark rows that cite the same CVE record (FortiManager, FortiAnalyzer and FortiManager Cloud all cite CVE-2025-61625).
- EOL packet, QNAP: all 15 app rows point to the QTS 5.2 news post marked "yes", but the post covers the operating system, not the apps. Remove those rows and mark the apps "no source found".
- EOL packet, Fortinet: do not give all 22 products one unconfirmed script-rendered page. Mark it "source not confirmed", and split FortiOS (needed now) from the other 21 (later).
- EOL packet, Cisco: replace the 20 "same / not read" rows with one line, "no source found for these". Add Meraki's own documentation site as an unconfirmed lead.
- EOL packet, SonicWall: the table lists hardware models. Mark the firmware rows "hardware only; no firmware source found".
- EOL packet, top: say how many of the 108 products will have a date at launch (very few).

Dropped after checking: the claim that 9 QNAP products are missing from catalog Part 1 is wrong. They are there (for example `hybrid-backup-sync` at line 117).

**Can skip**
- The ~90 Cisco enterprise, QNAP app and Fortinet cloud rows in Parts 1 and 2, if you accept decision 1.
- Part 4 (aliases), apart from the user-typed names above. It waits for the backfill (CP-5).
- The vendor-level sources table and the per-row evidence links. The reviewers read them.

**Time.** About 20 minutes to accept the recommendations and the short list, once the fixes are in. A full 108-product review would take hours.

## The owner's answers (2026-12-05)

Rule: where the panel agreed, take its recommendation. Where it did not, settle the question with external research, recorded in `docs/research/2026-12-05-gate-questions-research.md`.

**Accepted as recommended (panel consensus):**
- K-CSV: decision 3 (every conflicting duplicate row is `unverified`; exact repeats only warn), decision 5 (a) to (d), and every "Fix before sign-off" item.
- K-LABELS: decisions 1, 2, 3 and 5, and every "Fix before sign-off" item. The top-up before Phase 7 is a later unit.
- Catalog and EOL packets: decisions 1, 2 and 5, the one-line calls, and every "Fix before sign-off" item.

**Settled by external research (no consensus):**
- K-CSV decision 1 (device key), decision 2 (criticality scale) and decision 4 (exit code when rows are `unverified`).
- K-LABELS decision 4 (CVEs whose advisory states no range).
- Catalog packet decision 3 (who proposes version patterns, and for which products) and decision 4 (which end-of-life date users see; raised by one persona only).

**Pilot (CP-1):** no outreach to any MSP until a complete build meets the v1 goals and requirements. The note and form stay as drafts in #60. Pilot decisions 1 to 5 are deferred and will be applied when outreach is near. This is recorded in the CP table of the dynamic-workflows plan.

