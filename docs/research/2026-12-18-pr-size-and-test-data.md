# PR size and test data (2026-12-18)

## Why

A description-data check PR reached +22,303 lines, about 19k of them copied fixtures: whole CVE records, a full catalog snapshot and published files. It also re-implemented reading code that already exists and was hardened elsewhere, and grew across five review rounds. This note records what small-change guidance says, and the rule we adopted.

## Findings

- **Google eng-practices, small CLs** (https://google.github.io/eng-practices/review/developer/small-cls.html): about 100 lines is reasonable and 1,000 is usually too large. File count matters: 200 lines over 50 files is too large. A reviewer may reject a change for size alone. Plan the split before coding. Stack changes, split by layer with stubs, or split by sub-feature. Do a refactor in a separate change first.
- **Chromium cl_tips** (https://chromium.googlesource.com/chromium/src/+/HEAD/docs/cl_tips.md): keep a change under 500 lines including tests. Separate refactoring from behaviour changes. Tag split changes with the same tracking id.
- **Builders over fixtures** (https://dev.to/everlyhealth/replace-your-test-fixtures-with-builders-4602, https://remysharp.com/2016/01/28/fixing-fixtures): builders carry valid defaults, and each test states only the fields it uses. Vendored data in fixtures bloats changes.
- **Static JSON only for external payloads**, kept small, with large ones checked against a schema (forge-orm FIXTURES.md, https://raw.githubusercontent.com/johnsonfash/forge-orm/HEAD/docs/FIXTURES.md). Mutate a real captured payload for edge cases (Evil Martians, https://evilmartians.com/chronicles/a-fixture-based-approach-to-interface-testing-in-rails). Generate volume or skewed data in the test (Dataverse, https://guides.dataverse.org/en/6.11/developers/testing/fixtures.html).
- **CVE JSON 5 parsers**: Go vulndb keeps a handful of testdata records, a basic example plus edge cases such as an unknown field (https://go.googlesource.com/vulndb/+/461521edb353/internal/cve5/testdata). cvelint (https://pkg.go.dev/github.com/mprpic/cvelint) and the Rust `cve` crate check against the live cvelistV5 corpus instead of vendoring it.

## Rules adopted (D-72)

See D-72 in `docs/DECISIONS.md` and the "PR size and test data" bullet in `CLAUDE.md`: at most 1,000 lines per PR including tests and data (aim for about 400), split planned before coding, builders over vendored data, no vendored corpus, a whole-corpus check is a live run quoted in the PR, and existing parsers, fetchers and limits are reused.

## What this changes here

- The description-data check is being rebuilt as stacked PRs that reuse `packages/cli/src/sync.ts` (published files) and `supabase/functions/ingest-cves/parse.ts` (`LIMITS`, record reading) instead of re-implementing them.
- Published-file reading exists in three places: `packages/cli/src/sync.ts`, `apps/web/src/sync.ts` and the description-data check. This is a candidate for consolidation, decided by a panel.
