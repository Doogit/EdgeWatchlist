# Matcher snapshot for the differential check

Byte-identical copy of `packages/matcher/src/*.ts` at `origin/main` ce70e39 (NORMALIZER_VERSION "8", with U2.16's per-CVE overrides, before U2.17's unlisted ASA/FTD builds), with no edits: its imports are all relative, so it loads as is. Used by `test/nv7-diff.test.ts` (the directory keeps its first name), which checks that no verdict of `src/` is clearer than this snapshot's (rule 2), and as the "before" side of `test/u2-16-overrides.test.ts` and `test/u2-17-asa-hotfix.test.ts`. Do not edit; replace it whole when the baseline moves.
