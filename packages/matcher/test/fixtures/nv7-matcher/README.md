# Matcher snapshot for the differential check

Byte-identical copy of `packages/matcher/src/*.ts` at `origin/main` 494939c (NORMALIZER_VERSION "8", before U2.16's per-CVE overrides), with no edits: its imports are all relative, so it loads as is. Used only by `test/nv7-diff.test.ts` (the directory keeps its first name), which checks that no verdict of `src/` is clearer than this snapshot's (rule 2). Do not edit; replace it whole when the baseline moves.
