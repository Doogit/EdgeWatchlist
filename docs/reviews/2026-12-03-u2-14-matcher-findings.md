# Possible matcher bugs found by the U2.14 property tests (2026-12-03)

Found while writing `packages/matcher/test/properties.test.ts` (PR #47). None is fixed: U2.14 changes no source. Each needs a check against real CNA records before a fix. Owner: the matcher lane, U2.7 onward (after U1.4 and U2.6b). Status of all four: open.

| # | Finding | Risk | Where it is pinned |
|---|---|---|---|
| 1 | Train prefix: `compareVersions` says `7` equals `7.0`, but a `7.0.x` train matches `7.0` and not `7`. The shorter spelling of an affected version reads as not affected | Can hide an affected device (rule 2) | todo test "regression record: a train treats '7' and '7.0' alike" |
| 2 | SonicWall `scopeTrains` compares bounds as joined token strings. `2 and earlier` beside `2.3 and earlier` gets no train; `2.0 and earlier` gets train `2.0`. Installed 1.5 is `affected` in the first case and `not_listed` in the second | Can hide an affected device (rule 2) | todo test "regression record: SonicWall train scoping treats '2' and '2.0' alike" |
| 3 | `compareVersions` is not transitive with letter suffixes that are not pre-release tags: `1 < 1.zzz < 1.0`, yet `1` equals `1.0` | Not reachable from `evaluate` today | todo test "regression record: compare is transitive across non pre-release letter suffixes" |
| 4 | An installed string with no version in it (`latest`, an empty string) against an entry that lists only exact orderable versions falls to the vendor default (`not_listed` or `not_affected`), not `unverified` | Can hide an affected device (rule 2), unless the CLI's CSV boundary check rejects such rows first | no test; the unparseable-installed property is narrowed to entries that need a comparison, with a comment |

Lower priority, both safe today:

- pfSense `clean` leaves `2.7.2-RELEASE CE` unorderable, because `-RELEASE` is stripped only at the end. The result is `unverified`.
- QNAP `clean` is not idempotent for `5.2 build 20240712.x`, a form no CNA writes.

When a fix lands, its todo test passes; drop the `todo` then.
