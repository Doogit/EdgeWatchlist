# Clearing-move alert

The ops check counts published results that turn clear in bulk (U7.3g). A compromised publishing key, a publisher bug or a bad catalog change could tell users that affected devices are safe; a normal publish clears few or none.

It is an alarm, not a control. It runs after publishing, and whoever can write the repository's Actions cache can rewrite the states it compares with.

It is the last check of the `Ops check` workflow: the step "Count results that turned clear" runs `scripts/clearing-run.ts` in its own process, also when another check failed. A crash there hides no other rule.

## What it compares

Each run reads the live files as the CLI does and runs the matcher on them and on two stored states:

- `sudden drop`: the last accepted state. More than 10 moves fails.
- `slow drop`: the oldest stored state at most 6 days old. More than 50 moves fails.

A move is an entry whose result goes from `affected` or `unverified` to clear, a removed entry, or a safe version that is added or lowered. The full list of kinds is in `scripts/clearing-moves.ts`.

Not counted: a changed alias or `out_of_scope` row that makes a name in a user's CSV resolve to another product, or to none. That can remove an item from a user's results with no move here, so review it in its catalog PR. What an alias changes in the published records is counted: mapping an unmapped string can clear many items at once.

The stored states live in the Actions cache under keys that start with `ops-diff-`. A state is accepted only when its sudden drop passes. A sudden failure therefore repeats on every run until it is acknowledged or the moves are gone. A slow failure does not stop the live state from being accepted; with no ack it ends when the moves are gone or its baseline is over 6 days old, so a slow failure that ends by itself is not proof that the moves were right.

## On a `clearing-moves` FAIL

1. Open the run log. The line names the baseline and ends with the hash of the move list. The list is printed above it, one `move {...}` line each (JSON, with `#` written as `\u0023`; a line that ends with `(cut)` was over 4000 characters).
2. Find the cause: a merged catalog change, a `normalizer_version` bump, or a vendor that corrected its records. Check some of the moves against the CVE records.
3. If no known change explains the moves, treat them as wrong results that users can already see. Do not acknowledge them. Stop publishing and find the source first.
4. If the change was planned and the moves are right, acknowledge the list (below).

| Line | Meaning |
|---|---|
| `... not measured: time cap exceeded` or `memory cap exceeded` | That diff passed 10 minutes, or the whole process passed 2 GiB (parsing the files counts too), and it gave no count. If it was the sudden drop, the live state was not accepted. No ack covers it. |
| `... not measured: input not in the expected form` | A state cannot be compared. If it is the `old state`, see "Starting over". |
| `the live data was not read` | A download or a hash check failed, the data is stale, or a live file cannot be read (a new `rules_format` major, or not in the expected form). Nothing stored changed. One such run can be a network fault; a file that cannot be read fails every run until the check or the file is fixed. |
| `the live data could not be compared` | With no usable stored series, the live state is first compared with itself, and that failed for the reason given. No series started. |
| `the catalog could not be read` | A `catalog/vendors/*.json` file is broken on `main`. |
| `the check stopped` or `the series was not saved` | An error in the check itself, such as a full disk. After `not saved`, the other lines of the run still hold. |
| No FAIL line; the log ends with `JavaScript heap out of memory`, or the step timed out | The process died, and the alert issue names `clearing-moves`. The memory cap holds inside a diff, not while the files are parsed, so look for live files that grew a lot. Nothing was accepted. |
| NOTE `ACKS is not valid` | No ack was applied. Fix the list first; the ops check fails on it as `ack-invalid`. |

## Acknowledging a list

Add a row to `ACKS` in `scripts/ops-check.ts`, in a PR:

```ts
{
  rule: "clearing-moves",
  baseline: "<sha256 after 'against baseline'>",
  moves_hash: "<sha256 after 'move list'>",
  since: "2026-12-21",
  until: "2027-01-04",
  reason: "re-normalisation of the acme records",
},
```

- `until` is at most 14 days after `since`. Keep the row for 6 days after the change is accepted: until then the slow drop still sees the moves. If the sudden and the slow drop both failed, one row for the sudden list is normally enough.
- Moves outside the list still count, with the same limits. While a change is still being published the list grows, so acknowledge it when publishing is done, or add a row per list.
- An acked item can be counted again in the slow drop if an older baseline shows it as another kind of move, or if its safe version changes again, even to a higher one. If that fails, acknowledge the new list too.
- While an ack is active, more versions of an acked item that clear later are not counted in the slow drop.
- A NOTE says when an ack matches no move. Remove the row then.

## `clearing-moves-baseline`

A series younger than 6 days can miss a slow drop that began before it, so it fails under this rule until the time in the line. It has no ack. It happens after the first run, a cache miss, a broken series, a stored file that is missing or changed, or a stored state that cannot be read (after a new `rules_format` major, for example). The check still counts both drops from the second run on.

A new series takes the live state as its baseline, so moves published between the last good run and the new series were not counted. If the line says that a series was lost, check what was published in that time.

## Starting over

A stored state that no longer passes the form check (after a change to `clearing-moves.ts`, for example) fails every run. The maintainer then deletes the caches whose key starts with `ops-diff-` (repository Actions tab, Caches). The next run starts a new series, which fails under `clearing-moves-baseline` for 6 days.
