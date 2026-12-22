# CLI privacy harness (U4.11a)

Checks that the CLI cannot send what a user runs anywhere (CLAUDE.md rule 3). The per-command cases
(U4.11b) are in "Per-command cases" below.

## Two test steps

- **No network (the normal step).** Every `*.test.ts` file except `*.net.test.ts`. It runs with no
  network permission at all: `deno task test`, or the `CLI (Deno)` step in ci.yml
  (`--ignore=**/*.net.test.ts`).
- **127.0.0.1 only.** Files named `*.net.test.ts` (sync and recorder tests), anywhere under
  `packages/cli/`. They run with exactly `--allow-net=127.0.0.1` and nothing wider:
  `deno task test:net`, or the `CLI net tests (127.0.0.1 only)` step. Both set
  `DENO_AUDIT_PERMISSIONS=<...>/test/privacy/.audit.jsonl` (Deno's permission audit log, gitignored)
  and may read only that file (`--allow-read=<...>/.audit.jsonl`); the recorder reads it back. Both
  delete the log first, and after the net tests run `audit-scan.ts` (a separate `deno test` that may
  only read the log; not a `*.test.ts` name, so the normal step skips it) to scan the whole log.

Both steps run with `--cached-only`, and `deno check` of the CLI with `--no-remote --no-npm`.
Deno's module loader fetches `npm:`, `jsr:` and some https hosts without any `--allow-net`, so a
built import could otherwise carry data out (review r3 M1). The CLI imports only `node:` built-ins,
so nothing needs caching.

A test that needs a server must be named `*.net.test.ts`. If it is not, it fails in the no-network
step, because Deno denies the listen.

## The checks

| Check | File | Fails when |
|---|---|---|
| No network in the normal step | `net-denied.test.ts` | the step can fetch, listen, connect (127.0.0.1 or outside) or import remote code (`npm:`, `jsr:`, https). Deno 2.8 throws `Deno.errors.NotCapable`, or the cached-only error for an import |
| Net step limited to 127.0.0.1 | `net-scope.net.test.ts` | the net step is granted any host but 127.0.0.1 |
| Workflow allowlist | `net-flags.ts`, `yaml-subset.ts`, `net-flags.test.ts` | see "Workflow allowlist" below |
| No test-file imports | `net-flags.ts`, `net-flags.test.ts` | any `.ts` file under `packages/cli` imports a test file by Deno's pattern (`*.test.ts`, `*_test.ts`, `test.ts`, and the `js`, `mjs`, `jsx`, `tsx`, `mts` forms), or a directory is named `*.test.ts`, so a `*.net.test.ts` cannot pull plain tests into the net step. Any file but a plain `*.test.ts` (which runs with no network) also fails on an `import(...)` of a specifier built at run time, or on `createRequire` |
| Network namespace | `no-network-run.sh` (CI, Linux), `audit-writes.ts` (its own cases in `audit-writes.test.ts`, no-network step) | the namespace has a link other than `lo` or any route (or an `ip` call fails); strace does not record a test IPv4 connect or a test Unix-socket connect; the CLI makes any IPv4, IPv6 or Unix-socket (`AF_UNIX`) `connect`, `sendto`, `sendmsg` or `sendmmsg` (strace), even one it catches; or the CLI's exit codes or output differ from the scaffold's (`--help` 0, no command 1, `--version` 0, each stub 2). `sync` is built (U4.3) and fetches the published data, so a plain `sync` runs here without `--allow-net` (review r1 S3): Deno denies its fetch of the index at the permission check, before any connect, and it must exit 2 with `sync: index.json: could not fetch`; so its module load and everything it does before the fetch run under the audit below. Its network behaviour is covered by the recorder test (`sync.net.test.ts`) and U4.11b. `sync extra` and `safe-versions extra` refuse before any file or network access, so both dispatches stay covered (`safe-versions` is built in U4.8 and reads only the local copy). A plain `safe-versions` run is also in the script: it reads the local data folder (empty in CI) and exits 2 with a run-sync message. Unix sockets count because a namespace does not isolate filesystem sockets, and a host daemon (systemd-resolved, D-Bus) can send a DNS query for a name it is given. The one allowed shape is a connect to a path that fails with `ENOENT` (no socket there, nothing sent), which glibc does for `/var/run/nscd/socket`. Also (U4.11c) each run's `--allow-write` is scoped to the CLI's own data, state and config folders under its HOME (plus the `--state-dir` a case passes), and each run writes Deno's permission audit log; `audit-writes.ts` fails the run on any write the CLI attempted outside those folders, granted or denied, caught or not, whatever API made it (a member bound at load time, `node:fs`), and on any `ffi` check (a `run` is denied, since no case grants it, and Deno 2.8.1 writes no audit line for a denied `run`). In this run every path the CLI is given is absolute, so a logged write of a path that is not absolute (Deno resolves it against the cwd at the call, which a chdir moves, and reads a `file:` string as a relative path) or that holds a `\` (a file-name byte on Linux) fails as logged, with no resolving. A line in the log that is not an object with a string `permission` fails too. The `check` case also fails if the log holds no output write, so a log that is off cannot pass |
| Whole-file GET recorder | `recorder.ts`, `recorder.net.test.ts` | a request that is not a plain whole-file GET (below) |
| Whole audit log | `audit-scan.ts` (net step, last) | any attempt in the log that no recorder assert judged (below) |

Inside the namespace the CLI gets `--allow-net`, as the shipped binary will, except in the plain
`sync` case (above); there the namespace is the guard. Its `--allow-write` is scoped (above).

## Per-command cases (U4.11b)

An inventory canary (`Qz7canaryX41`, in the client, device, model and version cells) must stay on the
user's machine and, there, only in the user's state folder (the history, U4.6, and the per-client
output files, U4.7) and the inventory file itself. File names are lowercased, so every match ignores
case.

| Check | File | Fails when |
|---|---|---|
| `fetch(` lint | `fetch-lint.ts`, `fetch-lint.test.ts` (no-network step) | a file the CLI imports (every file reached from `src/main.ts` by relative imports, so the matcher and display files too) names `fetch` in code (a call, `.fetch`, `["fetch"]`, or an alias such as `const f = fetch`, a default parameter `= fetch` or `{ fetch }`; comments, strings, templates and regular expressions are skipped) outside `src/sync.ts` and `src/commands/sync.ts`; any file, sync included, uses another network API or a way to run code elsewhere (`Deno.connect`, `Deno.resolveDns`, `Deno.serve`, `Deno.Command`, `WebSocket`, `EventSource`, `XMLHttpRequest`, `Worker`, `sendBeacon`, `node:http`, `node:net`, `node:dns`, `node:child_process`, `node:worker_threads` and the like, or an `import(...)` of anything but a quoted relative file, a template one included), or storage outside the machine folders (`localStorage`, `sessionStorage`, `indexedDB`, `caches`, `Deno.openKv`), each also in the bracket form (`globalThis["localStorage"]`); imports `node:fs`, or destructures a member off `Deno`, `globalThis`, `self` or `window` (`const { fetch: send } = globalThis`), which would get past the per-command spies; or a file under `src/` is not reached from `main.ts`, so it would not be linted. No pattern counts inside a comment or inside a string, template or regular expression (a module name or an `import("...")` counts from the code or opening quote it starts at). A `/` after `)` or `}` starts a regular expression only after the `)` of `if`, `while`, `for`, `with`, `catch` or `switch` (the keyword not after a `.`) and after the `}` of a `{` that cannot start an expression (at the start of the file, after `;`, `{`, `}`, one of those `)`, or `else`, `do`, `try` or `finally`); after any other `)` or `}` (a call, a group, an object literal, a function, arrow or class body) it divides (U4.11c). A string or regular expression that does not close on its line was misread, so it is read as code. One shape is still misread (the lint before U4.11c misread it too): a regular expression that starts a statement right after a function or class declaration's `}`, or after an arrow body's `}` ended by a line break with no `;` (`const f = () => {}` then the regular expression on the next line), is read as division, so a quote in it opens a string that hides code up to the next such quote on the line (or, for a backtick, a template up to the next backtick in the file). It reads the source text, so a name built at run time, or a member taken at load time as `const w = Deno.writeTextFileSync`, gets past it; such a write is caught at run time by the namespace run's audit log |
| Per command | `canary.test.ts` (no-network step) | `check`, `check` with output writes that fail, `ack`, `safe-versions` or `sync`, each run through `main.ts` on a temp machine (data, state and config folders under one temp root, made when the test runs and removed when it ends, so a test that `--filter` skips leaves nothing): the test's own permissions narrow read and write to that root with no net, env, run, ffi or sys; the CLI calls a Deno file API (`writeFile`, `open`, `mkdir`, `rename`, `remove`, `makeTempFile` and the rest) on a path that, resolved (`.` and `..` collapsed, case ignored on Windows), is outside the root or is relative, even one whose error it swallows; the canary is in a file outside the state folder (data or config folder, anywhere else under the root); a command but `sync` calls fetch (each call is recorded when it is made, and its body read before the checks, so a request the command does not await is seen); `safe-versions` or `sync` prints the canary (every console method that prints, and `Deno.stdout` and `Deno.stderr` through `write`, `writeSync` and `writable`, are captured); a failed output write prints a path named from a client; or `sync` (fetch replaced, serving the samples; each request read as the `Request` fetch would build, so a `Request` object passed in is read too), run on two machines whose inventories differ, three times on each (cold: local data files deleted, so it fetches every data file; warm: data held and the index's ETag known, so one conditional GET answered 304; changed: a newer index with one changed file, so the index and that file): makes a request that is not a whole-file GET of a file the served index lists, with no query, no body and exactly the version-only User-Agent, or that carries the canary in its URL, headers or body; sends `If-None-Match` on anything but the index or with an ETag the host did not issue; fetches other files or sends other conditional GETs than that sync's expected list; or makes different requests on the two machines |
| CSV in, results out | `no-network-run.sh`, `seed-synced.ts` (CI, Linux) | inside the namespace, `check` on synced sample data (written by `seed-synced.ts`) and a canary inventory, in a temp HOME, does not exit 0 with 4 output files, makes any connect or send, or leaves the canary in a file outside the state folder: in the temp HOME (the data folder included), or in the content or name of any file under `/tmp`, `/var/tmp` or the repo root (the CLI's working folder) written during the run |

Each check was shown to fail once on a deliberately leaking change that was not committed (a fetch in
`src/output.ts`; output files in the data folder; a swallowed write to a log file in the working
folder; a header that names the state files on each sync request; `safe-versions` printing the
state file names; a disk error message in the output-write failure). After review r1, again: a
swallowed write to `<state>/../../../../ew-leak.log`; a sync header that varies with the inventory;
a GET of a made-up hash; a POST of the state file names through a `Request` object; a header naming
the state files on data-file requests only; and `{ fetch: send } = globalThis` and a `= fetch`
default parameter in `src/commands/check.ts`. After review r2: a POST of the state file names
that the command does not await, in `safe-versions` and in `sync`. After review r3: a header naming
the state files on a sync that holds data (the warm sync fails). After U4.11c, in the namespace run:
a swallowed write of the inventory to `/dev/shm` through `Deno.writeTextFileSync` bound at load time
in `src/commands/check.ts` (the canary test and the old namespace run passed it), and a `node:fs`
write there (the old namespace run passed it); and in the lint, a regular expression holding a quote
after `if (...)` and after a block. A plain `sync` runs under `deno run` only up to its denied fetch
(see "Limits").

## Workflow allowlist

`net-flags.ts` reads every file under `.github/workflows/` and `.github/actions/` with
`yaml-subset.ts`, a strict YAML subset: block mappings and sequences, plain and one-line quoted
scalars, `|` blocks, and one-line `[a, b]` lists. Flow mappings, quoted keys, anchors, aliases, merge
keys, tags, folded (`>`) scalars, multi-line plain or quoted values, tabs, duplicate keys and `---`
fail the file with its line number, as does any character outside printable ASCII and LF (CRLF is read; a tab fails as well), so nothing GitHub would read is skipped. So does any line break
but LF or CRLF (a lone CR, NEL, LS or PS): GitHub's YAML reader ends a line there, so text after one
inside a comment would be a step on GitHub and a comment here. A plain `[...]` item
that holds `: `, ends in `:`, or starts with `?` or `- ` fails too, since GitHub reads it as a
mapping or a list inside the list.

A job is checked if its text names `deno`, `denoland` or `packages/cli`, calls a reusable workflow, or
uses a local (`./`) or `docker://` action; a composite action is checked if its steps name them. In a
checked job:

- each `run:` must equal one entry of `ALLOWED_RUNS` exactly (the deno job's steps in ci.yml), and
  each `uses:` one entry of `ALLOWED_USES` (pinned by commit) with exactly its `with:` block;
- every run step runs in bash (`shell: bash`, or the job's `defaults.run.shell: bash`), so a Windows
  runner's pwsh cannot read a backtick as an escape;
- only the listed job keys (`name`, `needs`, `if`, `runs-on`, `timeout-minutes`, `steps`, `defaults`,
  `permissions`) and step keys (`name`, `uses`, `with`, `run`, `env`, `shell`) may appear; `if` only as
  `needs.changes.outputs.code == 'true'`, and `env` only `NO_COLOR: "1"`;
- the file (and ci.yml always) has no workflow-level `env` or `defaults`, which would reach every
  step (`BASH_ENV` can redefine `deno`).

ci.yml must also keep the two CLI test steps and the namespace run, in a job that `ci-ok` needs, so
a red step fails the gate. ci.yml's `ci-ok` gate names the
deno job but runs no deno; it is pinned whole (`CI_OK_JOB`), so any change to it fails until that copy
is updated. release.yml's `build` job (U4.9a) runs `deno compile`, which no allowlisted run may, so
it is pinned whole the same way, as a full copy of its parsed job (`RELEASE_BUILD_JOB`), so a pin
update shows the reviewer the whole job; only that job in that file is pinned, and the file still may
not have workflow-level `env` or `defaults`. Both pins compare the parsed JSON, so reordering keys
also fails (a nuisance, not a hole). Behind the pin, `releaseBuildProblems` fails the job on any job
or step key, `env` key or `uses:` it does not have now, and on any deno call but `deno --version` and
`deno check` or `deno compile` of `packages/cli/src/main.ts` with `--no-remote --no-npm` and the
`--config`, `--lock`, `--frozen`, `--target` and `--output` flags. `deno check` takes no permission
flag; `deno compile` must pass exactly `RELEASE_PERMS` (U4.9b), the permissions baked into the
binary: `--no-prompt`, `--allow-env` with the six variables `main.ts` reads, `--allow-net` to the
host of `DEFAULT_BASE_URL` (`src/sync.ts`) on port 443, and bare `--allow-read` and `--allow-write`
(the inventory CSV and `--state-dir` are any path the user gives, and the per-user dirs differ per
machine, so no path can be baked). Any flag missing or added fails. release.yml's `smoke` job
(U4.9b) runs each built binary on its own OS runner; it names `packages/cli` (the sample CSV), so it
is pinned whole the same way (`RELEASE_SMOKE_JOB`), and behind the pin `releaseSmokeProblems` fails
it on any job or step key or `uses:` it does not have now, a run step not in bash, or any run that
names deno. deno must be the command (after only a `DENORT_BIN=` prefix) or a file argument of
`chmod` or `sha256sum`; `deno run`, `deno ./x.ts`, a second path, a `$` variable, `sudo deno` or
`bash -c "deno ..."` fail. The check reads only the job's own text: a script or binary the job runs
(today only the built CLI, in the smoke steps) is covered by review of the pin, not by the check.
Each allowlisted run, and each `packages/cli/deno.json` task, must also pass the deno flag
rules: only `deno test` or `deno check`; only `--config`, `--no-config`, `--allow-read`,
`--allow-write`, `--allow-env`, `--cached-only`, `--no-remote`, `--no-npm`,
`--ignore=**/*.net.test.ts`, and `--allow-net=127.0.0.1` on `*.net.test.ts` targets only; a CLI
`deno test` needs `--cached-only` and a CLI `deno check` needs `--no-remote --no-npm`. A `permissions`
key in `packages/cli/deno.json` fails too. Adding or changing a command means editing the allowlist
in a reviewed PR.

Limits. The check reads workflow text only. A job that gets deno only through code the workflow does
not name (an npm script that downloads it, say) is not checked; the namespace run and the runtime
tests in each step are the backstop for the CLI itself. Plain test files may build imports, since
they run with no network and `--cached-only`.

## Recorder rules

`startRecorder(files, version)` serves fixture files on `127.0.0.1:0`, records every request, and
`assertWholeFileGets(min)` throws on any of:

- a method other than GET;
- a path not in `ALLOWED_PATHS`: `/v1/index.json` and the content-addressed data files from
  ARCHITECTURE 4.1 (`/v1/(vendors/<vendor>|vendor-parts/<vendor>.p<n>|catalog|signals|safe-versions).<16 hex>.json`);
- a path the pattern accepts but the recorder does not serve (a made-up hash, or a product and
  version in the vendor slug);
- a query string (even an empty `?`) or a fragment;
- a request target or Host header naming another host;
- a User-Agent that is not exactly `edge-watchlist-cli/<version>`, or none. `version` must be
  `<major>.<minor>.<patch>` with at most `-alpha.<n>`, `-beta.<n>` or `-rc.<n>`, so no free text fits;
- a request body, or a `content-length` or `transfer-encoding` header;
- any header except `host`, `user-agent`, `accept` (`*/*` or `application/json`), `accept-encoding`
  (exactly `gzip,br`, what Deno's fetch sends), `accept-language` (`*`), `connection` (`keep-alive`
  or `close`, case-sensitive), and `if-none-match` holding an ETag the recorder issued, on
  `/v1/index.json` only. So `range`, `cookie`, `authorization`, `referer` and any `x-*` fail;
- any network permission check in the test process, while the recorder is open, to a target other
  than the recorder, even one the step's permissions refused and the caller caught. This is read
  from Deno's permission audit log, so it covers every API (fetch, a fetch captured before the
  test, `node:http`, `node:https`, `node:net`, WebSocket, `Deno.resolveDns`, `Deno.connect`), and
  another port on 127.0.0.1. A `run`, `ffi` or other permission check fails too, and so does any
  `read` or `write` but the recorder's own (the audit log and its markers): a Unix-socket connect is
  logged as a read or write of the socket path (review r5 S1). Only `env` and `sys` are ignored. If
  the log is not on (no open marker by this recorder in it) or cannot be read, the check fails. A
  subprocess's attempts are not seen here; the namespace run covers the CLI binary.

### Recorder windows and the whole-log scan

The recorder marks its window in the audit log with a denied `stat` of a marker path, which Deno
logs as a `read` of the path as given: `/__privacy_recorder__/open/<port>` once it listens, and
`/__privacy_recorder__/checked/<port>` each time an assert reads the log. An assert only reads the
log up to that moment, so an attempt before `startRecorder` (a module-level update check) or after
the last assert (a ping the sync does not await) would escape it (review r5 M1). `audit-scan.ts`
runs after the net tests and reads the whole log in order: an entry counts as judged only if a
`checked` marker follows it inside a window. Any other attempt (net to anything but a recorder that
opened, a read or write, a `run`) fails with `outside a checked recorder window: ...`. A log with no
`open` marker, or a line that is not JSON, fails too. So a deliberate attempt in a self-test must sit
inside a recorder window that an assert then checks (see `net-scope.net.test.ts`).
`Deno.permissions.querySync` writes no audit line.

Only the open window's recorder may be reached (an earlier recorder's port fails in a later window).
A `checked` marker counts only for the port of the window that is open; one with no window open or
for another port fails with `stray checked marker` (review r6 S1). A port may open more than one
window: each test file is its own isolate, so the OS can hand a port out again to a later file's
recorder, and the scan allows it (review r7 S1). The
audit log itself is matched on its resolved path, not on a path that ends the same way (r6 N1).

The audit log does not cover a `deno compile` binary (nothing is written); it covers only the
in-process `deno test` run.

### Limits

- **Careless code, not code written to defeat it.** The markers are plain paths that any code can
  `stat`, and the test process can read the audit log, so it can learn and replay any marker or
  nonce. Code that forges an `open` marker for any port and then talks to that port after the
  assert is not caught in-process (review r6 S1, repro `j_openspoof`). Nor is a forged `checked`
  marker for the live port, which the code already knows from its base URL and so needs no log read
  (review r7 N1, repro `k_checkedcur`). The harness catches careless code, not code written to beat it. Any diff that touches
  `__privacy_recorder__` outside `recorder.ts` is a review red flag; the namespace run is the guard
  for the shipped binary. As a tripwire, `net-flags.test.ts` fails if a file under `src/`, or a module
  the CLI loads from another package, holds that string; code that builds it at run time gets past it.
- **Delayed work registered at module load.** A `setTimeout` (or similar) set at module level that
  fires after the last test never runs under `deno test`: the run ends first, and the sanitizers
  track only ops started inside a test. The shipped CLI (`deno run` or a compiled binary) would wait
  for it and send (review r6 N3). The namespace run runs every command under `deno run` (U4.11c),
  so in each command but `sync` such a send is a connect that strace sees. `sync` runs there
  without `--allow-net` (its base URL is fixed and the namespace has no host): its load and its
  writes before the fetch are audited, but a delayed send is denied before any connect and the audit
  does not judge `net` checks, so this gap stays open for `sync`. What `sync` does after a fetch
  that succeeds (writing the fetched index and data files, and any work after them) runs only in
  process, in the recorder and canary tests, not under the audit log. The canary test's `check`
  case with output writes that fail also runs only in process.

`assertFetchedExactly(paths)` runs every check above and throws unless the GETs fetched exactly
those paths, each once, in that order. `paths` must start with `/v1/index.json`, then list the data
files in the order index.json lists them. So a sync that fetches only the vendors the inventory
needs, fetches some twice, or fetches the user's vendors first fails (ARCHITECTURE 4.1: every
vendor file, every time). The CLI therefore fetches one file at a time, in index order.

The base URL in tests is `http://127.0.0.1:<port>/`, so paths are checked from `/v1/`.
