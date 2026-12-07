# CLI privacy harness (U4.11a)

Checks that the CLI cannot send what a user runs anywhere (CLAUDE.md rule 3). Per-command cases
come in U4.11b.

## Two test steps

- **No network (the normal step).** Every `*.test.ts` file except `*.net.test.ts`. It runs with no
  network permission at all: `deno task test`, or the `CLI (Deno)` step in ci.yml
  (`--ignore=**/*.net.test.ts`).
- **127.0.0.1 only.** Files named `*.net.test.ts` (sync and recorder tests), anywhere under
  `packages/cli/`. They run with exactly `--allow-net=127.0.0.1` and nothing wider:
  `deno task test:net`, or the `CLI net tests (127.0.0.1 only)` step.

A test that needs a server must be named `*.net.test.ts`. If it is not, it fails in the no-network
step, because Deno denies the listen.

## The checks

| Check | File | Fails when |
|---|---|---|
| No network in the normal step | `net-denied.test.ts` | the step can fetch, listen, connect (127.0.0.1 or outside) or import remote code. Deno 2.8 throws `Deno.errors.NotCapable` |
| Net step limited to 127.0.0.1 | `net-scope.net.test.ts` | the net step is granted any host but 127.0.0.1 |
| Static flag check | `net-flags.ts`, `net-flags.test.ts` | an allowlist, so it fails closed. Any deno command in a `packages/cli/deno.json` task, or in a ci.yml job that checks out the repo (by name, through a path, after `&&`/`;`/`\|`, or inside a `sh -c '...'` string), fails unless it is `deno test` or `deno check` with only `--config`, `--no-config`, `--allow-read`, `--allow-write`, `--allow-env`, `--ignore=**/*.net.test.ts`, and `--allow-net=127.0.0.1` on `*.net.test.ts` targets only. `deno task`, `$VAR` arguments, and a folded (`run: >`) or multi-line plain `run:` value fail too. Also fails on a `permissions` key in `packages/cli/deno.json` (workspace member configs are not read), or if ci.yml loses either test step or the namespace run |
| No test-file imports | `net-flags.ts`, `net-flags.test.ts` | any `.ts` file under `packages/cli` imports a `*.test.ts` file, so a `*.net.test.ts` cannot pull plain tests into the net step |
| Network namespace | `no-network-run.sh` (CI, Linux) | the namespace has a link other than `lo` or any route (or an `ip` call fails); strace does not record a test connect; the CLI makes any IPv4 or IPv6 `connect`, `sendto` or `sendmsg` (strace), even one it catches; or the CLI's exit codes or output differ from the scaffold's (`--help` 0, no command 1, `--version` 1 until a unit adds it, each stub 2) |
| Whole-file GET recorder | `recorder.ts`, `recorder.net.test.ts` | a request that is not a plain whole-file GET (below) |

Inside the namespace the CLI gets `--allow-net`, as the shipped binary will; there the namespace is
the guard.

## Recorder rules

`startRecorder(files)` serves fixture files on `127.0.0.1:0`, records every request, and
`assertWholeFileGets(min)` throws on any of:

- a method other than GET;
- a path not in `ALLOWED_PATHS`: `/v1/index.json` and the content-addressed data files from
  ARCHITECTURE 4.1 (`/v1/(vendors/<vendor>|catalog|signals|safe-versions).<16 hex>.json`);
- a query string (even an empty `?`) or a fragment;
- a request target or Host header naming another host;
- a User-Agent that is not exactly `edge-watchlist-cli/<major>.<minor>.<patch>[-<pre-release>]`,
  or none;
- a request body, or a `content-length` or `transfer-encoding` header;
- any header except `host`, `user-agent`, `accept` (`*/*` or `application/json`), `accept-encoding`
  (gzip, br, deflate, identity), `accept-language` (`*`), `connection`, and `if-none-match` holding
  an ETag the recorder issued. So `range`, `cookie`, `authorization`, `referer` and any `x-*` fail.

The base URL in tests is `http://127.0.0.1:<port>/`, so paths are checked from `/v1/`.
