// Static check of how the CLI tests are run (U4.11a). An allowlist (review r3): every workflow and
// action file is read with a strict YAML subset (yaml-subset.ts); in every job that names deno or
// packages/cli, each run must equal one entry of ALLOWED_RUNS, each uses one entry of ALLOWED_USES,
// every run step runs in bash, and only the job and step keys below may appear. Anything else fails,
// naming the step. Adding a command means editing this file in a reviewed PR. The deno commands in
// packages/cli/deno.json tasks, and inside each allowlisted run, must also pass the flag rules.
import { DEFAULT_BASE_URL } from "../../src/sync.ts";
import { parseYamlSubset, type Yaml } from "./yaml-subset.ts";

export const ALLOWED_NET = "--allow-net=127.0.0.1";
export const NET_TEST = /\.net\.test\.ts$/;
export const NAMESPACE_SCRIPT = "packages/cli/test/privacy/no-network-run.sh";

const ENV = "--allow-env=HOME,USERPROFILE,LOCALAPPDATA,XDG_DATA_HOME,XDG_STATE_HOME,XDG_CONFIG_HOME";
const grepRan = (what: string) =>
  `if ! grep -Eq '^ok \\| [1-9][0-9]* passed \\| 0 failed' <<<"$out"; then\n  echo "${what}: no test ran" >&2\n  exit 1\nfi`;

// The CLI steps of ci.yml, exactly (trimmed). --cached-only and --no-remote --no-npm stop Deno's module
// loader fetching npm:, jsr: or https specifiers (review r3 M1). The tests read only these repo paths and
// the temp dir, and write only the temp dir (/tmp on the ubuntu runner); a test that needs another path
// adds it here and in ci.yml. Files named *.unscoped.test.ts hold the tests Deno cannot run under a
// scoped grant (Deno.symlink checks unscoped --allow-read and --allow-write whatever the paths); they run
// in a second invocation with bare read and write, no env and no net. The local `deno task test` stays
// unscoped on purpose: the temp dir differs per OS, and CI is where the scope is enforced.
export const CLI_READ =
  "packages/cli,packages/matcher/fixtures,packages/matcher/src,packages/display/src,catalog/vendors,docs/csv-spec.md,docs/labels/labelled-set.json,docs/research/data,.github/workflows,.github/actions,/tmp";
export const UNSCOPED_TEST = /\.unscoped\.test\.ts$/;
export const CLI_RUN = [
  "set -euo pipefail",
  "deno check --config packages/cli/deno.json --no-remote --no-npm packages/cli/src/main.ts",
  "status=0",
  `out=$(deno test --config packages/cli/deno.json --cached-only --allow-read=${CLI_READ} --allow-write=/tmp ${ENV} --ignore='**/*.net.test.ts,**/*.unscoped.test.ts' packages/cli/ 2>&1) || status=$?`,
  "printf '%s\\n' \"$out\"",
  '[ "$status" = 0 ]',
  grepRan("cli under Deno"),
  "out=$(deno test --config packages/cli/deno.json --cached-only --allow-read --allow-write 'packages/cli/**/*.unscoped.test.ts' 2>&1) || status=$?",
  "printf '%s\\n' \"$out\"",
  '[ "$status" = 0 ]',
  grepRan("cli unscoped tests"),
].join("\n");
// Review r4 M1: Deno's permission audit log records every network attempt for the recorder to check
// (recorder.ts); the step may read only that file. Review r5 M1: the log starts empty, and after the
// net tests audit-scan.ts checks the whole log for attempts no recorder assert read.
const AUDIT = "packages/cli/test/privacy/.audit.jsonl";
export const NET_RUN = [
  "set -euo pipefail",
  `rm -f ${AUDIT}`,
  "status=0",
  `out=$(DENO_AUDIT_PERMISSIONS=${AUDIT} deno test --config packages/cli/deno.json --cached-only ${ALLOWED_NET} --allow-read=${AUDIT} 'packages/cli/**/*.net.test.ts' 2>&1) || status=$?`,
  "printf '%s\\n' \"$out\"",
  '[ "$status" = 0 ]',
  grepRan("cli net tests"),
  `out=$(deno test --config packages/cli/deno.json --cached-only --allow-read=${AUDIT} packages/cli/test/privacy/audit-scan.ts 2>&1) || status=$?`,
  "printf '%s\\n' \"$out\"",
  '[ "$status" = 0 ]',
  grepRan("whole audit log scan"),
].join("\n");
export const NAMESPACE_RUN = [
  "set -euo pipefail",
  "command -v strace >/dev/null || { sudo apt-get update -qq && sudo apt-get install -y -qq strace; }",
  `bash ${NAMESPACE_SCRIPT}`,
].join("\n");
const MATCHER_RUN = [
  "set -euo pipefail",
  "status=0",
  "out=$(deno test --no-config --allow-read=packages/matcher,catalog/vendors packages/matcher/test/fixtures.test.ts 2>&1) || status=$?",
  "printf '%s\\n' \"$out\"",
  '[ "$status" = 0 ]',
  grepRan("matcher fixtures under Deno"),
].join("\n");

export const ALLOWED_RUNS: readonly string[] = [
  "DENO_NO_PACKAGE_JSON=1 deno check --frozen supabase/functions/*/index.ts",
  "DENO_NO_PACKAGE_JSON=1 deno test --frozen --allow-env=EDGE_FUNCTION_SECRET supabase/functions/",
  MATCHER_RUN,
  CLI_RUN,
  NET_RUN,
  NAMESPACE_RUN,
];
// Each allowed action, pinned by commit, with its exact `with:` block.
export const ALLOWED_USES: Readonly<Record<string, Record<string, string>>> = {
  "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1": { "persist-credentials": "false" },
  "denoland/setup-deno@22d081ff2d3a40755e97629de92e3bcbfa7cf2ed": { "deno-version": "2.8.1" },
};
// ci.yml's ci-ok gate names the deno job but runs no deno. It is pinned whole: any change to it fails
// here until this copy is updated in a reviewed PR (a looser rule would let a gate step run deno).
const expr = (e: string) => `\${{ ${e} }}`;
const need = (j: string) => expr(`needs.${j}.result`);
const CI_OK_NEEDS = ["changes", "static", "node", "deno", "db", "tests-first"];
export const CI_OK_JOB: Yaml = {
  name: "CI OK",
  needs: CI_OK_NEEDS,
  if: "always()",
  "runs-on": "ubuntu-latest",
  "timeout-minutes": "5",
  steps: [
    {
      name: "Evaluate results",
      env: {
        R_CHANGES: need("changes"),
        R_STATIC: need("static"),
        R_NODE: need("node"),
        R_DENO: need("deno"),
        R_DB: need("db"),
        R_TESTS_FIRST: need("tests-first"),
        CODE: expr("needs.changes.outputs.code"),
        EVENT: expr("github.event_name"),
      },
      run: [
        "set -u",
        "fail=0",
        "check() { # name result skip_ok(yes|no)",
        "  local verdict=ok",
        '  if [ "$2" = success ]; then verdict=ok',
        '  elif [ "$2" = skipped ] && [ "$3" = yes ]; then verdict=ok',
        "  else verdict=FAIL; fail=1",
        "  fi",
        '  echo "$1: $2 -> $verdict"',
        "}",
        "skip_code=no",
        '[ "$CODE" = false ] && skip_code=yes',
        "skip_tf=no",
        'if [ "$CODE" = false ] || [ "$EVENT" != pull_request ]; then skip_tf=yes; fi',
        'check changes "$R_CHANGES" no',
        'check static "$R_STATIC" no',
        'check node "$R_NODE" "$skip_code"',
        'check deno "$R_DENO" "$skip_code"',
        'check db "$R_DB" "$skip_code"',
        'check tests-first "$R_TESTS_FIRST" "$skip_tf"',
        'exit "$fail"',
        "",
      ].join("\n"),
    },
  ],
};
// release.yml's build job (U4.9a) runs deno compile, which no allowlisted run may. Like ci-ok it is
// pinned whole, as a copy of the parsed job: any change fails until this copy is updated in a
// reviewed PR. releaseBuildProblems (below) also holds the job's shape behind the pin.
export const RELEASE_BUILD = { path: ".github/workflows/release.yml", job: "build" };
export const RELEASE_BUILD_JOB: Yaml = {
  name: "Build, checksum, scan",
  needs: "check-tag",
  "runs-on": "ubuntu-latest",
  "timeout-minutes": "20",
  permissions: {
    contents: "read",
  },
  env: {
    NO_COLOR: "1",
    DENO_NO_UPDATE_CHECK: "1",
  },
  steps: [
    {
      uses: "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
      with: {
        "persist-credentials": "false",
      },
    },
    {
      name: "Download and verify Deno 2.8.1 and denort",
      env: {
        DENO_DL: `${expr("runner.temp")}/deno-dl`,
      },
      run: [
        "set -euo pipefail",
        'mkdir -p "$DENO_DL"',
        'cd "$DENO_DL"',
        "{",
        '  echo "2d7bb6195226ac832e0bf7109a115f0af65ee69ac797a4bbde5b27a06cc242d9  deno-x86_64-unknown-linux-gnu.zip"',
        '  echo "d259c3a84424869e3e22a9b947e864ad30c3e4bb1a0eb31c25681b1dafef8909  denort-x86_64-pc-windows-msvc.zip"',
        '  echo "e734c58770c2a0f1fb03d447b582e008e71ae0949270af911210a08acd168a01  denort-x86_64-apple-darwin.zip"',
        '  echo "5bfec8dde5a818798fa18f96201068de4f1e51588839d83da59065471667f686  denort-aarch64-apple-darwin.zip"',
        '  echo "d17a91adaa39d3cd831b908478fd62e21f25803c71542f5d267d50afa2b197d2  denort-x86_64-unknown-linux-gnu.zip"',
        "} > PINNED.sha256",
        "while read -r _ name; do",
        "  curl -fsSL --proto '=https' --retry 3 -o \"$name\" \"https://github.com/denoland/deno/releases/download/v2.8.1/$name\"",
        "done < PINNED.sha256",
        "sha256sum --strict -c PINNED.sha256",
        "unzip -q deno-x86_64-unknown-linux-gnu.zip -d bin",
        "for target in x86_64-pc-windows-msvc x86_64-apple-darwin aarch64-apple-darwin x86_64-unknown-linux-gnu; do",
        '  unzip -q "denort-$target.zip" -d "denort-$target"',
        "done",
        "chmod +x bin/deno",
        "sha256sum bin/deno denort-*/denort*",
        'echo "$DENO_DL/bin" >> "$GITHUB_PATH"',
        "",
      ].join("\n"),
    },
    {
      name: "Check (frozen lock, no remote imports)",
      run: [
        "set -euo pipefail",
        "deno --version",
        "deno check --config packages/cli/deno.json --lock=packages/cli/deno.lock --frozen --no-remote --no-npm packages/cli/src/main.ts",
        "",
      ].join("\n"),
    },
    {
      name: "Compile four targets, twice",
      env: {
        DENO_DL: `${expr("runner.temp")}/deno-dl`,
        OTEL_DENO: "",
        OTEL_SDK_DISABLED: "true",
      },
      run: [
        "set -euo pipefail",
        'log="$RUNNER_TEMP/compile.log"',
        ': > "$log"',
        'export DENO_DIR="$RUNNER_TEMP/compile-deno-dir"',
        'mkdir "$DENO_DIR"',
        'for dir in dist "$RUNNER_TEMP/rebuild"; do',
        '  mkdir "$dir"',
        "  for target in x86_64-pc-windows-msvc x86_64-apple-darwin aarch64-apple-darwin x86_64-unknown-linux-gnu; do",
        '    out="$dir/edge-watchlist-$target"',
        '    runtime="$DENO_DL/denort-$target/denort"',
        '    if [ "$target" = x86_64-pc-windows-msvc ]; then out="$out.exe"; runtime="$runtime.exe"; fi',
        '    test -f "$runtime"',
        '    DENORT_BIN="$runtime" deno compile --config packages/cli/deno.json --lock=packages/cli/deno.lock --frozen --no-remote --no-npm \\',
        "      --no-prompt \\",
        "      --allow-env=HOME,USERPROFILE,LOCALAPPDATA,XDG_DATA_HOME,XDG_STATE_HOME,XDG_CONFIG_HOME \\",
        "      --allow-net=edgewatchlist.com:443 \\",
        "      --allow-read --allow-write \\",
        '      --target "$target" --output "$out" packages/cli/src/main.ts 2>&1 | tee -a "$log"',
        "  done",
        "done",
        "same=yes",
        "{",
        '  echo "## Build comparison (each target compiled twice on this runner; hashes compared and recorded, a difference does not fail the build)"',
        "  echo",
        '  echo "| Binary | First sha256 | Second sha256 | Result |"',
        '  echo "|---|---|---|---|"',
        "  for f in dist/edge-watchlist-*; do",
        `    b="$RUNNER_TEMP/rebuild/\${f#dist/}"`,
        '    if cmp -s "$f" "$b"; then r=identical; else r=DIFFERENT; same=no; fi',
        `    echo "| \${f#dist/} | $(sha256sum < "$f" | cut -d' ' -f1) | $(sha256sum < "$b" | cut -d' ' -f1) | $r |"`,
        "  done",
        "  echo",
        '  echo "All identical: $same"',
        '} | tee -a "$GITHUB_STEP_SUMMARY"',
        "fetched=$(find \"$DENO_DIR\" -name 'denort*')",
        "if [ -n \"$fetched\" ] || grep -qE 'Download |dl\\.deno\\.land' \"$log\"; then",
        '  echo "compile downloaded a runtime instead of using the verified DENORT_BIN" >&2',
        "  exit 1",
        "fi",
        "ls -l dist",
        "count=$(find dist -maxdepth 1 -type f -name 'edge-watchlist-*' | wc -l)",
        'if [ "$count" != 4 ]; then',
        '  echo "expected 4 binaries, found $count" >&2',
        "  exit 1",
        "fi",
        "",
      ].join("\n"),
    },
    {
      name: "Smoke test (Linux binary)",
      run: [
        "set -euo pipefail",
        "out=$(./dist/edge-watchlist-x86_64-unknown-linux-gnu --help)",
        "printf '%s\\n' \"$out\"",
        "grep -q '^Usage: edge-watchlist' <<<\"$out\"",
        "",
      ].join("\n"),
    },
    {
      name: "SHA256SUMS",
      "working-directory": "dist",
      run: [
        "set -euo pipefail",
        "sha256sum edge-watchlist-* > SHA256SUMS",
        "cat SHA256SUMS",
        'if [ "$(wc -l < SHA256SUMS)" != 4 ]; then',
        '  echo "SHA256SUMS does not list 4 binaries" >&2',
        "  exit 1",
        "fi",
        "",
      ].join("\n"),
    },
    {
      name: "Service-role key scan (with controls)",
      env: {
        CONTROL_DIR: `${expr("runner.temp")}/scan-control`,
      },
      run: [
        "set -euo pipefail",
        '# grep exits 0 on a match, 1 on none and 2 on an error; an error must not count as "no hit".',
        "# The scan runs as an `if` condition, where set -e is off, so the status is checked here.",
        'hasfixed() { local rc=0; grep -aqF "$1" "$2" || rc=$?; if (( rc > 1 )); then echo "$2: grep failed (exit $rc)" >&2; exit 1; fi; return "$rc"; }',
        "scan() { # prints each finding; returns 1 if the file is flagged",
        "  local f=$1 hit=0 tok payload toks rc=0",
        "  if hasfixed 'sb_secret_' \"$f\"; then echo \"$f: sb_secret_ prefix\"; hit=1; fi",
        "  if hasfixed 'SUPABASE_SERVICE_ROLE_KEY' \"$f\"; then echo \"$f: SUPABASE_SERVICE_ROLE_KEY name\"; hit=1; fi",
        "  toks=$(grep -aoE 'eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*' \"$f\") || rc=$?",
        '  if (( rc > 1 )); then echo "$f: grep failed (exit $rc)" >&2; exit 1; fi',
        "  while IFS= read -r tok; do",
        '    [ -n "$tok" ] || continue',
        "    payload=$(cut -d. -f2 <<<\"$tok\" | tr '_-' '/+')",
        `    while (( \${#payload} % 4 )); do payload+="="; done`,
        "    if { base64 -d <<<\"$payload\" 2>/dev/null || true; } | tr -d '[:space:]' | grep -q '\"role\":\"service_role\"'; then",
        '      echo "$f: JWT with role service_role"; hit=1',
        "    fi",
        '  done < <(sort -u <<<"$toks")',
        '  return "$hit"',
        "}",
        "b64url() { base64 -w0 | tr '+/' '-_' | tr -d '='; }",
        'mkdir -p "$CONTROL_DIR"',
        "hdr=$(printf '{\"alg\":\"HS256\",\"typ\":\"JWT\"}' | b64url)",
        "printf 'x %s.%s.sig x' \"$hdr\" \"$(printf '{\"role\":\"%s_%s\"}' service role | b64url)\" > \"$CONTROL_DIR/jwt.bin\"",
        "printf 'x %s.%s.sig x' \"$hdr\" \"$(printf '{\"role\":\"%s\"}' anon | b64url)\" > \"$CONTROL_DIR/anon.bin\"",
        "printf 'x %s_%s_%s x' sb secret control > \"$CONTROL_DIR/prefix.bin\"",
        "printf 'x %s_%s_%s_%s x' SUPABASE SERVICE ROLE KEY > \"$CONTROL_DIR/name.bin\"",
        "for c in jwt prefix name; do",
        '  if scan "$CONTROL_DIR/$c.bin"; then',
        '    echo "scan control $c.bin was NOT flagged; the scan is broken" >&2',
        "    exit 1",
        "  fi",
        "done",
        'if ! scan "$CONTROL_DIR/anon.bin"; then',
        '  echo "scan control anon.bin was flagged; the JWT role check is broken" >&2',
        "  exit 1",
        "fi",
        'echo "scan controls: 3 planted shapes flagged, anon JWT not flagged"',
        "fail=0",
        "for f in dist/edge-watchlist-*; do",
        "  # The scan only works if the embedded source is stored as plain text.",
        "  if ! grep -aqF 'Usage: edge-watchlist' \"$f\"; then",
        '    echo "$f: embedded source not found as plain text; the scan cannot see inside" >&2',
        "    fail=1",
        "  fi",
        '  if ! scan "$f"; then fail=1; fi',
        "done",
        'if [ "$fail" != 0 ]; then',
        '  echo "service-role key scan failed" >&2',
        "  exit 1",
        "fi",
        'echo "service-role key scan: 4 binaries clean"',
        "",
      ].join("\n"),
    },
    {
      name: "Record sizes",
      "working-directory": "dist",
      run: [
        "set -euo pipefail",
        "{",
        '  echo "| Binary | Bytes | MiB |"',
        '  echo "|---|---:|---:|"',
        "  for f in edge-watchlist-*; do",
        '    bytes=$(stat -c %s "$f")',
        "    echo \"| $f | $bytes | $(awk -v b=\"$bytes\" 'BEGIN { printf \"%.1f\", b / 1048576 }') |\"",
        "  done",
        "} > SIZES.md",
        "cat SIZES.md",
        '{ echo "## CLI binary sizes"; echo; cat SIZES.md; } >> "$GITHUB_STEP_SUMMARY"',
        "",
      ].join("\n"),
    },
    {
      name: "Verify SHA256SUMS",
      "working-directory": "dist",
      run: "sha256sum --strict -c SHA256SUMS",
    },
    {
      uses: "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
      with: {
        name: "cli-binaries",
        path: "dist/",
        "if-no-files-found": "error",
        "retention-days": "3",
      },
    },
  ],
};
// U4.9b: the permissions baked into every release binary, exactly; `deno compile` must pass all of
// them and nothing else, so a wider or narrower set is a reviewed change here. No prompt (a missing
// permission throws, it is never asked for); env: only the six vars the CLI reads (main.ts); net:
// only the published-data host, on 443, taken from the CLI's own DEFAULT_BASE_URL; read and write
// unscoped, because the inventory CSV and --state-dir are any path the user gives and the per-user
// data and state dirs differ per machine, so no path can be baked. No run, ffi or sys, and no
// --allow-import: Deno's default import allow-list is still baked, but a compiled binary loads only
// its embedded modules, so it cannot use it.
const DATA_HOST = new URL(DEFAULT_BASE_URL).hostname;
export const RELEASE_PERMS: readonly string[] = ["--no-prompt", ENV, `--allow-net=${DATA_HOST}:443`, "--allow-read", "--allow-write"];
// U4.9b: release.yml's smoke job runs each built binary on its own OS. It names packages/cli (the
// sample CSV), so it is pinned whole like the build job; releaseSmokeProblems holds its shape.
export const RELEASE_SMOKE = { path: ".github/workflows/release.yml", job: "smoke" };
const MATRIX = [
  { os: "ubuntu-latest", target: "x86_64-unknown-linux-gnu" },
  { os: "windows-latest", target: "x86_64-pc-windows-msvc" },
  { os: "macos-latest", target: "aarch64-apple-darwin" },
  { os: "macos-15-intel", target: "x86_64-apple-darwin" },
];
export const RELEASE_SMOKE_JOB: Yaml = {
  name: `Smoke test (${expr("matrix.target")})`,
  needs: "build",
  "runs-on": expr("matrix.os"),
  "timeout-minutes": "10",
  permissions: {
    contents: "read",
  },
  strategy: {
    "fail-fast": "false",
    matrix: {
      include: MATRIX,
    },
  },
  steps: [
    {
      uses: "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
      with: {
        "persist-credentials": "false",
      },
    },
    {
      uses: "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
      with: {
        name: "cli-binaries",
        path: "dist",
      },
    },
    {
      name: "Verify the checksum, then run the binary on a clean profile",
      shell: "bash",
      env: {
        TARGET: expr("matrix.target"),
      },
      run: [
        "set -euo pipefail",
        'name="edge-watchlist-$TARGET"',
        'if [ "$RUNNER_OS" = Windows ]; then name="$name.exe"; fi',
        "# macOS runners have shasum; Linux and Git Bash on Windows have sha256sum.",
        'sum="shasum -a 256"',
        "if command -v sha256sum >/dev/null; then sum=sha256sum; fi",
        "line=$(awk -v n=\"$name\" '$2 == n' dist/SHA256SUMS)",
        '[ -n "$line" ]',
        '(cd dist && $sum -c - <<<"$line")',
        'chmod +x "dist/$name"',
        "# A clean profile (no XDG dirs from the runner) holding only the release smoke data folder.",
        'home="$RUNNER_TEMP/ew-home"',
        'case "$RUNNER_OS" in',
        '  Linux) data="$home/.local/share/edge-watchlist"; state="$home/.local/state/edge-watchlist" ;;',
        '  macOS) data="$home/Library/Application Support/EdgeWatchlist/data"; state="$home/Library/Application Support/EdgeWatchlist/state" ;;',
        '  Windows) data="$home/EdgeWatchlist/data"; state="$home/EdgeWatchlist/state" ;;',
        '  *) echo "unknown runner OS $RUNNER_OS" >&2; exit 1 ;;',
        "esac",
        'mkdir -p "$data"',
        'cp -R packages/cli/test/fixtures/release-smoke/data/. "$data/"',
        "# Data older than 24 hours is refused, so last_ingest_at is set to now (as release-smoke.test.ts does).",
        "now=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)",
        'sed -i.orig -E "s/\\"last_ingest_at\\": \\"[^\\"]*\\"/\\"last_ingest_at\\": \\"$now\\"/" "$data/index.json"',
        'rm "$data/index.json.orig"',
        'grep -q "\\"last_ingest_at\\": \\"$now\\"" "$data/index.json"',
        'cli() { env -u XDG_DATA_HOME -u XDG_STATE_HOME -u XDG_CONFIG_HOME HOME="$home" LOCALAPPDATA="$home" "dist/$name" "$@"; }',
        "version=$(cli --version)",
        'echo "$version"',
        "want=$(sed -nE 's/^export const CLI_VERSION = \"([^\"]+)\";$/\\1/p' packages/cli/src/version.ts)",
        '[ -n "$want" ]',
        '[ "$version" = "edge-watchlist $want" ]',
        "# On a tag push the tag must name the version the binary reports, so a release never ships another one.",
        'if [ "$GITHUB_REF_TYPE" = tag ] && [ "$GITHUB_REF_NAME" != "v$want" ]; then',
        '  echo "tag $GITHUB_REF_NAME does not match CLI_VERSION $want in packages/cli/src/version.ts" >&2',
        "  exit 1",
        "fi",
        "status=0",
        'cli check --inventory packages/cli/test/fixtures/release-smoke/example.csv >"$RUNNER_TEMP/check.stdout" 2>"$RUNNER_TEMP/check.stderr" || status=$?',
        'cat "$RUNNER_TEMP/check.stdout" "$RUNNER_TEMP/check.stderr"',
        '[ "$status" = 0 ]',
        "# Only the printed output folder is normalised (its path differs per machine), as in release-smoke.test.ts.",
        "sed -E 's/^Output: .+ \\(([0-9]+) files\\)\\.$/Output: <state>\\/output (\\1 files)./' \"$RUNNER_TEMP/check.stdout\" | diff -u packages/cli/test/fixtures/release-smoke/example.stdout -",
        'diff -u packages/cli/test/fixtures/release-smoke/example.stderr "$RUNNER_TEMP/check.stderr"',
        "# The output folder holds exactly the golden file names (one JSON and one CSV per client).",
        "(cd \"$state/output\" && printf '%s\\n' *) | diff -u packages/cli/test/fixtures/release-smoke/example.files -",
        "",
      ].join("\n"),
    },
  ],
};
const SMOKE_JOB_KEYS = new Set(["name", "needs", "runs-on", "timeout-minutes", "permissions", "strategy", "steps"]);
const SMOKE_STEP_KEYS = new Set(["name", "uses", "with", "run", "env", "shell"]);
const SMOKE_USES = new Set(["actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"]);
// The shape the build job must keep behind the pin, so a pin update that breaks it still fails.
const RELEASE_JOB_KEYS = new Set(["name", "needs", "runs-on", "timeout-minutes", "permissions", "env", "steps"]);
const RELEASE_STEP_KEYS = new Set(["name", "uses", "with", "run", "env", "working-directory"]);
const RELEASE_JOB_ENV = new Set(["NO_COLOR", "DENO_NO_UPDATE_CHECK"]);
const RELEASE_STEP_ENV = new Set(["DENO_DL", "CONTROL_DIR", "OTEL_DENO", "OTEL_SDK_DISABLED"]);
const RELEASE_USES = new Set([
  "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
  "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
]);
const RELEASE_FLAGS = new Set(["--config", "--lock", "--frozen", "--no-remote", "--no-npm", "--target", "--output"]);
const RELEASE_MAIN = "packages/cli/src/main.ts";
// Commands that may name the deno binary as a file argument (chmod +x bin/deno, sha256sum bin/deno).
const DENO_AS_FILE = new Set(["chmod", "sha256sum"]);
const JOB_KEYS = new Set(["name", "needs", "if", "runs-on", "timeout-minutes", "steps", "defaults", "permissions"]);
const JOB_IFS = new Set(["needs.changes.outputs.code == 'true'"]);
const STEP_KEYS = new Set(["name", "uses", "with", "run", "env", "shell"]);
const STEP_ENV: Readonly<Record<string, string>> = { NO_COLOR: "1" };

// ---- deno flag rules (deno.json tasks and each allowlisted run) ----

const ALLOWED_FLAGS = new Set(["--config", "--no-config", "--allow-read", "--allow-write", "--allow-env", "--cached-only", "--frozen", "--no-remote", "--no-npm"]);
const ALLOWED_IGNORE = new Set(["--ignore=**/*.net.test.ts", "--ignore=**/*.net.test.ts,**/*.unscoped.test.ts"]);
const OPERATOR = /^[;&|()`]$/;

// Shell words with quotes removed; each of ; & | ( ) ` outside quotes is a word of its own.
export function words(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: string | null = null;
  let quoted = false;
  const end = () => {
    if (cur || quoted) out.push(cur);
    cur = "";
    quoted = false;
  };
  for (const c of line) {
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
    } else if (c === "'" || c === '"') {
      quote = c;
      quoted = true;
    } else if (/\s/.test(c)) end();
    else if (OPERATOR.test(c)) {
      end();
      out.push(c);
    } else cur += c;
  }
  end();
  return out;
}

const isDeno = (w: string) => /(^|[/\\])deno(\.exe)?$/.test(w);

// The arguments of every deno command in a line (the words after deno, up to a shell operator).
export function denoCalls(line: string): string[][] {
  const calls: string[][] = [];
  let cmd: string[] = [];
  const end = () => {
    const i = cmd.findIndex(isDeno);
    if (i >= 0) calls.push(cmd.slice(i + 1));
    cmd = [];
  };
  for (const w of words(line)) {
    if (OPERATOR.test(w)) end();
    else {
      if (/[\s;&|()`]/.test(w)) calls.push(...denoCalls(w));
      cmd.push(w);
    }
  }
  end();
  return calls;
}

// Every shell line that runs deno, with backslash continuations joined. Comment lines are skipped.
export function denoCommands(text: string): string[] {
  return text
    .replace(/\s*\\\r?\n\s*/g, " ")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => !l.startsWith("#") && denoCalls(l).length > 0);
}

// Problems in every deno command in the line. cli: the command runs CLI code, so the module loader
// must not fetch (test needs --cached-only; check needs --no-remote and --no-npm).
export function netProblems(line: string, cli: boolean): string[] {
  return denoCalls(line).flatMap((args) => callProblems(args, cli));
}

function callProblems(args: string[], cli: boolean): string[] {
  const problems: string[] = [];
  if (args[0] !== "test" && args[0] !== "check") {
    problems.push(`deno ${args[0] ?? ""}: only \`deno test\` and \`deno check\` are allowed`);
  }
  let net = false;
  const targets: string[] = [];
  for (let i = 1; i < args.length; i++) {
    const t = args[i];
    if (/^[0-9]*[<>]/.test(t)) {
      if (/^[0-9]*[<>]+$/.test(t)) i++;
    } else if (t.includes("$")) problems.push(`${t}: a variable can hide a flag`);
    else if (t.startsWith("--")) {
      const name = t.split("=")[0];
      if (t === ALLOWED_NET) net = true;
      else if (t === "--config") i++;
      else if (ALLOWED_FLAGS.has(name) || ALLOWED_IGNORE.has(t)) continue;
      else if (name === "--allow-all") problems.push(`${t} grants every permission`);
      else if (name === "--allow-net") problems.push(`${t} (only ${ALLOWED_NET} is allowed)`);
      else if (name === "--allow-import") problems.push(`${t} allows remote imports`);
      else if (name === "--permission-set") problems.push(`${t} loads permissions from the config file`);
      else problems.push(`${t} is not an allowed flag`);
    } else if (t.startsWith("-")) {
      const letters = t.slice(1).split("=")[0];
      if (letters.includes("A")) problems.push(`${t} grants every permission`);
      if (letters.includes("N")) problems.push(`${t} is --allow-net (write ${ALLOWED_NET} in full)`);
      if (letters.includes("I")) problems.push(`${t} allows remote imports`);
      if (letters.includes("P")) problems.push(`${t} loads permissions from the config file`);
      if (!/[ANIP]/.test(letters)) problems.push(`${t} is not an allowed flag`);
    } else targets.push(t);
  }
  if (net && (args[0] !== "test" || targets.length === 0 || !targets.every((t) => NET_TEST.test(t)))) {
    problems.push(`${ALLOWED_NET} only on \`deno test\` of *.net.test.ts files`);
  }
  if (cli && args[0] === "test" && !args.includes("--cached-only")) {
    problems.push("deno test of CLI code needs --cached-only (the module loader can fetch otherwise)");
  }
  if (cli && args[0] === "check") {
    for (const f of ["--no-remote", "--no-npm"]) {
      if (!args.includes(f)) problems.push(`deno check of CLI code needs ${f} (the module loader can fetch otherwise)`);
    }
  }
  return problems;
}

// ---- release.yml's build job, behind the pin (PR #108 review r1 S1) ----

// Problems in the pinned build job's shape: only the job and step keys, env keys and actions it has
// now, and deno only as `deno --version`, or `deno check` / `deno compile` of main.ts that cannot fetch
// and grants no permission but --allow-env. Scripts the job runs are covered by review of the pin.
export function releaseBuildProblems(job: Yaml): string[] {
  if (!isObj(job)) return ["not a mapping"];
  const out: string[] = [];
  const envKeys = (env: Yaml | undefined, ok: Set<string>, at: string) => {
    if (env === undefined) return;
    if (!isObj(env)) out.push(`${at}env is not a mapping`);
    else for (const k of Object.keys(env)) if (!ok.has(k)) out.push(`${at}env ${k} is not allowed`);
  };
  for (const k of Object.keys(job)) if (!RELEASE_JOB_KEYS.has(k)) out.push(`key ${k} is not allowed`);
  envKeys(job.env, RELEASE_JOB_ENV, "job ");
  if (!Array.isArray(job.steps)) return [...out, "steps is not a list"];
  job.steps.forEach((step, n) => {
    const at = `step ${n + 1}: `;
    if (!isObj(step)) {
      out.push(`${at}not a mapping`);
      return;
    }
    for (const k of Object.keys(step)) if (!RELEASE_STEP_KEYS.has(k)) out.push(`${at}key ${k} is not allowed`);
    if (step.uses !== undefined && !(typeof step.uses === "string" && RELEASE_USES.has(step.uses))) out.push(`${at}uses ${String(step.uses)} is not allowed`);
    envKeys(step.env, RELEASE_STEP_ENV, at);
    if (typeof step.run === "string") for (const line of denoCommands(step.run)) for (const p of releaseDenoProblems(line)) out.push(`${at}${p}`);
    else if (step.run !== undefined) out.push(`${at}run is not text`);
  });
  return out;
}

// Problems with each word naming deno in a shell line. deno must be the command (after only a
// DENORT_BIN= prefix), or a file argument of chmod or sha256sum; quoted text is read as commands too.
function releaseDenoProblems(line: string): string[] {
  const out: string[] = [];
  const command = (cmd: string[]) => {
    let k = 0;
    while (k < cmd.length && /^[A-Za-z_]\w*=/.test(cmd[k])) k++;
    cmd.forEach((w, i) => {
      if (/[\s;&|()`]/.test(w)) out.push(...releaseDenoProblems(w));
      if (!isDeno(w)) return;
      if (i !== k) {
        if (!DENO_AS_FILE.has(cmd[k] ?? "")) out.push(`${cmd.slice(k).join(" ")}: deno is named as an argument of ${cmd[k]}`);
        return;
      }
      for (const a of cmd.slice(0, k)) if (!a.startsWith("DENORT_BIN=")) out.push(`${a}: only DENORT_BIN may be set on a deno command`);
      out.push(...releaseCallProblems(cmd.slice(k + 1)));
    });
  };
  let cmd: string[] = [];
  for (const w of words(line)) {
    if (OPERATOR.test(w)) {
      command(cmd);
      cmd = [];
    } else cmd.push(w);
  }
  command(cmd);
  return out;
}

function releaseCallProblems(args: string[]): string[] {
  const sub = args[0] ?? "";
  if (sub === "--version") return args.length === 1 ? [] : ["deno --version takes no argument"];
  if (sub !== "check" && sub !== "compile") return [`deno ${sub}: only \`deno --version\`, \`deno check\` and \`deno compile\` are allowed`];
  const problems: string[] = [];
  const targets: string[] = [];
  const perms: string[] = [];
  for (let i = 1; i < args.length; i++) {
    const t = args[i];
    const name = t.split("=")[0];
    if (/^[0-9]*[<>]/.test(t)) {
      if (/^[0-9]*[<>]+$/.test(t)) i++;
    } else if (t.includes("$")) problems.push(`${t}: a variable can hide a flag`);
    else if (name === "--config") {
      const v = t.includes("=") ? t.slice(t.indexOf("=") + 1) : args[++i];
      if (v !== "packages/cli/deno.json") problems.push(`--config ${v ?? ""} (only packages/cli/deno.json)`);
    } else if (name === "--target" || name === "--output") {
      if (!t.includes("=")) i++;
    } else if (sub === "compile" && RELEASE_PERMS.includes(t)) perms.push(t);
    else if (RELEASE_FLAGS.has(name)) continue;
    else if (t.startsWith("-")) problems.push(`${t} is not an allowed flag on deno ${sub} (${sub === "compile" ? "only the baked RELEASE_PERMS" : "no permission"})`);
    else targets.push(t);
  }
  if (sub === "compile") {
    for (const p of RELEASE_PERMS) if (!perms.includes(p)) problems.push(`deno compile needs ${p} (the baked permissions are exactly RELEASE_PERMS)`);
  }
  if (targets.join(" ") !== RELEASE_MAIN) problems.push(`deno ${sub} targets ${targets.join(" ") || "nothing"} (only ${RELEASE_MAIN})`);
  for (const f of ["--no-remote", "--no-npm"]) if (!args.includes(f)) problems.push(`deno ${sub} needs ${f} (the module loader can fetch otherwise)`);
  return problems;
}

// Problems in the pinned smoke job's shape: only the keys and actions it has now, one run step per
// binary in bash, and no deno at all (it runs the built binary, never deno).
export function releaseSmokeProblems(job: Yaml): string[] {
  if (!isObj(job)) return ["not a mapping"];
  const out: string[] = [];
  for (const k of Object.keys(job)) if (!SMOKE_JOB_KEYS.has(k)) out.push(`key ${k} is not allowed`);
  if (!Array.isArray(job.steps)) return [...out, "steps is not a list"];
  job.steps.forEach((step, n) => {
    const at = `step ${n + 1}: `;
    if (!isObj(step)) {
      out.push(`${at}not a mapping`);
      return;
    }
    for (const k of Object.keys(step)) if (!SMOKE_STEP_KEYS.has(k)) out.push(`${at}key ${k} is not allowed`);
    if (step.uses !== undefined && !(typeof step.uses === "string" && SMOKE_USES.has(step.uses))) out.push(`${at}uses ${String(step.uses)} is not allowed`);
    if (step.run !== undefined) {
      if (typeof step.run !== "string") out.push(`${at}run is not text`);
      else if (words(step.run).some((w) => isDeno(w) || /(^|[^\w.-])deno(\.exe)?([^\w.-]|$)/.test(w))) out.push(`${at}names deno (the smoke job runs only the built binary)`);
      if (step.shell !== "bash") out.push(`${at}run needs shell: bash`);
    }
  });
  return out;
}

// ---- test-file imports ----

// A module that imports a *.test.ts file registers that file's tests in its own run, so a
// *.net.test.ts could run plain tests with network. No module may import a test file, and no module
// but a plain test file (which runs with no network) may import a specifier built at run time.
export function testImportProblems(files: Record<string, string>): string[] {
  const out: string[] = [];
  // Deno's own test-file pattern (review r4 N2): *.test.ts, *_test.ts, test.ts, and the js/mjs/jsx/tsx/mts forms.
  const importOf = /\b(?:from|import)\s*\(?\s*["'`]([^"'`]*[/._]test\.(?:ts|tsx|mts|js|mjs|jsx))["'`]/g;
  for (const [path, src] of Object.entries(files)) {
    for (const m of src.matchAll(importOf)) out.push(`${path} imports ${m[1]} (a test file)`);
    // Review r6 S1: a tripwire, not a guard (README.md "Limits"); built so this file does not match.
    if (/(?:^|\/)src\//.test(path) && src.includes(`__privacy_${"recorder__"}`)) out.push(`${path}: names the recorder marker path`);
    if (/\.test\.ts$/.test(path) && !NET_TEST.test(path)) continue;
    // The messages are built so this file's own source does not match the patterns.
    if (/\bimport\s*\(\s*(?!["'][^"'`$]*["']\s*\))/.test(src)) out.push(`${path}: import${"()"} of a specifier built at run time`);
    if (/\bcreate[R]equire\b/.test(src)) out.push(`${path}: create${"Require"} can load any file`);
  }
  return out;
}

// ---- net test files ----

// The net step fails when no test ran, but not when one of its files is gone or skipped, so the files are
// named here. A new *.net.test.ts file is added to the list; a file leaves it only in a reviewed change.
// A text check: any `ignore:` or `only:` fails, `ignore: false` too. What gets past it includes: a test body that
// returns early, a skip written another way (`{ ignore }`, `Deno.test["ignore"]`), a test in a branch that never runs
// or in a string, and a test in a block comment that does not open at the start of a line.
export const NET_TEST_FILES: readonly string[] = [
  "test/inventory/sentinel.net.test.ts",
  "test/privacy/net-scope.net.test.ts",
  "test/privacy/recorder.net.test.ts",
  "test/sync.net.test.ts",
];
export function netTestFileProblems(files: Record<string, string>): string[] {
  const out: string[] = [];
  for (const path of new Set([...NET_TEST_FILES, ...Object.keys(files).filter((p) => NET_TEST.test(p))])) {
    const src = files[path];
    if (src === undefined) out.push(`${path}: missing`);
    else {
      if (!NET_TEST_FILES.includes(path)) out.push(`${path}: not in NET_TEST_FILES`);
      const code = src.replace(/^\s*\/\*[\s\S]*?\*\//gm, "").replace(/^\s*\/\/.*$/gm, "");
      if (!/^\s*Deno\.test\(/m.test(code)) out.push(`${path}: holds no test`);
      if (/\.(?:ignore|only|skip)\b|(?<![\w-])(?:ignore|only)["']?\s*:/.test(code)) out.push(`${path}: skips a test (ignore, only or skip)`);
    }
  }
  return out;
}

// ---- workflow allowlist ----

type Obj = { [key: string]: Yaml };
const isObj = (v: Yaml | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const same = (a: Yaml | undefined, b: Yaml) => JSON.stringify(a ?? {}) === JSON.stringify(b);
const MENTION = /(?<![\w.-])deno(?:\.exe)?(?![\w.-])|denoland|packages\/cli/i;

// Problems in one list of steps; runs collects the run texts seen.
function stepProblems(steps: Yaml | undefined, where: string, jobBash: boolean, runs: string[]): string[] {
  if (!Array.isArray(steps)) return [`${where}: steps is not a list`];
  const out: string[] = [];
  steps.forEach((step, n) => {
    const at = `${where}, step ${n + 1}`;
    if (!isObj(step)) {
      out.push(`${at}: not a mapping`);
      return;
    }
    for (const k of Object.keys(step)) if (!STEP_KEYS.has(k)) out.push(`${at}: key ${k} is not allowed`);
    if (step.uses !== undefined) {
      const allowed = typeof step.uses === "string" && Object.hasOwn(ALLOWED_USES, step.uses) ? ALLOWED_USES[step.uses] : undefined;
      if (!allowed) out.push(`${at}: uses ${JSON.stringify(step.uses)} is not on the allowlist`.replace(/"/g, ""));
      else if (!same(step.with, allowed)) out.push(`${at}: with for ${step.uses} is not the allowlisted one`);
    } else if (step.with !== undefined) out.push(`${at}: with without uses`);
    if (step.run !== undefined) {
      if (typeof step.run !== "string") out.push(`${at}: run is not text`);
      else {
        runs.push(step.run.trim());
        if (!ALLOWED_RUNS.includes(step.run.trim())) out.push(`${at}: run is not on the allowlist`);
      }
      if (step.shell === undefined && !jobBash) out.push(`${at}: run needs shell: bash (on the step or as the job's defaults.run.shell)`);
    } else if (step.uses === undefined) out.push(`${at}: has neither run nor uses`);
    if (step.shell !== undefined && step.shell !== "bash") out.push(`${at}: shell ${String(step.shell)} (only bash)`);
    if (step.env !== undefined) {
      if (!isObj(step.env)) out.push(`${at}: env is not a mapping`);
      else for (const [k, v] of Object.entries(step.env)) if (STEP_ENV[k] !== v) out.push(`${at}: env ${k} is not allowed`);
    }
  });
  return out;
}

// Problems in one workflow or action file; runs collects the run texts of its checked jobs.
function fileProblems(yml: string, runs: string[], ci = false, path = ""): string[] {
  let doc: Yaml;
  try {
    doc = parseYamlSubset(yml);
  } catch (e) {
    return [(e as Error).message];
  }
  if (!isObj(doc)) return ["not a mapping"];
  const out: string[] = [];
  if (isObj(doc.runs) && MENTION.test(JSON.stringify(doc.runs))) out.push(...stepProblems(doc.runs.steps, "runs", false, runs));
  if (!isObj(doc.jobs)) {
    if (ci) out.push("job ci-ok is missing or not the pinned CI_OK_JOB");
    return out;
  }
  // Review r4 S1: a run counts as kept only in a job ci-ok needs, so a red step fails the gate.
  const gated = new Set(CI_OK_NEEDS);
  let checked = ci;
  for (const [name, job] of Object.entries(doc.jobs)) {
    if (ci && name === "ci-ok" && same(job, CI_OK_JOB)) continue;
    if (path === RELEASE_BUILD.path && name === RELEASE_BUILD.job) {
      checked = true; // its steps see workflow-level env too
      if (!same(job, RELEASE_BUILD_JOB)) {
        out.push(`job ${name}: not the pinned release build job; review the change against README.md "Workflow allowlist" and copy it into RELEASE_BUILD_JOB`);
      }
      for (const p of releaseBuildProblems(job)) out.push(`job ${name}: ${p}`);
      continue;
    }
    if (path === RELEASE_SMOKE.path && name === RELEASE_SMOKE.job) {
      checked = true;
      if (!same(job, RELEASE_SMOKE_JOB)) {
        out.push(`job ${name}: not the pinned release smoke job; review the change against README.md "Workflow allowlist" and copy it into RELEASE_SMOKE_JOB`);
      }
      for (const p of releaseSmokeProblems(job)) out.push(`job ${name}: ${p}`);
      continue;
    }
    // needs names other jobs, not what this job runs.
    const text = JSON.stringify(isObj(job) ? { ...job, needs: undefined } : job);
    const steps = isObj(job) && Array.isArray(job.steps) ? job.steps : [];
    const usesOther = isObj(job) && (job.uses !== undefined || steps.some((s) => isObj(s) && typeof s.uses === "string" && /^(\.\/|docker:)/.test(s.uses)));
    if (!MENTION.test(text) && !usesOther) continue;
    checked = true;
    const where = `job ${name}`;
    if (!isObj(job)) {
      out.push(`${where}: not a mapping`);
      continue;
    }
    for (const k of Object.keys(job)) if (!JOB_KEYS.has(k)) out.push(`${where}: key ${k} is not allowed`);
    if (job.if !== undefined && !JOB_IFS.has(String(job.if))) out.push(`${where}: if ${JSON.stringify(job.if)} is not on the allowlist`);
    const bash = job.defaults !== undefined;
    if (bash && !same(job.defaults, { run: { shell: "bash" } })) out.push(`${where}: defaults must be exactly run.shell: bash`);
    if (job.steps !== undefined) out.push(...stepProblems(job.steps, where, bash, ci && gated.has(name) ? runs : []));
  }
  if (ci && !same(doc.jobs["ci-ok"], CI_OK_JOB)) out.push("job ci-ok is missing or not the pinned CI_OK_JOB");
  // Review r4 S2: workflow-level env (BASH_ENV, DENO_DIR, a proxy) and defaults reach every step.
  if (checked) for (const k of ["env", "defaults"]) if (doc[k] !== undefined) out.unshift(`workflow-level ${k} is not allowed`);
  return out;
}

// Every problem in the CLI's deno.json, ci.yml and the other workflow and action files (keyed by
// path from the repo root). ci.yml must also keep both CLI test steps and the namespace run.
export function checkSources(denoJson: string, ciYml: string, others: Record<string, string> = {}): string[] {
  const out: string[] = [];
  const config = JSON.parse(denoJson) as { tasks?: Record<string, string | { command?: string }> };
  if (JSON.stringify(config).includes('"permissions"')) out.push("deno.json: a `permissions` key is not allowed (pass flags on the command)");
  for (const [name, task] of Object.entries(config.tasks ?? {})) {
    const cmd = typeof task === "string" ? task : (task.command ?? "");
    for (const line of denoCommands(cmd)) for (const p of netProblems(line, true)) out.push(`deno.json task ${name}: ${p}`);
  }
  for (const [path, yml] of Object.entries(others)) for (const p of fileProblems(yml, [], false, path)) out.push(`${path}: ${p}`);
  const runs: string[] = [];
  for (const p of fileProblems(ciYml, runs, true)) out.push(`ci.yml: ${p}`);
  for (const [label, run] of [["CLI (no network)", CLI_RUN], ["CLI net (127.0.0.1)", NET_RUN], ["namespace run", NAMESPACE_RUN]]) {
    if (!runs.includes(run)) out.push(`ci.yml: no job runs the allowlisted step ${label} in a job ci-ok needs`);
  }
  return out;
}
