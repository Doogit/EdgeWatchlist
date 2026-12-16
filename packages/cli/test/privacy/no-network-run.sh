#!/usr/bin/env bash
# U4.11a: run the CLI inside a fresh network namespace that has no network (Linux; needs sudo,
# unshare, setpriv, ip and strace; CI runs it, never on Windows). The step fails if the namespace has
# any route or any link but lo, if the CLI makes any IPv4, IPv6 or Unix-socket connect or send (strace), if it
# attempts a write outside its own folders (Deno's permission audit log, U4.11c), or if a
# command's exit code or output is not what the commands document.
# Usage, from the repo root: bash packages/cli/test/privacy/no-network-run.sh
# Inside the namespace the CLI gets --allow-net, as the shipped binary will, but in the plain sync
# case: here the namespace is the guard, not Deno's permissions. Its --allow-write is scoped to the folders each run needs. It runs as the calling user, not root.
set -euo pipefail

if [ "${1:-}" != --inside ]; then
  [ -f packages/cli/src/main.ts ] || { echo "no-network run: run from the repo root" >&2; exit 1; }
  command -v strace >/dev/null || { echo "no-network run: needs strace" >&2; exit 1; }
  exec sudo unshare --net -- bash "$0" --inside "$(id -u)" "$(id -g)" "$(command -v deno)" "$HOME" "$PWD"
fi

uid=$2
gid=$3
deno_bin=$4
home=$5
root=$6

# 1. The namespace has nothing to route through: only lo (down) and no route of any kind.
links=$(ip -o link show | awk -F': ' '{print $2}')
echo "namespace links: $(printf '%s' "$links" | tr '\n' ' ')"
if [ "$links" != lo ]; then
  echo "no-network run: the namespace has a link other than lo" >&2
  exit 1
fi
# Two assignments, so set -e stops the run if either ip call fails (a failed call inside one
# $( ...; ... ) would only leave it empty and read as "no routes").
r4=$(ip -4 route show table all)
r6=$(ip -6 route show table all)
routes="$r4$r6"
if [ -n "$routes" ]; then
  printf 'namespace routes:\n%s\n' "$routes"
  echo "no-network run: the namespace has a route" >&2
  exit 1
fi
echo "namespace routes: none"

# 1b. A connect in here fails, so a CLI that catches the error would still exit as expected. Each
# run is traced with strace instead. First prove the trace sees an attempt: a connect to a TEST-NET
# address (RFC 5737) must be recorded.
# A network namespace does not isolate filesystem Unix sockets, and a daemon in the host namespace
# (systemd-resolved, D-Bus, nscd) can send a DNS query for a name it is asked about (review r3 S1).
# So an AF_UNIX connect or send fails the run too, and a second canary proves the trace sees one.
# One shape is allowed: a connect to a filesystem path that fails with ENOENT. No socket is there,
# so nothing is sent. glibc probes /var/run/nscd/socket this way on every user lookup (CI run
# 47752908270); a successful or refused connect, an abstract socket, or any send still fails.
NETWORK='AF_INET|AF_UNIX'
NO_SOCKET='^[0-9]+ +connect\([0-9]+, \{sa_family=AF_UNIX, sun_path="([^"\\]|\\.)*"\}, [0-9]+\) = -1 ENOENT \('
trace=$(mktemp)
audit=
stamp=
trap 'rm -f "$trace" ${audit:+"$audit"} ${stamp:+"$stamp"}' EXIT
strace -f -qq -e trace=connect,sendto,sendmsg,sendmmsg -o "$trace" bash -c 'exec 3<>/dev/tcp/192.0.2.1/80' 2>/dev/null || true
if ! grep -q AF_INET "$trace"; then
  echo "no-network run: strace did not record a test connect, so it cannot catch the CLI's" >&2
  exit 1
fi
strace -f -qq -e trace=connect,sendto,sendmsg,sendmmsg -o "$trace" \
  python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect("/nonexistent-u411a.sock")' 2>/dev/null || true
if ! grep -q AF_UNIX "$trace"; then
  echo "no-network run: strace did not record a test Unix-socket connect, so it cannot catch the CLI's" >&2
  exit 1
fi
echo "connect canaries (AF_INET, AF_UNIX): recorded"

# 2. The CLI, as the calling user, with a clean environment. HOME is cli_home (the caller's, unless a
# case below gives the CLI a machine of its own).
# U4.11c: each run may write only the CLI's own data, state and config folders under cli_home, plus
# cli_extra (a --state-dir a case passes). Deno's permission audit log records every write the CLI
# attempts, granted or denied and whatever API made it (a member bound at load time, node:fs), and
# audit-writes.ts fails the run on any write outside those folders, and on any ffi check (a run is
# denied, since no case grants it, and Deno writes no audit line for a denied run).
# cli_net is the network flag: --allow-net, as the shipped binary has, but for the plain sync case.
fail=0
cli_home=$home
cli_extra=
cli_net=--allow-net
audit=$(mktemp)
chown "$uid:$gid" "$audit"
run_cli() { # expected-exit expected-output-fragment args...
  local want=$1 expect=$2 status=0 out
  shift 2
  local dirs="$cli_home/.local/share/edge-watchlist,$cli_home/.local/state/edge-watchlist,$cli_home/.config/edge-watchlist${cli_extra:+,$cli_extra}"
  : > "$audit"
  out=$(strace -f -qq -e trace=connect,sendto,sendmsg,sendmmsg -o "$trace" \
    setpriv --reuid="$uid" --regid="$gid" --clear-groups -- \
    env -i HOME="$cli_home" PATH=/usr/bin:/bin NO_COLOR=1 DENO_NO_UPDATE_CHECK=1 DENO_AUDIT_PERMISSIONS="$audit" \
    timeout 60 "$deno_bin" run --config "$root/packages/cli/deno.json" \
    "$cli_net" --allow-read --allow-write="$dirs" \
    --allow-env=HOME,USERPROFILE,LOCALAPPDATA,XDG_DATA_HOME,XDG_STATE_HOME,XDG_CONFIG_HOME \
    "$root/packages/cli/src/main.ts" "$@" 2>&1) || status=$?
  local verdict=ok
  if [ "$status" != "$want" ] || [[ "$out" != *"$expect"* ]] || [[ "$out" == *Uncaught* ]]; then
    verdict=FAIL
    fail=1
    printf '%s\n' "$out"
  fi
  local hits
  hits=$(grep -E "$NETWORK" "$trace" | grep -Ev "$NO_SOCKET" || true)
  if [ -n "$hits" ]; then
    verdict=FAIL
    fail=1
    echo "the CLI tried to reach the network or a local socket:"
    printf '%s\n' "$hits"
  fi
  local writes
  if ! writes=$(setpriv --reuid="$uid" --regid="$gid" --clear-groups -- \
    env -i HOME="$home" PATH=/usr/bin:/bin NO_COLOR=1 DENO_NO_UPDATE_CHECK=1 \
    timeout 60 "$deno_bin" run --config "$root/packages/cli/deno.json" --cached-only --allow-read="$audit" \
    "$root/packages/cli/test/privacy/audit-writes.ts" "$audit" "$dirs" 2>&1); then
    verdict=FAIL
    fail=1
    echo "the CLI's permission audit log:"
    printf '%s\n' "$writes"
  fi
  echo "cli $*: exit $status (want $want) -> $verdict"
}

# Exit codes the commands document: --help 0, no command 1 (usage), unknown option 1, and each
# command's own refusals. --version (U4.9b) prints the version and exits 0.
# sync is built (U4.3) and fetches the published data. `sync extra` refuses before any file or network
# access. A plain sync runs with no --allow-net (review r1 S3): Deno denies its fetch of the index at
# the permission check, before any connect, and it exits 2 (could not sync); so its module load and
# its writes before the fetch run under the audit. Its network behaviour is covered by the recorder
# test (sync.net.test.ts) and U4.11b.
run_cli 0 "Usage: edge-watchlist" --help
run_cli 1 "Usage: edge-watchlist"
run_cli 0 "edge-watchlist " --version
run_cli 2 "sync: takes no arguments" sync extra
cli_net=--no-prompt
run_cli 2 "sync: index.json: could not fetch" sync
cli_net=--allow-net
# The audit log was on and sync reached its fetch: the log holds the denied net check.
grep -qF '"permission":"net"' "$audit" \
  || { echo "no-network run: the permission audit log holds no net check for sync; was it on?" >&2; fail=1; }
# safe-versions is built (U4.8) and reads only the local copy: the argument refusal, and the real
# path (no synced data here, so it refuses and says to run sync).
run_cli 2 "safe-versions: takes no arguments" safe-versions extra
run_cli 2 "edge-watchlist sync" safe-versions
# check is built (U4.5) and reads only the local copy: the usage refusal, and the real path with an
# inventory (no synced data here, so it refuses and says to run sync; a hard failure, exit 1, csv-spec
# section 10, U4.7).
run_cli 1 "check: usage: check --inventory" check
run_cli 1 "edge-watchlist sync" check --inventory "$root/packages/cli/test/fixtures/csv/example.csv"
# ack is built (U4.6) and reads and writes only the local state folder: the usage refusal, and the
# real path (no history here, so it refuses and says to run check first).
run_cli 1 "ack: usage: ack <client> <device> <cve>" ack
run_cli 1 "ack: no history" ack Acme fw-01 CVE-2025-0001
# The same command on a real history file: it reads the file and writes the new file and the .bak
# (the namespace has no network, and strace must see none). The state folder is the calling user's.
state_dir=$(mktemp -d)
chown "$uid:$gid" "$state_dir"
chmod 700 "$state_dir"
seed='{"schema_version":"1.0","client":"Acme","client_key":"acme","updated_at":"2026-12-01T10:00:00.000Z","last_run_at":null,"devices":[{"device":"fw-01","key":"fw-01","entries":[{"cve":"CVE-2025-0001","verdict":"affected","priority":"act","record_updated_at":null,"first_seen":"2026-12-01T10:00:00.000Z","last_seen":"2026-12-01T10:00:00.000Z","withdrawn_at":null,"acknowledged_at":null,"note":null,"events":[]}]}]}'
printf '%s\n' "$seed" > "$state_dir/acme.json"
chown "$uid:$gid" "$state_dir/acme.json"
chmod 600 "$state_dir/acme.json"
cli_extra=$state_dir
run_cli 0 "Acknowledged CVE-2025-0001" --state-dir "$state_dir" ack Acme fw-01 CVE-2025-0001
cli_extra=
[ -f "$state_dir/acme.json.bak" ] || { echo "no-network run: ack wrote no .bak" >&2; fail=1; }
rm -f "$state_dir"/acme.json "$state_dir"/acme.json.bak
rmdir "$state_dir"

# 3. CSV in, results out (U4.11b): check on synced data, with an inventory whose client, device and
# model cells carry a canary, in a machine of its own (a temp HOME). It must exit 0 and write the
# per-client output files with no network, and afterwards the canary (any case: file names are
# lowercased) may be only in the state folder and the inventory: not in the data folder, nowhere else
# in the machine, and in no file under /tmp, /var/tmp or the repo root (the CLI's working folder)
# written during the run, in its content or its name.
canary=Qz7canaryX41
machine=$(mktemp -d)
chown "$uid:$gid" "$machine"
chmod 700 "$machine"
data_dir="$machine/.local/share/edge-watchlist"
check_state="$machine/.local/state/edge-watchlist"
setpriv --reuid="$uid" --regid="$gid" --clear-groups -- \
  env -i HOME="$machine" PATH=/usr/bin:/bin NO_COLOR=1 DENO_NO_UPDATE_CHECK=1 \
  timeout 60 "$deno_bin" run --config "$root/packages/cli/deno.json" --cached-only \
  --allow-read="$machine" --allow-write="$machine" \
  "$root/packages/cli/test/privacy/seed-synced.ts" "$data_dir"
inventory="$machine/inventory.csv"
printf '%s\n' "client,device,vendor,product,version,model,internet_facing,criticality" \
  "Acme $canary,fw-$canary,Fortinet,FortiOS,7.2.5,60F-$canary,yes,high" \
  "Beta $canary,gw-$canary,SonicWall,SonicOS,7.3.0-7012,,,medium" > "$inventory"
chown "$uid:$gid" "$inventory"
stamp=$(mktemp)
cli_home=$machine
run_cli 0 "Output: $check_state/output (4 files)." check --inventory "$inventory"
cli_home=$home
# The audit log was on: it holds the output writes (so an empty log cannot pass for a clean one).
grep -qF "\"permission\":\"write\",\"value\":\"$check_state/output/" "$audit" \
  || { echo "no-network run: the permission audit log holds no output write; was it on?" >&2; fail=1; }
ls "$check_state"/output/*.json "$check_state"/output/*.csv >/dev/null \
  || { echo "no-network run: check wrote no per-client output" >&2; fail=1; }
leaks=$({ grep -rlis -- "$canary" "$machine" || true
  find /tmp /var/tmp "$root" -xdev -type f -newer "$stamp" ! -path "$machine/*" ! -path "$trace" ! -path "$audit" -exec grep -lis -- "$canary" {} + 2>/dev/null || true
  find /tmp /var/tmp "$root" -xdev -newer "$stamp" ! -path "$machine/*" -iname "*$canary*" -print 2>/dev/null || true
  find "$machine" -iname "*$canary*" -print; } | grep -v -e "^$check_state/" -e "^$inventory\$" || true)
if [ -n "$leaks" ]; then
  echo "no-network run: the canary is outside the user's state folder:" >&2
  printf '%s\n' "$leaks" >&2
  fail=1
fi
grep -rqis -- "$canary" "$check_state" || { echo "no-network run: the canary is not in the state folder; the check did not run on it" >&2; fail=1; }
rm -f "$stamp" "$audit"
echo "check CSV in, results out: canary only in the state folder -> $([ -z "$leaks" ] && echo ok || echo FAIL)"
exit "$fail"
