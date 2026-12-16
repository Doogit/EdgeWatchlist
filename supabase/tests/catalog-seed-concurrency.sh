#!/usr/bin/env bash
# U2.3 E7: two-session lock behaviour of seed_catalog's republish marking (the
# migration 0013 change). pgTAP runs in one transaction, so a second session
# cannot be opened there; this script opens real sessions with psql inside the
# local database container, like job-hold-concurrency.sh. Written before the code
# (CI plan 4a).
#
# The seed must never wait on, fail because of, or deadlock with a locked pending
# publish_vendor job, a locked affected_entries row or a running
# ops.alias_reconcile(), and a vendor it changed must still get its job (now or
# on the next sweep).
#
# Needs the local stack (`npx supabase start ...`) with no vendors other than
# the one it creates (it runs after `npx supabase db reset`). Not for hosted.
# Usage: bash supabase/tests/catalog-seed-concurrency.sh
#   DB_CONTAINER   default supabase_db_edgewatchlist
# Every row it commits uses vendor c3conc and CVE-2099-9401; a trap deletes them.
# Exit 0 if every check passed, 1 otherwise.
set -u
DB_CONTAINER=${DB_CONTAINER:-supabase_db_edgewatchlist}
FAILS=0
CVE=CVE-2099-9401

psql_() { docker exec -i "$DB_CONTAINER" psql -X -q -A -t -U postgres -d postgres -v ON_ERROR_STOP=0 "$@" 2>&1; }
pass() { echo "ok - $1"; }
fail() { echo "not ok - $1"; FAILS=$((FAILS + 1)); }
now_ms() { echo $(($(date +%s%N) / 1000000)); }

cleanup() {
  psql_ -c "delete from ops.alias_publish_queue where vendor_id in (select id from public.vendors where slug = 'c3conc')" >/dev/null
  psql_ -c "delete from public.jobs where dedup_key in ('vendor:c3conc', 'renormalize_cve:$CVE')" >/dev/null
  psql_ -c "delete from public.unverified_overrides where cve_id = '$CVE'" >/dev/null
  psql_ -c "delete from public.affected_entries where cve_id = '$CVE'" >/dev/null
  psql_ -c "delete from public.ingest_issues where cve_id = '$CVE'" >/dev/null
  psql_ -c "delete from public.cve_records where cve_id = '$CVE'" >/dev/null
  psql_ -c "delete from public.product_aliases where vendor_id in (select id from public.vendors where slug = 'c3conc')" >/dev/null
  psql_ -c "delete from public.products where vendor_id in (select id from public.vendors where slug = 'c3conc')" >/dev/null
  psql_ -c "delete from public.vendors where slug = 'c3conc'" >/dev/null
}
trap cleanup EXIT
cleanup

others=$(psql_ -c "select count(*) from public.vendors where slug <> 'c3conc' and (status <> 'paused')")
if [ "$others" != "0" ]; then
  echo "not ok - setup: $others other active vendors exist; run after 'npx supabase db reset'"
  exit 1
fi

# The one-vendor catalog; $1 = the product name (a change of it is a real write);
# $2 (optional) = a second alias product string on c3conc-p1.
seed_sql() {
  extra=""
  if [ -n "${2:-}" ]; then extra=",{\"source\":\"cna\",\"vendor\":\"C3 Conc\",\"product\":\"$2\"}"; fi
  echo "select public.seed_catalog('[{\"vendor\":{\"slug\":\"c3conc\",\"name\":\"C3 Conc\",\"profile\":\"generic\",\"status\":\"pilot\",\"own_filers\":[]},\"products\":[{\"slug\":\"c3conc-p1\",\"name\":\"$1\",\"kind\":null,\"reviewed\":false,\"platforms\":[],\"aliases\":[{\"source\":\"cna\",\"vendor\":\"C3 Conc\",\"product\":\"c3conc-p1x\"}$extra]}]}]'::jsonb)"
}
VID_SQL="select id from public.vendors where slug = 'c3conc'"
pending() { psql_ -c "select count(*) from public.jobs where dedup_key = 'vendor:c3conc' and status = 'pending'"; }
queued() { psql_ -c "select count(*) from ops.alias_publish_queue where vendor_id = ($VID_SQL)"; }
reset_marks() {
  psql_ -c "delete from ops.alias_publish_queue where vendor_id = ($VID_SQL); delete from public.jobs where dedup_key = 'vendor:c3conc'" >/dev/null
}
# Holds a lock for 4 s in a background session: $1 = the locking statement.
hold() { psql_ -c "begin; $1; select pg_sleep(4); commit" >/dev/null & HOLDER=$!; sleep 1; }

# ------------------------------------------------------------------ setup
out=$(psql_ -c "$(seed_sql 'C3 P1')")
VID=$(psql_ -c "$VID_SQL")
if [ -z "$VID" ]; then echo "not ok - setup: the seed did not create the vendor: $out"; exit 1; fi
psql_ -c "insert into public.cve_records (cve_id, in_scope, raw, raw_sha256) values ('$CVE', 'since_2024', '{}', repeat('a', 64))" >/dev/null
psql_ -c "insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
          values ('$CVE', 'cna', 'C3 Conc', 'c3conc-p1z', $VID, '[]', '3', repeat('b', 64))" >/dev/null
reset_marks

# ------------------------- S1: seed under a lock on the pending publish job
psql_ -c "insert into public.jobs (kind, payload, dedup_key) values ('publish_vendor', '{\"vendor\":\"c3conc\"}', 'vendor:c3conc')" >/dev/null
hold "select 1 from public.jobs where dedup_key = 'vendor:c3conc' and status = 'pending' for update"
t0=$(now_ms)
out=$(psql_ -c "$(seed_sql 'C3 P1 s1')")
ms=$(($(now_ms) - t0))
wait "$HOLDER"
if [ "$ms" -lt 2500 ] && ! echo "$out" | grep -qE "ERROR|deadlock"; then pass "S1 the seed commits without waiting on a locked pending job (${ms} ms)"; else fail "S1 seed under a job lock: ${ms} ms, $out"; fi
echo "$out" | grep -q '"vendors_queued"' && pass "S1 the result carries vendors_queued" || fail "S1 no vendors_queued in the result: $out"
n=$(queued)
[ "$n" -ge 1 ] && pass "S1 the vendor is marked on the queue ($n)" || fail "S1 the vendor was not marked: $n"
psql_ -c "select ops.alias_reconcile()" >/dev/null
n=$(pending)
[ "$n" = "1" ] && pass "S1 the sweep leaves exactly one pending job" || fail "S1 pending jobs after the sweep: $n"

# ------------------------- S2: seed under a lock on the vendor's entry row
# The seed adds the alias c3conc-p1z, which the held entry's product_raw names,
# so the alias trigger (ops.alias_resolve_key) must reach the locked entry.
reset_marks
ENTRY_PID="select coalesce(product_id::text, 'null') from public.affected_entries where cve_id = '$CVE'"
n=$(psql_ -c "$ENTRY_PID")
[ "$n" = "null" ] && pass "S2 setup: the entry has no product yet" || fail "S2 setup: entry product_id is $n"
hold "select 1 from public.affected_entries where cve_id = '$CVE' for update"
t0=$(now_ms)
out=$(psql_ -c "$(seed_sql 'C3 P1 s2' 'c3conc-p1z')")
ms=$(($(now_ms) - t0))
n=$(psql_ -c "$ENTRY_PID")
wait "$HOLDER"
if [ "$ms" -lt 2500 ] && ! echo "$out" | grep -qE "ERROR|deadlock"; then pass "S2 the seed commits without waiting on a locked entry (${ms} ms)"; else fail "S2 seed under an entry lock: ${ms} ms, $out"; fi
[ "$n" = "null" ] && pass "S2 the seed skipped the locked entry (the alias path ran against the lock)" || fail "S2 entry product_id while held: $n"
psql_ -c "select ops.alias_reconcile()" >/dev/null
n=$(pending)
[ "$n" = "1" ] && pass "S2 the vendor still gets its job" || fail "S2 pending jobs after the sweep: $n"
n=$(psql_ -c "select (e.product_id = p.id)::text from public.affected_entries e, public.products p where e.cve_id = '$CVE' and p.slug = 'c3conc-p1'")
[ "$n" = "true" ] && pass "S2 after the holder commits, the sweep maps the entry to c3conc-p1" || fail "S2 entry not mapped after the sweep: $n"

# ------------------- S3: seed under a sweep that holds the queue and the job
# The sweep's transaction holds the pending job's row (an insert for the same
# dedup key) while it runs; the seed must still commit and mark.
reset_marks
hold "insert into public.jobs (kind, payload, dedup_key) values ('publish_vendor', '{\"vendor\":\"c3conc\"}', 'vendor:c3conc')"
t0=$(now_ms)
out=$(psql_ -c "$(seed_sql 'C3 P1 s3')")
ms=$(($(now_ms) - t0))
wait "$HOLDER"
if [ "$ms" -lt 2500 ] && ! echo "$out" | grep -qE "ERROR|deadlock"; then pass "S3 the seed commits while another transaction is inserting the job (${ms} ms)"; else fail "S3 seed under an uncommitted job insert: ${ms} ms, $out"; fi
psql_ -c "select ops.alias_reconcile()" >/dev/null
n=$(pending)
[ "$n" = "1" ] && pass "S3 one pending job after the sweep" || fail "S3 pending jobs after the sweep: $n"

# ------------------- S4: seeds and sweeps at the same time, no deadlock, no lost mark
reset_marks
sweeps="do \$\$ declare i int; begin for i in 1..30 loop
  begin perform ops.alias_reconcile(); exception when others then raise notice 'ERR %', sqlstate; end;
  perform pg_sleep(0.02);
end loop; end \$\$"
psql_ -c "$sweeps" >"${TMPDIR:-.}/cs-a.out" & A=$!
for i in $(seq 1 15); do
  psql_ -c "$(seed_sql "C3 P1 s4-$i")" >>"${TMPDIR:-.}/cs-b.out"
done
wait "$A"
bad=$(cat "${TMPDIR:-.}/cs-a.out" "${TMPDIR:-.}/cs-b.out" 2>/dev/null | grep -E "ERR |ERROR|deadlock|40P01" | sort | uniq -c)
if [ -n "$bad" ]; then fail "S4 an error ended a seed or a sweep: $bad"; else pass "S4 no error or deadlock across 15 seeds and 30 sweeps"; fi
n=$(grep -cE '"vendors_queued": ?\["c3conc"\]' "${TMPDIR:-.}/cs-b.out")
[ "$n" = "15" ] && pass "S4 every one of the 15 seeds marked the vendor" || fail "S4 seeds that marked the vendor: $n of 15"
rm -f "${TMPDIR:-.}"/cs-a.out "${TMPDIR:-.}"/cs-b.out
# No reset: the marks left by the race itself must turn into one job.
psql_ -c "select ops.alias_reconcile()" >/dev/null
n=$(pending)
[ "$n" = "1" ] && pass "S4 the marks from the race reach one pending job (no lost mark)" || fail "S4 pending jobs after the race and a sweep: $n"
n=$(queued)
[ "$n" = "0" ] && pass "S4 and the queue is empty for the vendor" || fail "S4 queue rows left for the vendor: $n"

# ------------- S5 (0026): the sweep's drift check under a held attribution lock
# A drifted entry: an override row lists c3conc-p1 for the CVE, and the CNA entry on
# c3conc-p1 (mapped by S2) is at an integer normalizer version without the
# u2-16:override rule. Session A holds the shared attribution lock (24001); the
# sweep's exclusive take of it times out (100 ms) and is undone, so the sweep must
# still succeed, leave the entry alone and queue nothing. Once A ends, the next
# sweep marks the entry and queues its renormalize_cve.
reset_marks
psql_ -c "set session_replication_role = replica;
          insert into public.unverified_overrides (cve_id, vendor_id, product_ids, reason, evidence, reviewed)
          select '$CVE', $VID, array[p.id], 'c3conc test', 'c3conc test', '2026-12-16' from public.products p where p.slug = 'c3conc-p1'" >/dev/null
psql_ -c "update public.affected_entries set normalizer_version = '3', rules = '[]', product_raw = 'c3conc-p1x', product_id = (select id from public.products where slug = 'c3conc-p1') where cve_id = '$CVE'" >/dev/null
ENTRY_NV="select normalizer_version from public.affected_entries where cve_id = '$CVE'"
RENORM="select count(*) from public.jobs where dedup_key = 'renormalize_cve:$CVE' and status = 'pending'"
OKAT="select last_ok_at::text from ops.alias_reconcile_state where id = 1"
ok0=$(psql_ -c "$OKAT")
hold "select pg_advisory_xact_lock_shared(24001)"
t0=$(now_ms)
out=$(psql_ -c "select ops.alias_reconcile()")
ms=$(($(now_ms) - t0))
nv=$(psql_ -c "$ENTRY_NV")
nr=$(psql_ -c "$RENORM")
ok1=$(psql_ -c "$OKAT")
wait "$HOLDER"
if [ "$ms" -lt 2500 ] && ! echo "$out" | grep -qE "ERROR|deadlock"; then pass "S5 the sweep returns without waiting on the held attribution lock (${ms} ms)"; else fail "S5 sweep under the attribution lock: ${ms} ms, $out"; fi
[ -n "$ok1" ] && [ "$ok1" != "$ok0" ] && pass "S5 the sweep recorded a success" || fail "S5 last_ok_at did not move: '$ok0' -> '$ok1'"
[ "$nv" = "3" ] && pass "S5 the drifted entry is left unmarked while the lock is held" || fail "S5 entry normalizer_version while held: $nv"
[ "$nr" = "0" ] && pass "S5 no renormalize_cve is queued while the lock is held" || fail "S5 renormalize_cve jobs while held: $nr"
psql_ -c "select ops.alias_reconcile()" >/dev/null
nv=$(psql_ -c "$ENTRY_NV")
nr=$(psql_ -c "$RENORM")
[ "$nv" = "unverified_override" ] && pass "S5 the next sweep marks the entry unverified_override" || fail "S5 entry normalizer_version after the next sweep: $nv"
[ "$nr" = "1" ] && pass "S5 and queues its renormalize_cve" || fail "S5 renormalize_cve jobs after the next sweep: $nr"

echo "failures: $FAILS"
[ "$FAILS" = 0 ]
