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
  psql_ -c "delete from public.jobs where dedup_key = 'vendor:c3conc'" >/dev/null
  psql_ -c "delete from public.affected_entries where cve_id = '$CVE'" >/dev/null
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

# The one-vendor catalog; $1 = the product name (a change of it is a real write).
seed_sql() {
  echo "select public.seed_catalog('[{\"vendor\":{\"slug\":\"c3conc\",\"name\":\"C3 Conc\",\"profile\":\"generic\",\"status\":\"pilot\",\"own_filers\":[]},\"products\":[{\"slug\":\"c3conc-p1\",\"name\":\"$1\",\"kind\":null,\"reviewed\":false,\"platforms\":[],\"aliases\":[{\"source\":\"cna\",\"vendor\":\"C3 Conc\",\"product\":\"c3conc-p1x\"}]}]}]'::jsonb)"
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
          values ('$CVE', 'cna', 'C3 Conc', 'unrelated-product', $VID, '[]', '3', repeat('b', 64))" >/dev/null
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
reset_marks
hold "select 1 from public.affected_entries where cve_id = '$CVE' for update"
t0=$(now_ms)
out=$(psql_ -c "$(seed_sql 'C3 P1 s2')")
ms=$(($(now_ms) - t0))
wait "$HOLDER"
if [ "$ms" -lt 2500 ] && ! echo "$out" | grep -qE "ERROR|deadlock"; then pass "S2 the seed commits without waiting on a locked entry (${ms} ms)"; else fail "S2 seed under an entry lock: ${ms} ms, $out"; fi
psql_ -c "select ops.alias_reconcile()" >/dev/null
n=$(pending)
[ "$n" = "1" ] && pass "S2 the vendor still gets its job" || fail "S2 pending jobs after the sweep: $n"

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
rm -f "${TMPDIR:-.}"/cs-a.out "${TMPDIR:-.}"/cs-b.out
# One last change after both have finished: its mark must turn into a job.
reset_marks
psql_ -c "$(seed_sql 'C3 P1 final')" >/dev/null
psql_ -c "select ops.alias_reconcile()" >/dev/null
n=$(pending)
[ "$n" = "1" ] && pass "S4 the last change reaches a pending job (no lost mark)" || fail "S4 pending jobs after the last seed and sweep: $n"

echo "failures: $FAILS"
[ "$FAILS" = 0 ]
