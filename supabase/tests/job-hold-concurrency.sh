#!/usr/bin/env bash
# U2.12 E13: two-session lock behaviour for claim_jobs(p_kinds), queue_renormalize
# and renormalize_cve_apply (migration 0012). pgTAP runs in one transaction, so a
# second session cannot be opened there; this script opens real sessions with psql
# inside the local database container. Written before the code (CI plan 4a).
#
# Needs the local stack (`npx supabase start ...`). Not for the hosted project.
# Usage: bash supabase/tests/job-hold-concurrency.sh
#   DB_CONTAINER   default supabase_db_edgewatchlist
# Every row it commits uses CVE-2099-9xxx and dedup keys starting jh-conc-; a trap
# deletes them on exit. Exit 0 if every check passed, 1 otherwise.
set -u
DB_CONTAINER=${DB_CONTAINER:-supabase_db_edgewatchlist}
FAILS=0
CVE=CVE-2099-9001

psql_() { docker exec -i "$DB_CONTAINER" psql -X -q -A -t -U postgres -d postgres -v ON_ERROR_STOP=0 "$@" 2>&1; }
pass() { echo "ok - $1"; }
fail() { echo "not ok - $1"; FAILS=$((FAILS + 1)); }
now_ms() { echo $(($(date +%s%N) / 1000000)); }

JHDIR=$(mktemp -d) || exit 1  # scratch outputs; emptied and removed by the EXIT trap only

cleanup() {
  psql_ -c "delete from public.jobs where dedup_key like 'jh-conc-%' or dedup_key like 'renormalize_cve:CVE-2099-9%' or dedup_key like 'vendor:jh-conc%' or dedup_key = 'vendor:jhconc'" >/dev/null
  psql_ -c "delete from public.cve_records where cve_id like 'CVE-2099-9%'" >/dev/null
  psql_ -c "delete from public.vendors where slug = 'jhconc'" >/dev/null
}
trap 'cleanup; rm -f "$JHDIR"/jh-*.out; rmdir "$JHDIR" 2>/dev/null' EXIT
cleanup

# ------------------------------------------------------------------ setup
psql_ -c "insert into public.vendors (slug, name) values ('jhconc', 'JH Conc')" >/dev/null
psql_ -c "insert into public.cve_records (cve_id, in_scope, raw, raw_sha256) values ('$CVE', 'since_2024', '{}', repeat('a', 64))" >/dev/null
psql_ -c "insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, rules, normalizer_version, entry_sha256)
          values ('$CVE', 'cna', 'JH Conc', 'P', '[]', '1', repeat('b', 64))" >/dev/null
# A held job at the head of the queue and a handled job behind it.
psql_ -c "insert into public.jobs (kind, payload, dedup_key, run_after) values
  ('publish_vendor', '{}', 'jh-conc-held', '-infinity'),
  ('renormalize_cve', '{\"cve_id\": \"CVE-2099-9002\", \"normalizer_version\": \"3\"}', 'jh-conc-ren', now() - interval '1 day')" >/dev/null
# The job renormalize_cve_apply will run for: queue it, claim it by id (running, attempts 1).
psql_ -c "insert into public.jobs (kind, payload, dedup_key, status, attempts, locked_until)
          values ('renormalize_cve', '{\"cve_id\": \"$CVE\", \"normalizer_version\": \"3\"}', 'renormalize_cve:$CVE', 'running', 1, now() + interval '5 minutes')" >/dev/null
JOB=$(psql_ -c "select id from public.jobs where dedup_key = 'renormalize_cve:$CVE'")

APPLY="do \$\$ begin
  perform public.renormalize_cve_apply($JOB, 1, '$CVE', '3', repeat('a', 64),
    '[{\"container\":\"cna\",\"vendor_raw\":\"JH Conc\",\"product_raw\":\"P\",\"vendor_id\":null,\"product_id\":null,\"default_status\":\"unaffected\",\"platforms\":[],\"rules\":[],\"has_unparsed\":false,\"exact_only\":true,\"normalizer_version\":\"3\",\"entry_sha256\":\"$(printf 'c%.0s' {1..64})\"}]'::jsonb, '[]'::jsonb);
  raise notice 'RESULT ok';
exception when others then
  raise notice 'RESULT %', sqlstate;
end \$\$"

# Holds a lock for 4 s in a background session: \$1 = the locking statement.
hold() { psql_ -c "begin; $1; select pg_sleep(4); commit" >/dev/null & HOLDER=$!; sleep 1; }

# ---------------------------------------------- S1: apply under an entry lock
hold "select 1 from public.affected_entries where cve_id = '$CVE' for update"
t0=$(now_ms)
out=$(psql_ -c "$APPLY")
ms=$(($(now_ms) - t0))
wait "$HOLDER"
if [ "$ms" -lt 3000 ]; then pass "S1 apply does not wait out a 4 s entry lock (${ms} ms)"; else fail "S1 apply waited ${ms} ms on a locked entry (lock_timeout missing)"; fi
case $out in
  *"RESULT 55P03"* | *"RESULT ok"*) pass "S1 apply under a lock fails with lock_not_available (retried later by the job) or skips it, never deadlock: $(echo "$out" | grep RESULT)" ;;
  *) fail "S1 apply under a lock: unexpected result: $out" ;;
esac
v=$(psql_ -c "select string_agg(normalizer_version, ',') from public.affected_entries where cve_id = '$CVE'")
if [[ $out == *"RESULT 55P03"* ]]; then
  [ "$v" = "1" ] && pass "S1 the refused apply changed no entry" || fail "S1 the refused apply changed entries: $v"
fi

# ---------------------------------- S2: queue_renormalize under a record lock
# Review r2 C4: ingest holds the record row while it rewrites it (its upsert
# takes FOR UPDATE). queue_renormalize must skip that CVE without waiting, and
# queue it once the lock is gone. JOB is set done for this step, so no open
# job blocks the queue, and put back afterwards for the steps below.
psql_ -c "update public.affected_entries set normalizer_version = '1' where cve_id = '$CVE';
          update public.jobs set status = 'done', locked_until = null where id = $JOB" >/dev/null
queued() { psql_ -c "select count(*) from public.jobs where dedup_key = 'renormalize_cve:$CVE' and status = 'pending'"; }
hold "select 1 from public.cve_records where cve_id = '$CVE' for update"
t0=$(now_ms)
out=$(psql_ -c "select public.queue_renormalize('3', 1000)")
ms=$(($(now_ms) - t0))
n=$(queued)
wait "$HOLDER"
if [ "$ms" -lt 3000 ] && [[ $out =~ ^[0-9]+$ ]]; then pass "S2 queue_renormalize returns without waiting on a locked record (${ms} ms, queued $out)"; else fail "S2 queue_renormalize under a record lock: ${ms} ms, output: $out"; fi
[ "$n" = "0" ] && pass "S2 the locked record was skipped, not queued" || fail "S2 the locked record was queued while held: $n"
out=$(psql_ -c "select public.queue_renormalize('3', 1000)")
n=$(queued)
[ "$n" = "1" ] && pass "S2 the record is queued once the lock is gone" || fail "S2 after the lock: pending $n, output: $out"
psql_ -c "delete from public.jobs where dedup_key = 'renormalize_cve:$CVE' and status = 'pending';
          update public.jobs set status = 'running', attempts = 1, locked_until = now() + interval '5 minutes' where id = $JOB" >/dev/null

# ------------------------------------- S3: claim_jobs skips a locked held job
psql_ -c "update public.jobs set status = 'pending', attempts = 0, locked_until = null where dedup_key in ('jh-conc-ren', 'jh-conc-held')" >/dev/null
hold "select 1 from public.jobs where dedup_key = 'jh-conc-ren' for update"
t0=$(now_ms)
out=$(psql_ -c "select count(*) from public.claim_jobs(5, interval '1 minute', array['renormalize_cve']) where dedup_key = 'jh-conc-ren'")
ms=$(($(now_ms) - t0))
wait "$HOLDER"
if [ "$ms" -lt 3000 ] && [ "$out" = "0" ]; then pass "S3 claim_jobs skips a job locked by another session without waiting (${ms} ms)"; else fail "S3 claim_jobs: ${ms} ms, claimed: $out"; fi
held=$(psql_ -c "select status || ',' || attempts from public.jobs where dedup_key = 'jh-conc-held'")
[ "$held" = "pending,0" ] && pass "S3 the held job is still pending with 0 attempts" || fail "S3 the held job changed: $held"

# ----------------------- S4: concurrent apply, queue and claim never deadlock
psql_ -c "update public.affected_entries set normalizer_version = '1' where cve_id = '$CVE'" >/dev/null
loop="do \$\$ declare i int; begin for i in 1..40 loop
  begin perform public.queue_renormalize('3', 50); exception when others then raise notice 'ERR %', sqlstate; end;
  begin perform count(*) from public.claim_jobs(3, interval '1 minute', array['renormalize_cve']); exception when others then raise notice 'ERR %', sqlstate; end;
  begin perform public.fail_job(j.id, j.attempts, 'conc', interval '0 seconds') from public.jobs j where j.kind = 'renormalize_cve' and j.status = 'running' and j.dedup_key like 'jh-conc-%'; exception when others then raise notice 'ERR %', sqlstate; end;
end loop; end \$\$"
psql_ -c "$loop" >"$JHDIR/jh-a.out" & A=$!
psql_ -c "$loop" >"$JHDIR/jh-b.out" & B=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
  # Back to a stale version each time, so every apply is a real rewrite (E10
  # does nothing for entries already at the version).
  psql_ -c "update public.affected_entries set normalizer_version = '1' where cve_id = '$CVE'" >/dev/null
  psql_ -c "$APPLY" >>"$JHDIR/jh-c.out"
done
wait "$A" "$B"
bad=$(cat "$JHDIR/jh-a.out" "$JHDIR/jh-b.out" "$JHDIR/jh-c.out" 2>/dev/null |
  grep -E "ERR |RESULT |deadlock|ERROR" | grep -vE "ERR 55P03|RESULT (ok|55P03)" | sort | uniq -c)
if [ ! -f "$JHDIR/jh-a.out" ] || [ ! -f "$JHDIR/jh-b.out" ] || [ ! -f "$JHDIR/jh-c.out" ]; then
  fail "S4 an output file is missing, so nothing was checked"
elif [ -n "$bad" ]; then
  fail "S4 only lock_not_available (55P03) is an acceptable error, got: $bad"
else
  pass "S4 no deadlock across 80 queue, claim and fail rounds and 10 applies"
fi
rm -f "$JHDIR"/jh-a.out "$JHDIR"/jh-b.out "$JHDIR"/jh-c.out

# Apply with entries that name the jhconc vendor, so it queues publish_vendor
# vendor:jhconc as its last step (the step that can wait on another writer).
VID=$(psql_ -c "select id from public.vendors where slug = 'jhconc'")
APPLY_V=${APPLY//\"vendor_id\":null/\"vendor_id\":$VID}
reset_apply() {
  psql_ -c "update public.affected_entries set normalizer_version = '1' where cve_id = '$CVE';
            delete from public.jobs where dedup_key = 'vendor:jhconc';
            update public.jobs set status = 'running', attempts = 1, locked_until = now() + interval '5 minutes' where id = $JOB" >/dev/null
}

# ------------------------- S5: the ingest cycle ends in 55P03, never 40P01
# Review r1. Ingest (A) has queued vendor:jhconc for an earlier record of its
# batch, uncommitted, and then waits FOR UPDATE on this record, which apply (B)
# holds. Apply's publish_vendor insert then waits on A: a cycle. Apply's 100 ms
# lock_timeout must end it as 55P03 and let ingest commit. Without it, B's
# deadlock check (deadlock_timeout 1 s) would kill one side with 40P01. B
# starts its apply 1.7 s after A starts waiting, so A's one deadlock check
# (1 s into its wait) has already run and found no cycle.
reset_apply
psql_ -c "begin; select 1 from public.cve_records where cve_id = '$CVE' for no key update; select pg_sleep(2); $APPLY_V; commit" \
  >"$JHDIR/jh-s5b.out" & B=$!
sleep 0.3
psql_ -c "begin;
  insert into public.jobs (kind, payload, dedup_key) values ('publish_vendor', '{\"vendor\":\"jhconc\"}', 'vendor:jhconc');
  select 1 from public.cve_records where cve_id = '$CVE' for update;
  commit" >"$JHDIR/jh-s5a.out"
wait "$B"
outb=$(cat "$JHDIR/jh-s5b.out")
outa=$(cat "$JHDIR/jh-s5a.out")
case $outb in
  *"RESULT 55P03"*) pass "S5 apply in a cycle with ingest ends with lock_not_available (55P03)" ;;
  *) fail "S5 apply in a cycle with ingest: $(echo "$outb" | grep -E 'RESULT|ERROR|deadlock')" ;;
esac
if echo "$outa$outb" | grep -qE "deadlock|40P01|ERROR"; then fail "S5 a deadlock or error ended a session: $outa / $outb"; else pass "S5 no deadlock, and ingest's transaction committed"; fi
n=$(psql_ -c "select count(*) from public.jobs where dedup_key = 'vendor:jhconc' and status = 'pending'")
v=$(psql_ -c "select string_agg(normalizer_version, ',') from public.affected_entries where cve_id = '$CVE'")
[ "$n" = "1" ] && [ "$v" = "1" ] && pass "S5 ingest's publish job is committed and the refused apply changed no entry" ||
  fail "S5 after the cycle: pending vendor:jhconc $n, entry versions $v"
rm -f "$JHDIR"/jh-s5a.out "$JHDIR"/jh-s5b.out

# -------------- S6: the alias sweep holding the entries and a publish job
# Review r1. ops.alias_reconcile updates entries (product_id) and queues
# publish_vendor in one transaction. Apply must not wait on it.
reset_apply
hold "insert into public.jobs (kind, payload, dedup_key) values ('publish_vendor', '{\"vendor\":\"jhconc\"}', 'vendor:jhconc');
      update public.affected_entries set product_id = null where cve_id = '$CVE'"
t0=$(now_ms)
out=$(psql_ -c "$APPLY_V")
ms=$(($(now_ms) - t0))
wait "$HOLDER"
if [ "$ms" -lt 3000 ] && [[ $out == *"RESULT 55P03"* ]]; then
  pass "S6 apply under the alias sweep's locks fails fast with 55P03 (${ms} ms)"
else
  fail "S6 apply under the alias sweep's locks: ${ms} ms, $(echo "$out" | grep -E 'RESULT|ERROR')"
fi
v=$(psql_ -c "select string_agg(normalizer_version, ',') from public.affected_entries where cve_id = '$CVE'")
[ "$v" = "1" ] && pass "S6 the refused apply changed no entry" || fail "S6 the refused apply changed entries: $v"

echo "failures: $FAILS"
[ "$FAILS" = 0 ]
