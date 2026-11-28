#!/usr/bin/env bash
# U0.6 hosted access check, run by .github/workflows/anon-check.yml (D-42, D-58).
# Also runs against the local stack (SUPABASE_URL = `supabase status` API_URL).
#
#   anon-check.sh anon           SUPABASE_URL, SUPABASE_ANON_KEY
#   anon-check.sh service-role   SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, SELFTEST_DEDUP_KEY
#   anon-check.sh cleanup        SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY
#
# Keys go to curl through its config on stdin (printf is a shell builtin), so
# they never appear in argv, in output or in a file. Each check fails the run
# on any status it does not expect. Needs bash, curl and jq.
set -euo pipefail

# The 11 tables and 2 functions from 0001_init.sql. A new table or function must
# be added here; the pgTAP test (access.sql) covers new objects without edits,
# and the OpenAPI check below fails if anon can see any table at all.
TABLES=(vendors products product_aliases cve_records cve_signals affected_entries
        jobs ingest_state ingest_runs ingest_issues publish_log)
FUNCTIONS=(claim_jobs set_updated_at)

: "${SUPABASE_URL:?SUPABASE_URL is not set}"
URL=${SUPABASE_URL%/}
FAILS=0
STATUS=
BODY=

# api METHOD PATH [JSON] [EXTRA_HEADER]: sets STATUS and BODY.
api() {
  local args=(-sS -K - -X "$1" -w $'\n%{http_code}')
  [ -n "${3-}" ] && args+=(-H 'Content-Type: application/json' --data "$3")
  [ -n "${4-}" ] && args+=(-H "$4")
  # A legacy JWT key also goes in Authorization, or the gateway treats the
  # request as anon. A new sb_ key goes in apikey only.
  local cfg resp
  cfg=$(printf 'header = "apikey: %s"' "$KEY")
  case $KEY in
    sb_*) ;;
    *) cfg+=$(printf '\nheader = "Authorization: Bearer %s"' "$KEY") ;;
  esac
  resp=$(printf '%s\n' "$cfg" | curl "${args[@]}" "$URL$2") || {
    STATUS=000
    BODY='(curl failed)'
    return 0
  }
  STATUS=${resp##*$'\n'}
  BODY=${resp%$'\n'*}
}

pass() { echo "ok    $1"; }
fail() {
  echo "FAIL  $1: HTTP $STATUS ${BODY:0:300}"
  FAILS=$((FAILS + 1))
}
# expect NAME ALLOWED_STATUS...: passes if STATUS is one of them.
expect() {
  local name=$1 s
  shift
  for s in "$@"; do
    if [ "$STATUS" = "$s" ]; then
      pass "$name ($STATUS)"
      return 0
    fi
  done
  fail "$name (wanted $*)"
}

run_anon() {
  : "${SUPABASE_ANON_KEY:?SUPABASE_ANON_KEY is not set}"
  KEY=$SUPABASE_ANON_KEY

  # Denied means 401/403 (42501 permission denied) or 404 (not in the API at
  # all). An empty 200 is not accepted for tables: anon has no grant to read.
  local t f
  for t in "${TABLES[@]}"; do
    api GET "/rest/v1/$t?select=*&limit=1"
    expect "anon select $t" 401 403 404
    api POST "/rest/v1/$t" '{}' 'Prefer: return=minimal'
    expect "anon insert $t" 401 403 404
    # The filter matches no row, so even a wrong grant changes nothing. The
    # update sets a plain text column (an identity column gives 400 428C9).
    local pk=id col
    case $t in
      cve_records | cve_signals) pk=cve_id ;;
      ingest_state) pk=source ;;
    esac
    case $t in
      vendors | products) col=name ;;
      product_aliases) col=product_string ;;
      cve_records) col=title ;;
      cve_signals) col=ssvc_exploitation ;;
      affected_entries) col=vendor_raw ;;
      jobs) col=last_error ;;
      ingest_state) col=cursor ;;
      ingest_runs) col=error ;;
      ingest_issues) col=raw_value ;;
      publish_log) col=cve_id ;;
      *) col=$pk ;;
    esac
    api PATCH "/rest/v1/$t?$pk=eq.-1" "{\"$col\":\"anon-check\"}" 'Prefer: return=minimal'
    expect "anon update $t" 401 403 404
    api DELETE "/rest/v1/$t?$pk=eq.-1" '' 'Prefer: return=minimal'
    expect "anon delete $t" 401 403 404
  done
  for f in "${FUNCTIONS[@]}"; do
    api POST "/rest/v1/rpc/$f" '{"p_batch":1,"p_lease":"1 minute"}'
    expect "anon rpc $f" 401 403 404
  done

  # OpenAPI root: denied, or lists no table, view or function.
  api GET /rest/v1/
  case $STATUS in
    401 | 403 | 404) pass "anon OpenAPI root denied ($STATUS)" ;;
    200)
      if jq -e '((.paths // {}) | keys == ["/"]) and (((.definitions // {}) | length) == 0)' <<<"$BODY" >/dev/null 2>&1; then
        pass "anon OpenAPI root lists nothing"
      else
        fail "anon OpenAPI root lists objects"
      fi
      ;;
    *) fail "anon OpenAPI root (unexpected status)" ;;
  esac

  # net and cron are not exposed schemas (D-58): PostgREST refuses the profile.
  local s
  for s in net cron; do
    api GET /rest/v1/ '' "Accept-Profile: $s"
    if [ "$STATUS" = 406 ] && jq -e '.code == "PGRST106"' <<<"$BODY" >/dev/null 2>&1; then
      pass "schema $s is not exposed (406 PGRST106)"
    else
      fail "schema $s is not exposed (wanted 406 PGRST106)"
    fi
  done

  # GraphQL: denied, or an error, or a schema with no collection of ours.
  api POST /graphql/v1 '{"query":"{ __schema { queryType { fields { name } } } }"}'
  case $STATUS in
    401 | 403 | 404) pass "anon graphql denied ($STATUS)" ;;
    200)
      if jq -e '[.data.__schema.queryType.fields[]?.name | select(endswith("Collection"))] | length == 0' <<<"$BODY" >/dev/null 2>&1; then
        pass "anon graphql shows no collections"
      else
        fail "anon graphql shows collections"
      fi
      ;;
    *) fail "anon graphql (unexpected status)" ;;
  esac
  api POST /graphql/v1 '{"query":"{ vendorsCollection(first: 1) { edges { node { id } } } }"}'
  case $STATUS in
    401 | 403 | 404) pass "anon graphql vendorsCollection denied ($STATUS)" ;;
    200)
      if jq -e '(.data.vendorsCollection // null) == null and ((.errors // []) | length) > 0' <<<"$BODY" >/dev/null 2>&1; then
        pass "anon graphql vendorsCollection is an error"
      else
        fail "anon graphql vendorsCollection returned data"
      fi
      ;;
    *) fail "anon graphql vendorsCollection (unexpected status)" ;;
  esac

  # Signup is off (K-AUTH, D-58). The address is reserved and never delivered.
  api POST /auth/v1/signup '{"email":"anon-check@example.invalid","password":"anon-check-not-a-password-1"}'
  if jq -e '.error_code == "signup_disabled"' <<<"$BODY" >/dev/null 2>&1; then
    pass "signup returns signup_disabled ($STATUS)"
  else
    fail "signup (wanted error_code signup_disabled)"
  fi
}

# claim_jobs cannot filter by kind, so this refuses to call it while any other
# pending or running job exists: it must never claim (or fail) a real job.
run_service_role() {
  : "${SUPABASE_SERVICE_ROLE_KEY:?SUPABASE_SERVICE_ROLE_KEY is not set}"
  : "${SELFTEST_DEDUP_KEY:?SELFTEST_DEDUP_KEY is not set}"
  KEY=$SUPABASE_SERVICE_ROLE_KEY
  local open='/rest/v1/jobs?select=id,kind,status&status=in.(pending,running)'

  api GET "$open&limit=1"
  if [ "$STATUS" != 200 ] || ! jq -e 'length == 0' <<<"$BODY" >/dev/null 2>&1; then
    fail "no pending or running job before the self-test (claim_jobs cannot skip real jobs)"
    return 0
  fi
  pass "no pending or running job before the self-test"

  local row id
  row=$(jq -cn --arg k "$SELFTEST_DEDUP_KEY" '{kind: "selftest", payload: {source: "anon-check"}, dedup_key: $k}')
  api POST /rest/v1/jobs "$row" 'Prefer: return=representation'
  if [ "$STATUS" != 201 ] || ! id=$(jq -er '.[0].id' <<<"$BODY" 2>/dev/null); then
    fail "insert selftest job"
    return 0
  fi
  pass "insert selftest job $id"

  api GET "$open&id=neq.$id&limit=1"
  if [ "$STATUS" != 200 ] || ! jq -e 'length == 0' <<<"$BODY" >/dev/null 2>&1; then
    fail "no other pending or running job appeared before the claim"
    return 0
  fi

  api POST /rest/v1/rpc/claim_jobs '{"p_batch":1,"p_lease":"1 minute"}'
  if [ "$STATUS" = 200 ] && jq -e --argjson id "$id" --arg k "$SELFTEST_DEDUP_KEY" \
    'length == 1 and .[0].id == $id and .[0].kind == "selftest" and .[0].dedup_key == $k and .[0].status == "running"' \
    <<<"$BODY" >/dev/null 2>&1; then
    pass "service_role claim_jobs returns its own selftest row"
  else
    fail "service_role claim_jobs returns its own selftest row"
  fi
}

# Deletes every selftest row (only this check creates them). Run always.
run_cleanup() {
  : "${SUPABASE_SERVICE_ROLE_KEY:?SUPABASE_SERVICE_ROLE_KEY is not set}"
  KEY=$SUPABASE_SERVICE_ROLE_KEY
  api DELETE '/rest/v1/jobs?kind=eq.selftest' '' 'Prefer: return=minimal'
  expect "delete selftest jobs" 204
}

case "${1-}" in
  anon) run_anon ;;
  service-role) run_service_role ;;
  cleanup) run_cleanup ;;
  *)
    echo "usage: anon-check.sh anon|service-role|cleanup" >&2
    exit 2
    ;;
esac

echo "anon-check $1: $FAILS failed"
[ "$FAILS" -eq 0 ]
