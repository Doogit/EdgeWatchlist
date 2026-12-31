#!/usr/bin/env bash
# U0.6 access check, run by .github/workflows/anon-check.yml (D-42, D-58) and
# (anon-api mode only) by .github/workflows/ops-check.yml (U7.3e):
# against the hosted project on manual dispatch / schedule, and against the local
# stack on pull requests that touch supabase/.
#
#   anon-check.sh anon           SUPABASE_URL, SUPABASE_ANON_KEY (includes Storage write probes and signup POST)
#   anon-check.sh anon-api       SUPABASE_URL, SUPABASE_ANON_KEY (scheduled: REST, RPC, GraphQL, read-only auth settings)
#   anon-check.sh service-role   SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, SELFTEST_DEDUP_KEY
#   anon-check.sh storage        SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, SUPABASE_ANON_KEY, SELFTEST_DEDUP_KEY
#   anon-check.sh cleanup        SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY
#
# Keys go to curl through its config on stdin (printf is a shell builtin), so
# they never appear in argv, in output or in a file. Each check fails the run
# on any status or body it does not expect. Needs bash, curl and jq.
set -euo pipefail

# The 11 tables from 0001_init.sql and ops_status (U1.8). A new table must be added here; the pgTAP
# test (access.sql) covers new objects without edits. The service-role step
# fails if the API lists any table or function not named here: TABLES names the
# allowed tables, and the `want` list in the service-role step names the allowed
# RPCs (the anon OpenAPI root may be denied on hosted, so it cannot be relied on).
TABLES=(vendors products product_aliases cve_records cve_signals affected_entries
        jobs ingest_state ingest_runs ingest_issues publish_log
        ops_status   # U1.8 (0009): the one-row ops snapshot; service_role select only
        kev_attributions   # 0024: the catalog's hand-reviewed KEV attribution rows
        unverified_overrides  # 0026: the catalog's hand-reviewed per-CVE unverified overrides
        multi_product_aliases)  # 0033: reviewed mappings to multiple products

# The self-test job uses a kind the jobs CHECK allows (0001 has no 'selftest'),
# marked by this dedup_key prefix. The worker claims publish_index once U3.7
# releases the publish handlers (worker/publish.ts PUBLISH_RELEASED), but
# never handles a row with this prefix (loop.ts isSelftest), and max_attempts 1
# makes a leftover row fail instead of being claimed again.
SELFTEST_KIND=publish_index
SELFTEST_PREFIX=anon-check-selftest-

# The published-data bucket (U3.2, 0018). The storage step puts one canary
# object under CANARY_DIR (never under v1/, the published layout) and cleanup
# deletes everything there.
BUCKET=published
CANARY_DIR=anon-check
# What Storage says when RLS (no policy) refuses a write.
RLS_MSG="new row violates row-level security policy"

: "${SUPABASE_URL:?SUPABASE_URL is not set}"
URL=${SUPABASE_URL%/}
FAILS=0
STATUS=
BODY=

# api METHOD PATH [JSON] [EXTRA_HEADER]: sets STATUS and BODY.
api() {
  local args=(-sS -K - --connect-timeout 10 --max-time 30 -X "$1" -w $'\n%{http_code}')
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
# denied NAME MESSAGE: passes only on 401/403 with Postgres 42501 and exactly
# MESSAGE. The status alone is not enough: a bad key, an RLS refusal of a
# granted INSERT, or a granted claim_jobs failing on the jobs table inside it
# all give 401 too, with a different body.
denied() {
  if { [ "$STATUS" = 401 ] || [ "$STATUS" = 403 ]; } &&
    jq -e --arg m "$2" '.code == "42501" and .message == $m' <<<"$BODY" >/dev/null 2>&1; then
    pass "$1 ($STATUS 42501)"
  else
    fail "$1 (wanted 401/403 42501 \"$2\")"
  fi
}
# storage_denied NAME: Storage refused a write by RLS (HTTP 400 or 403, body
# statusCode "403" and exactly RLS_MSG). A missing bucket or a bad key says
# something else.
storage_denied() {
  if { [ "$STATUS" = 400 ] || [ "$STATUS" = 403 ]; } &&
    jq -e --arg m "$RLS_MSG" '.statusCode == "403" and .message == $m' <<<"$BODY" >/dev/null 2>&1; then
    pass "$1 ($STATUS, RLS)"
  else
    fail "$1 (wanted 400/403 statusCode 403 \"$RLS_MSG\")"
  fi
}
# storage_hidden NAME: Storage refused, or could not see the bucket or object
# as this role (body statusCode "403" or "404").
storage_hidden() {
  if { [ "$STATUS" = 400 ] || [ "$STATUS" = 403 ] || [ "$STATUS" = 404 ]; } &&
    jq -e '.statusCode == "403" or .statusCode == "404"' <<<"$BODY" >/dev/null 2>&1; then
    pass "$1 ($STATUS, statusCode $(jq -r .statusCode <<<"$BODY"))"
  else
    fail "$1 (wanted a 403 or 404 refusal)"
  fi
}
# storage_bucket_kept NAME: a bucket delete did not happen. Storage counts the
# bucket's objects as superuser before it tries the delete as this role, so a
# bucket with files answers 409 ResourceNotEmpty whoever asks. That answer does
# not show that RLS would refuse. The local run (empty bucket, 404) and
# access.sql (RLS on, no policy on any storage table) show that.
storage_bucket_kept() {
  if [ "$STATUS" = 400 ] || [ "$STATUS" = 409 ]; then
    if jq -e '.statusCode == "409" and .code == "ResourceNotEmpty"' <<<"$BODY" >/dev/null 2>&1; then
      pass "$1 ($STATUS, bucket not empty)"
      return 0
    fi
  fi
  storage_hidden "$1"
}
# public_get PATH: an anonymous GET with no key at all, as the CLI and page fetch.
public_get() {
  local resp
  resp=$(curl -sS --connect-timeout 10 --max-time 30 -w $'\n%{http_code}' "$URL$1") || {
    STATUS=000
    BODY='(curl failed)'
    return 0
  }
  STATUS=${resp##*$'\n'}
  BODY=${resp%$'\n'*}
}

run_anon() {
  local with_writes=${1:-yes}
  : "${SUPABASE_ANON_KEY:?SUPABASE_ANON_KEY is not set}"
  KEY=$SUPABASE_ANON_KEY

  # Positive control: the key must reach Postgres as a role that is refused by
  # privilege, not be rejected by the gateway or PostgREST (Invalid API key,
  # PGRST301). A 200 also proves that (the select check below then fails it).
  api GET "/rest/v1/vendors?select=*&limit=1"
  if [ "$STATUS" != 200 ] && ! jq -e '.code == "42501"' <<<"$BODY" >/dev/null 2>&1; then
    fail "anon key is accepted (wanted a Postgres 42501 refusal, so the key reached the database)"
    return 0
  fi
  pass "anon key is accepted"

  # Each verb on each table must be refused by the table privilege check. An
  # empty 200 is not accepted: anon has no grant to read.
  local t pk col msg
  for t in "${TABLES[@]}"; do
    msg="permission denied for table $t"
    api GET "/rest/v1/$t?select=*&limit=1"
    denied "anon select $t" "$msg"
    # A granted INSERT gives "new row violates row-level security policy".
    api POST "/rest/v1/$t" '{}' 'Prefer: return=minimal'
    denied "anon insert $t" "$msg"
    pk=id
    case $t in
      cve_records | cve_signals | kev_attributions | unverified_overrides) pk=cve_id ;;
      ingest_state) pk=source ;;
    esac
    # The filter matches no row, so even a wrong grant changes nothing. The
    # filter needs SELECT, so an UPDATE or DELETE grant without SELECT gives
    # the same refusal here; it cannot be used through the API either (an
    # unfiltered PATCH is refused by safeupdate, 21000). The OpenAPI root
    # below lists such a grant when anon may read it; access.sql catches it
    # from the catalog and by a real attempt (local stack only).
    # The update sets a plain column (an identity column gives 400 428C9), to
    # a value of its type (ops_status has only timestamps and counts).
    val='"anon-check"'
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
      ops_status) col=failed_jobs val=0 ;;
      kev_attributions) col=basis ;;
      unverified_overrides) col=reason ;;
      multi_product_aliases) col=evidence ;;
    esac
    api PATCH "/rest/v1/$t?$pk=eq.-1" "{\"$col\":$val}" 'Prefer: return=minimal'
    denied "anon update $t" "$msg"
    api DELETE "/rest/v1/$t?$pk=eq.-1" '' 'Prefer: return=minimal'
    denied "anon delete $t" "$msg"
  done
  # A granted EXECUTE (claim_jobs is SECURITY INVOKER) fails on the jobs table
  # inside it instead, so the message must name the function.
  api POST /rest/v1/rpc/claim_jobs '{"p_batch":1,"p_lease":"1 minute","p_kinds":["publish_vendor"]}'
  denied "anon rpc claim_jobs" "permission denied for function claim_jobs"
  # seed_catalog is SECURITY DEFINER since 0013; execute is granted to service_role only.
  api POST /rest/v1/rpc/seed_catalog '{"p_catalog":{}}'
  denied "anon rpc seed_catalog" "permission denied for function seed_catalog"
  # complete_job, fail_job and purge_done_jobs (0006) are SECURITY INVOKER; service_role only.
  # The payloads match the current signatures (p_attempts is the claim token),
  # or PostgREST answers 404 PGRST202 instead of reaching the privilege check.
  api POST /rest/v1/rpc/complete_job '{"p_id":-1,"p_attempts":0}'
  denied "anon rpc complete_job" "permission denied for function complete_job"
  api POST /rest/v1/rpc/fail_job '{"p_id":-1,"p_attempts":0,"p_error":"anon-check","p_retry_in":"1 minute"}'
  denied "anon rpc fail_job" "permission denied for function fail_job"
  api POST /rest/v1/rpc/purge_done_jobs '{"p_older_than":"7 days"}'
  denied "anon rpc purge_done_jobs" "permission denied for function purge_done_jobs"
  # The ingest-cves RPCs (0007, U1.4): service_role only.
  api POST /rest/v1/rpc/ingest_cvelist_start '{}'
  denied "anon rpc ingest_cvelist_start" "permission denied for function ingest_cvelist_start"
  api POST /rest/v1/rpc/ingest_cvelist_apply \
    '{"p_run_id":-1,"p_cursor_from":null,"p_cursor_to":"anon-check","p_records":[],"p_issues":[],"p_changes":[],"p_stats":{},"p_descoped":[]}'
  denied "anon rpc ingest_cvelist_apply" "permission denied for function ingest_cvelist_apply"
  api POST /rest/v1/rpc/ingest_cvelist_fail '{"p_run_id":-1,"p_error":"anon-check","p_stats":{}}'
  denied "anon rpc ingest_cvelist_fail" "permission denied for function ingest_cvelist_fail"
  # The ingest-kev and ingest-epss RPCs (0010, U1.6): service_role only. The
  # payloads match the signatures (names and types), or PostgREST answers 404 PGRST202.
  api POST /rest/v1/rpc/ingest_kev_start '{}'
  denied "anon rpc ingest_kev_start" "permission denied for function ingest_kev_start"
  api POST /rest/v1/rpc/ingest_kev_held '{"p_cve_ids":["CVE-2022-1"]}'
  denied "anon rpc ingest_kev_held" "permission denied for function ingest_kev_held"
  api POST /rest/v1/rpc/ingest_kev_apply \
    '{"p_run_id":-1,"p_cursor_from":null,"p_cursor_to":"anon-check","p_entries":[],"p_pulled":[],"p_issues":[],"p_stats":{},"p_keep":[]}'
  denied "anon rpc ingest_kev_apply" "permission denied for function ingest_kev_apply"
  api POST /rest/v1/rpc/ingest_epss_start '{}'
  denied "anon rpc ingest_epss_start" "permission denied for function ingest_epss_start"
  api POST /rest/v1/rpc/ingest_epss_held_ids '{"p_after":"","p_limit":1}'
  denied "anon rpc ingest_epss_held_ids" "permission denied for function ingest_epss_held_ids"
  api POST /rest/v1/rpc/ingest_epss_apply \
    '{"p_run_id":-1,"p_cursor_from":null,"p_cursor_to":"anon-check","p_scores":[],"p_issues":[],"p_stats":{}}'
  denied "anon rpc ingest_epss_apply" "permission denied for function ingest_epss_apply"
  api POST /rest/v1/rpc/ingest_signals_skip '{"p_source":"kev","p_run_id":-1,"p_stats":{}}'
  denied "anon rpc ingest_signals_skip" "permission denied for function ingest_signals_skip"
  api POST /rest/v1/rpc/ingest_signals_fail '{"p_source":"kev","p_run_id":-1,"p_error":"anon-check","p_stats":{}}'
  denied "anon rpc ingest_signals_fail" "permission denied for function ingest_signals_fail"
  # The renormalize RPCs (0012, U2.12): service_role only.
  api POST /rest/v1/rpc/queue_renormalize '{"p_version":"0","p_limit":1}'
  denied "anon rpc queue_renormalize" "permission denied for function queue_renormalize"
  api POST /rest/v1/rpc/renormalize_cve_apply \
    '{"p_job_id":-1,"p_attempts":0,"p_cve_id":"CVE-2099-1","p_version":"0","p_raw_sha256":"0000000000000000000000000000000000000000000000000000000000000000","p_entries":[],"p_issues":[]}'
  denied "anon rpc renormalize_cve_apply" "permission denied for function renormalize_cve_apply"
  # Its overload with p_kev_rev (0024), which the worker calls.
  api POST /rest/v1/rpc/renormalize_cve_apply \
    '{"p_job_id":-1,"p_attempts":0,"p_cve_id":"CVE-2099-1","p_version":"0","p_raw_sha256":"0000000000000000000000000000000000000000000000000000000000000000","p_entries":[],"p_issues":[],"p_kev_rev":"0"}'
  denied "anon rpc renormalize_cve_apply (p_kev_rev)" "permission denied for function renormalize_cve_apply"
  # The publish RPCs (0019, U3.5; the lock RPCs 0022, U3.7): SECURITY DEFINER, service_role only. Each payload
  # matches the signature, or PostgREST answers 404 PGRST202.
  local rpc
  for rpc in \
    'publish_vendor_source|{"p_vendor":"anon-check"}' \
    'publish_signals_source|{}' \
    'publish_catalog_source|{}' \
    'publish_safe_versions_source|{"p_product":"anon-check"}' \
    'publish_safe_versions_save|{"p_product":"anon-check","p_rows":[]}' \
    'publish_safe_versions_rows|{}' \
    'publish_texts_source|{}' \
    'publish_files|{}' \
    'publish_file_set|{"p_kind":"catalog","p_name":"catalog","p_path":"v1/catalog.0000000000000000.json","p_sha256":"0000000000000000000000000000000000000000000000000000000000000000","p_bytes":0,"p_expected_sha256":null}' \
    'publish_next_seq|{}' \
    'publish_index_record|{"p_seq":-1,"p_at":"2000-01-01T00:00:00Z","p_paths":[]}' \
    'publish_indexes|{"p_since":null}' \
    'publish_ingest_status|{}' \
    'publish_stamp|{"p_log_ids":[],"p_at":"2000-01-01T00:00:00Z"}' \
    'publish_queue|{"p_kind":"publish_index","p_payload":{},"p_dedup_key":"anon-check"}' \
    'publish_lock_try|{"p_holder":"00000000-0000-4000-8000-000000000000","p_ttl_seconds":1}' \
    'publish_lock_release|{"p_holder":"00000000-0000-4000-8000-000000000000"}'; do
    api POST "/rest/v1/rpc/${rpc%%|*}" "${rpc#*|}"
    denied "anon rpc ${rpc%%|*}" "permission denied for function ${rpc%%|*}"
  done
  # catalog_kev (0024): SECURITY INVOKER, service_role only.
  api POST /rest/v1/rpc/catalog_kev '{}'
  denied "anon rpc catalog_kev" "permission denied for function catalog_kev"
  # renormalize_cve_descope (0024): service_role only, like renormalize_cve_apply.
  api POST /rest/v1/rpc/renormalize_cve_descope \
    '{"p_job_id":-1,"p_attempts":0,"p_cve_id":"CVE-2099-1","p_version":"0","p_raw_sha256":"0000000000000000000000000000000000000000000000000000000000000000","p_issues":[],"p_kev_rev":"0"}'
  denied "anon rpc renormalize_cve_descope" "permission denied for function renormalize_cve_descope"
  # ops.refresh_status (U1.8) lives in the internal ops schema: the API must not
  # find it in public (404 PGRST202), so it cannot be called from outside.
  api POST /rest/v1/rpc/refresh_status '{}'
  if [ "$STATUS" = 404 ] && jq -e '.code == "PGRST202"' <<<"$BODY" >/dev/null 2>&1; then
    pass "anon rpc refresh_status is not exposed (404 PGRST202)"
  else
    fail "anon rpc refresh_status is not exposed (wanted 404 PGRST202)"
  fi

  # OpenAPI root: denied, or lists no table, view or function. If it is denied,
  # only TABLES are probed as anon; the service-role step checks that list.
  api GET /rest/v1/
  case $STATUS in
    401 | 403 | 404) pass "anon OpenAPI root denied ($STATUS); new tables are caught only by the service-role list check" ;;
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
  # Probe a table path, not the root: hosted answers GET /rest/v1/ with 401 for
  # any key but service_role before it checks the profile (H4, 2026-12-02).
  local s
  for s in net cron; do
    api GET '/rest/v1/vendors?limit=0' '' "Accept-Profile: $s"
    if [ "$STATUS" = 406 ] && jq -e '.code == "PGRST106"' <<<"$BODY" >/dev/null 2>&1; then
      pass "schema $s is not exposed (406 PGRST106)"
    else
      fail "schema $s is not exposed (wanted 406 PGRST106)"
    fi
  done
  # PostgREST names the effective exposed schemas when it refuses a profile.
  api GET '/rest/v1/vendors?limit=0' '' 'Accept-Profile: anon-check-none'
  if [ "$STATUS" = 406 ] &&
    jq -e '.code == "PGRST106" and .hint == "Only the following schemas are exposed: public, graphql_public"' <<<"$BODY" >/dev/null 2>&1; then
    pass "only public and graphql_public are exposed"
  else
    fail "only public and graphql_public are exposed (wanted 406 PGRST106 with that list)"
  fi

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

  # In anon-api mode (scheduled unattended ops-check.yml), skip the Storage write
  # probes (including bucket empty/delete/update) and check signup read-only via
  # GET /auth/v1/settings instead of POST /auth/v1/signup so access drift cannot
  # destroy the published bucket or create an account with a known password.
  if [ "$with_writes" = "yes" ]; then
    # The published bucket (U3.2, D-50): no storage policy, so every anon write
    # is refused. The names are new ones under CANARY_DIR; writes to an object
    # that exists are tried in the storage step.
    local obj="/storage/v1/object/$BUCKET/$CANARY_DIR/anon.json"
    api POST "$obj" '{"anon":true}'
    storage_denied "anon upload to $BUCKET"
    api POST "$obj" '{"anon":true}' 'x-upsert: true'
    storage_denied "anon upsert to $BUCKET"
    api PUT "$obj" '{"anon":true}'
    storage_denied "anon update (PUT) in $BUCKET"
    api POST "/storage/v1/object/upload/sign/$BUCKET/$CANARY_DIR/anon.json"
    storage_denied "anon signed upload URL for $BUCKET"
    api POST /storage/v1/bucket '{"id":"anon-check","name":"anon-check","public":true}'
    storage_denied "anon create bucket"
    api PUT "/storage/v1/bucket/$BUCKET" '{"public":false}'
    storage_hidden "anon update bucket $BUCKET"
    api POST "/storage/v1/bucket/$BUCKET/empty"
    storage_hidden "anon empty bucket $BUCKET"
    api DELETE "/storage/v1/bucket/$BUCKET"
    storage_bucket_kept "anon delete bucket $BUCKET"

    # Signup is off (K-AUTH, D-58). The address is reserved and never delivered.
    api POST /auth/v1/signup '{"email":"anon-check@example.invalid","password":"anon-check-not-a-password-1"}'
    if jq -e '.error_code == "signup_disabled"' <<<"$BODY" >/dev/null 2>&1; then
      pass "signup returns signup_disabled ($STATUS)"
    else
      fail "signup (wanted error_code signup_disabled)"
    fi
  else
    api GET /auth/v1/settings
    if [ "$STATUS" = 200 ] && jq -e '.disable_signup == true' <<<"$BODY" >/dev/null 2>&1; then
      pass "auth settings disable_signup is true ($STATUS)"
    else
      fail "auth settings (wanted 200 disable_signup true)"
    fi
  fi
}

# The claim below names only SELFTEST_KIND (claim_jobs 0012 requires p_kinds),
# so it can only take (or fail) a job of that kind. It refuses to call it while
# any other pending or running SELFTEST_KIND job exists; jobs of other kinds,
# such as held publish jobs (U2.12), do not block it (review r2 C3).
run_service_role() {
  : "${SUPABASE_SERVICE_ROLE_KEY:?SUPABASE_SERVICE_ROLE_KEY is not set}"
  : "${SELFTEST_DEDUP_KEY:?SELFTEST_DEDUP_KEY is not set}"
  case $SELFTEST_DEDUP_KEY in
    "$SELFTEST_PREFIX"?*) ;;
    *)
      echo "SELFTEST_DEDUP_KEY must start with $SELFTEST_PREFIX" >&2
      exit 2
      ;;
  esac
  KEY=$SUPABASE_SERVICE_ROLE_KEY

  # service_role sees every exposed table and function, so a new one that is
  # not in TABLES (and so not probed as anon) fails here.
  local want
  # Each RPC listed here must also have an anon "denied" probe in run_anon.
  want=$(printf '%s\n' "${TABLES[@]}" | jq -Rn '[inputs | "/" + .] + ["/", "/rpc/claim_jobs", "/rpc/complete_job", "/rpc/fail_job", "/rpc/purge_done_jobs", "/rpc/seed_catalog",
    "/rpc/ingest_cvelist_start", "/rpc/ingest_cvelist_apply", "/rpc/ingest_cvelist_fail",
    "/rpc/ingest_kev_start", "/rpc/ingest_kev_held", "/rpc/ingest_kev_apply",
    "/rpc/ingest_epss_start", "/rpc/ingest_epss_held_ids", "/rpc/ingest_epss_apply",
    "/rpc/ingest_signals_skip", "/rpc/ingest_signals_fail", "/rpc/queue_renormalize", "/rpc/renormalize_cve_apply",
    "/rpc/publish_vendor_source", "/rpc/publish_signals_source", "/rpc/publish_catalog_source",
    "/rpc/publish_safe_versions_source", "/rpc/publish_safe_versions_save", "/rpc/publish_safe_versions_rows",
    "/rpc/publish_texts_source",
    "/rpc/publish_files", "/rpc/publish_file_set", "/rpc/publish_next_seq", "/rpc/publish_index_record",
    "/rpc/publish_indexes", "/rpc/publish_ingest_status", "/rpc/publish_stamp", "/rpc/publish_queue",
    "/rpc/publish_lock_try", "/rpc/publish_lock_release", "/rpc/catalog_kev", "/rpc/renormalize_cve_descope"] | sort')
  api GET /rest/v1/
  if [ "$STATUS" = 200 ] &&
    jq -e --argjson want "$want" '(.paths // {}) | keys == $want' <<<"$BODY" >/dev/null 2>&1; then
    pass "the API lists only TABLES and the known RPCs"
  else
    BODY=$(jq -c '(.paths // {}) | keys' <<<"$BODY" 2>/dev/null || echo "$BODY")
    fail "the API lists only TABLES and the known RPCs"
  fi

  local open="/rest/v1/jobs?select=id,kind,status&status=in.(pending,running)&kind=eq.$SELFTEST_KIND"

  api GET "$open&limit=1"
  if [ "$STATUS" != 200 ] || ! jq -e 'length == 0' <<<"$BODY" >/dev/null 2>&1; then
    fail "no pending or running $SELFTEST_KIND job before the self-test (the claim cannot skip a real one)"
    return 0
  fi
  pass "no pending or running $SELFTEST_KIND job before the self-test"

  # run_after -infinity: claim_jobs orders by run_after, so a real job that
  # appears between the check below and the claim is not taken instead.
  # U1.5 review R5 race: U2.12 closed it while SELFTEST_KIND had no handler, but
  # once U3.7 releases the publish handlers the worker claims publish_index. A
  # worker run that claims this row
  # first leaves it alone (loop.ts isSelftest: never handled, so nothing is
  # published), but the claim below then finds no pending row and this check
  # fails; a real publish_index pending or running before it also fails the
  # check above. Both are false alarms. Outside a publish drain a re-run a few
  # minutes later clears them (a worker run claims publish_index ahead of any
  # safe-versions backlog, claimLast). During the first publish (about 3 hours)
  # every upload queues publish_index, so a row is nearly always open and the
  # check keeps failing: dispatch it after the queue has drained.
  local row id
  row=$(jq -cn --arg kind "$SELFTEST_KIND" --arg k "$SELFTEST_DEDUP_KEY" \
    '{kind: $kind, payload: {selftest: true, source: "anon-check"}, dedup_key: $k, max_attempts: 1, run_after: "-infinity"}')
  api POST /rest/v1/jobs "$row" 'Prefer: return=representation'
  if [ "$STATUS" != 201 ] || ! id=$(jq -er '.[0].id' <<<"$BODY" 2>/dev/null); then
    fail "insert self-test job"
    return 0
  fi
  pass "insert self-test job $id"

  api GET "$open&id=neq.$id&limit=1"
  if [ "$STATUS" != 200 ] || ! jq -e 'length == 0' <<<"$BODY" >/dev/null 2>&1; then
    fail "no other pending or running $SELFTEST_KIND job appeared before the claim"
    return 0
  fi

  api POST /rest/v1/rpc/claim_jobs "$(jq -cn --arg kind "$SELFTEST_KIND" '{p_batch: 1, p_lease: "1 minute", p_kinds: [$kind]}')"
  if [ "$STATUS" = 200 ] && jq -e --argjson id "$id" --arg k "$SELFTEST_DEDUP_KEY" \
    'length == 1 and .[0].id == $id and .[0].dedup_key == $k and .[0].status == "running"' \
    <<<"$BODY" >/dev/null 2>&1; then
    pass "service_role claim_jobs returns its own self-test row"
  else
    fail "service_role claim_jobs returns its own self-test row"
  fi
}

# U3.2: the bucket's settings as service_role, then anon writes to an object
# that exists. service_role uploads a canary under CANARY_DIR; anon tries to
# overwrite, delete, move and copy it; an anonymous GET with no key must still
# return it unchanged (public read works, and nothing anon did changed it).
run_storage() {
  : "${SUPABASE_SERVICE_ROLE_KEY:?SUPABASE_SERVICE_ROLE_KEY is not set}"
  : "${SUPABASE_ANON_KEY:?SUPABASE_ANON_KEY is not set}"
  : "${SELFTEST_DEDUP_KEY:?SELFTEST_DEDUP_KEY is not set}"
  case $SELFTEST_DEDUP_KEY in
    "$SELFTEST_PREFIX"?*) ;;
    *)
      echo "SELFTEST_DEDUP_KEY must start with $SELFTEST_PREFIX" >&2
      exit 2
      ;;
  esac
  local name="$CANARY_DIR/$SELFTEST_DEDUP_KEY.json" canary
  canary=$(jq -cn --arg k "$SELFTEST_DEDUP_KEY" '{canary: $k}')

  KEY=$SUPABASE_SERVICE_ROLE_KEY
  api GET "/storage/v1/bucket/$BUCKET"
  if [ "$STATUS" = 200 ] && jq -e '.public == true and .file_size_limit == 10485760 and .allowed_mime_types == ["application/json"]' \
    <<<"$BODY" >/dev/null 2>&1; then
    pass "bucket $BUCKET is public, 10 MiB per file, application/json only"
  else
    fail "bucket $BUCKET is public, 10 MiB per file, application/json only"
  fi
  api POST "/storage/v1/object/$BUCKET/$name" "$canary" 'x-upsert: false'
  if [ "$STATUS" != 200 ]; then
    fail "service_role uploads the canary $name"
    return 0
  fi
  pass "service_role uploads the canary $name"

  KEY=$SUPABASE_ANON_KEY
  api POST "/storage/v1/object/$BUCKET/$name" '{"anon":true}' 'x-upsert: true'
  storage_denied "anon overwrite (upsert) of the canary"
  api PUT "/storage/v1/object/$BUCKET/$name" '{"anon":true}'
  storage_denied "anon overwrite (PUT) of the canary"
  api DELETE "/storage/v1/object/$BUCKET/$name"
  storage_hidden "anon delete of the canary"
  # The bulk delete answers with the objects it removed.
  api DELETE "/storage/v1/object/$BUCKET" "$(jq -cn --arg n "$name" '{prefixes: [$n]}')"
  if [ "$STATUS" = 200 ] && jq -e 'length == 0' <<<"$BODY" >/dev/null 2>&1; then
    pass "anon bulk delete removes nothing"
  else
    storage_hidden "anon bulk delete removes nothing"
  fi
  local mv
  for mv in move copy; do
    api POST "/storage/v1/object/$mv" \
      "$(jq -cn --arg b "$BUCKET" --arg s "$name" --arg d "$CANARY_DIR/$mv-$SELFTEST_DEDUP_KEY.json" '{bucketId: $b, sourceKey: $s, destinationKey: $d}')"
    storage_hidden "anon $mv of the canary"
  done

  public_get "/storage/v1/object/public/$BUCKET/$name"
  if [ "$STATUS" = 200 ] && [ "$BODY" = "$canary" ]; then
    pass "anonymous public GET returns the canary unchanged"
  else
    fail "anonymous public GET returns the canary unchanged"
  fi
}

# Deletes every self-test row (only this check uses the prefix) and every
# object under CANARY_DIR in the bucket. Run always.
run_cleanup() {
  : "${SUPABASE_SERVICE_ROLE_KEY:?SUPABASE_SERVICE_ROLE_KEY is not set}"
  KEY=$SUPABASE_SERVICE_ROLE_KEY
  api DELETE "/rest/v1/jobs?dedup_key=like.$SELFTEST_PREFIX*" '' 'Prefer: return=minimal'
  expect "delete self-test jobs" 204
  api GET "/rest/v1/jobs?select=id&dedup_key=like.$SELFTEST_PREFIX*"
  if [ "$STATUS" = 200 ] && jq -e 'length == 0' <<<"$BODY" >/dev/null 2>&1; then
    pass "no self-test job is left"
  else
    fail "no self-test job is left"
  fi

  local list="{\"prefix\":\"$CANARY_DIR/\",\"limit\":1000}" names
  api POST "/storage/v1/object/list/$BUCKET" "$list"
  if [ "$STATUS" != 200 ] || ! names=$(jq -ce --arg d "$CANARY_DIR/" '[.[].name | $d + .]' <<<"$BODY" 2>/dev/null); then
    fail "list canary objects in $BUCKET"
    return 0
  fi
  if [ "$names" != "[]" ]; then
    api DELETE "/storage/v1/object/$BUCKET" "{\"prefixes\":$names}"
    expect "delete canary objects" 200
  fi
  api POST "/storage/v1/object/list/$BUCKET" "$list"
  if [ "$STATUS" = 200 ] && jq -e 'length == 0' <<<"$BODY" >/dev/null 2>&1; then
    pass "no canary object is left in $BUCKET"
  else
    fail "no canary object is left in $BUCKET"
  fi
}

case "${1-}" in
  anon) run_anon yes ;;
  anon-api) run_anon no ;;
  service-role) run_service_role ;;
  storage) run_storage ;;
  cleanup) run_cleanup ;;
  *)
    echo "usage: anon-check.sh anon|anon-api|service-role|storage|cleanup" >&2
    exit 2
    ;;
esac

echo "anon-check $1: $FAILS failed"
[ "$FAILS" -eq 0 ]
