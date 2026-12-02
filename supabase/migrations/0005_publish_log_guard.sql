-- U1.2: publish_log re-run guard. One row per record change, keyed by
-- (cve_id, upstream_at). Ingest writes
--   insert ... on conflict (cve_id, upstream_at) do nothing
-- so a re-run of the same delta adds nothing. No new column is needed
-- (docs/research/deltalog-schema.md, "Inputs for U1.2").
-- upstream_at is the cvelistV5 deltaLog item's dateUpdated, not the per-delta
-- fetchTime; this settles the **verify** in 0001_init.sql's comment (0001 is not
-- edited). No dedupe step: publish_log is empty everywhere, since these
-- migrations are not yet applied to the hosted project.
-- deltaLog `error` items (never seen, shape unverified; deltalog-schema.md):
-- no column or ingest_issues kind is added. A non-empty `error` list fails the
-- ingest run: ingest_runs.status = 'failed' with the item text in
-- ingest_runs.error, and the cursor does not move. U1.4 implements and tests
-- this, and the U1.8 ops check alerts on the failed run.

create unique index publish_log_change_key on publish_log (cve_id, upstream_at);

comment on column publish_log.upstream_at is
  'cvelistV5 deltaLog item dateUpdated for this record change (not the per-delta fetchTime).';
