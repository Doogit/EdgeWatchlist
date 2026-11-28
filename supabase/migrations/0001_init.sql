-- Initial schema. Draft for review; see docs/ARCHITECTURE.md section 3.
-- Local-first (D-38): every table holds public data, rebuildable from cvelistV5,
-- KEV, EPSS and catalog/. No user, watchlist or token tables (D-47).
-- Access model: every table has row-level security enabled and NO policies,
-- and anon/authenticated have no privileges. Only the service role (Edge
-- Functions, backfill and ops check) can read or write.

create extension if not exists pgcrypto;

create or replace function set_updated_at() returns trigger
language plpgsql as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- ---------------------------------------------------------------- catalog

create table vendors (
  id                 bigint generated always as identity primary key,
  slug               text not null unique,
  name               text not null,
  profile            text not null default 'generic',     -- matcher profile id
  own_filers         text[] not null default '{}',        -- assignerShortName values, for display
  own_filer_org_ids  uuid[] not null default '{}',        -- assignerOrgId values that are this vendor (review C7)
  status             text not null default 'pilot' check (status in ('pilot', 'supported', 'paused')),
  created_at         timestamptz not null default now()
);

create table products (
  id               bigint generated always as identity primary key,
  vendor_id        bigint not null references vendors (id),
  slug             text not null,
  name             text not null,
  kind             text check (kind in ('os', 'firmware', 'application', 'hardware', 'service')),
  version_pattern  text,                                   -- regex; a version that fails it is unverified (D-22).
                                                           -- null = every version unverified ("version pattern not set");
                                                           -- a Phase 2 migration makes it NOT NULL (re-review B1)
  version_hint     text,                                   -- where to find the version, and an example
  platforms        text[] not null default '{}',           -- closed list of models the vendor distinguishes (review C3)
  reviewed         boolean not null default false,
  retired_at       timestamptz,                            -- never hard-deleted (review C16)
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  unique (vendor_id, slug)
);
create trigger products_updated before update on products
  for each row execute function set_updated_at();

-- The strings filers and consoles actually use, mapped to one product, or marked
-- out of scope (a known string for a product we do not track, such as Cisco Webex).
-- An out-of-scope alias clears the vendor-wide unverified state of D-13 (re-review B3).
create table product_aliases (
  id                   bigint generated always as identity primary key,
  vendor_id            bigint not null references vendors (id),
  product_id           bigint references products (id) on delete cascade,
  out_of_scope_reason  text,
  source               text not null check (source in ('cna', 'console', 'csv', 'manual')),
  vendor_string        text not null default '',
  product_string       text not null,
  reviewed             boolean not null default false,
  created_at           timestamptz not null default now(),
  check ((product_id is null) <> (out_of_scope_reason is null))
);
create unique index product_aliases_lookup
  on product_aliases (source, lower(vendor_string), lower(product_string));

-- -------------------------------------------------------- vulnerabilities

-- publish_index takes a new value for index.json's seq on every publish, so the CLI
-- can refuse an index older than its local copy (rollback check, re-review B7/B12).
create sequence publish_seq;

create table cve_records (
  cve_id             text primary key check (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
  state              text not null default 'published' check (state in ('published', 'withdrawn')),  -- REJECTED -> withdrawn (D-47)
  withdrawn_at       timestamptz,
  in_scope           text not null check (in_scope in ('since_2024', 'kev')),  -- coverage window (D-13)
  filed_by           text,                               -- assignerShortName
  filed_by_org_id    uuid,                               -- assignerOrgId (review C7)
  title              text,
  description        text,
  published_at       timestamptz,
  record_updated_at  timestamptz,
  cvss_version       text,
  cvss_score         numeric(3, 1),
  cvss_severity      text,
  cvss_vector        text,
  cvss_source        text,                               -- 'cna' or the ADP short name
  refs               jsonb not null default '[]',        -- http/https only (review C23)
  raw                jsonb not null,                     -- the full CVE record (review C10)
  raw_sha256         text not null,
  first_seen_at      timestamptz not null default now(),
  last_changed_at    timestamptz not null default now(),
  check ((state = 'withdrawn') = (withdrawn_at is not null))
);

create table cve_signals (
  cve_id                 text primary key references cve_records (cve_id) on delete cascade,
  kev_added              date,
  kev_due                date,
  kev_ransomware         boolean,
  epss                   numeric(6, 5),
  epss_percentile        numeric(6, 5),
  epss_date              date,
  ssvc_exploitation      text,
  ssvc_automatable       text,
  ssvc_technical_impact  text,
  updated_at             timestamptz not null default now()
);

-- One row per entry in a record's CNA or ADP "affected" array. Only CNA entries
-- decide a verdict; ADP entries are published as notes (D-47). Replaced
-- wholesale, in the same transaction as the record upsert, when the record changes.
create table affected_entries (
  id               bigint generated always as identity primary key,
  cve_id           text not null references cve_records (cve_id) on delete cascade,
  container        text not null default 'cna',          -- 'cna' or an ADP short name
  vendor_raw       text not null default '',
  product_raw      text not null default '',
  vendor_id        bigint references vendors (id),       -- from the loose vendor match at ingest (D-13); null for ADP-only vendors
  product_id       bigint references products (id),      -- null until an alias resolves it (D-13)
  default_status   text not null default 'unknown' check (default_status in ('affected', 'unaffected', 'unknown')),
  platforms        text[] not null default '{}',
  rules            jsonb not null,                       -- matcher Rule[]; packages/matcher/src/types.ts
  has_unparsed     boolean not null default false,
  exact_only       boolean not null default false,       -- every rule is an enumerated version (D-26)
  normalizer_version  text not null,                    -- re-normalise when older than the deployed matcher (re-review B6)
  entry_sha256     text not null,
  created_at       timestamptz not null default now()
);
create index affected_entries_product on affected_entries (product_id);
create index affected_entries_cve on affected_entries (cve_id);
create index affected_entries_unresolved
  on affected_entries (lower(vendor_raw), lower(product_raw)) where product_id is null;
create index affected_entries_normalizer on affected_entries (normalizer_version);

-- ------------------------------------------------------------- operations

create table jobs (
  id            bigint generated always as identity primary key,
  kind          text not null check (kind in ('renormalize_cve', 'publish_vendor', 'publish_signals', 'publish_index', 'publish_safe_versions', 'collect_old_files')),
  payload       jsonb not null,
  dedup_key     text,
  status        text not null default 'pending' check (status in ('pending', 'running', 'done', 'failed')),
  attempts      integer not null default 0,
  max_attempts  integer not null default 5,
  run_after     timestamptz not null default now(),
  locked_until  timestamptz,
  created_at    timestamptz not null default now(),
  started_at    timestamptz,
  finished_at   timestamptz,
  last_error    text
);
create index jobs_pending on jobs (run_after) where status = 'pending';
-- Dedup on pending only, so a change made while the same key is running is
-- queued again rather than lost (re-review A3).
create unique index jobs_dedup on jobs (dedup_key) where status = 'pending';

-- Claim up to p_batch runnable jobs, leasing them for p_lease (review C8).
-- A running job whose lease has expired is claimable again, unless it has used
-- every attempt, in which case it becomes failed (the ops check alerts on it).
-- A pending job is not claimed while a job with the same dedup_key is running,
-- even on an expired lease (that job is reclaimed or failed first), so two
-- publishes of one vendor never run at once (re-review A3).
create or replace function claim_jobs(p_batch integer, p_lease interval)
returns setof jobs
language plpgsql as $$
begin
  update jobs
     set status = 'failed',
         finished_at = now(),
         last_error = coalesce(last_error, 'lease expired on last attempt')
   where status = 'running' and locked_until < now() and attempts >= max_attempts;

  return query
  update jobs j
     set status = 'running',
         attempts = j.attempts + 1,
         started_at = now(),
         locked_until = now() + p_lease
   where j.id in (
     select c.id from jobs c
      where c.attempts < c.max_attempts
        and ((c.status = 'pending' and c.run_after <= now())
          or (c.status = 'running' and c.locked_until < now()))
        and not exists (
          select 1 from jobs r
           where c.dedup_key is not null
             and r.dedup_key = c.dedup_key
             and r.id <> c.id
             and r.status = 'running')
      order by c.run_after
      limit p_batch
      for update skip locked
   )
  returning j.*;
end;
$$;

-- One row per source; the cursor moves in the same transaction as the batch (review C9).
create table ingest_state (
  source        text primary key check (source in ('cvelist', 'kev', 'epss')),
  cursor        text,
  locked_until  timestamptz,
  last_ok_at    timestamptz
);

-- Log only. Gaps here mean "run the backfill" (review C18).
create table ingest_runs (
  id           bigint generated always as identity primary key,
  source       text not null check (source in ('cvelist', 'kev', 'epss', 'backfill', 'publish')),
  status       text not null default 'running' check (status in ('running', 'ok', 'failed')),
  stats        jsonb not null default '{}',              -- counts, CPU and duration (review C19)
  error        text,
  started_at   timestamptz not null default now(),
  finished_at  timestamptz
);
create index ingest_runs_recent on ingest_runs (source, started_at desc);

-- The maintainer's to-do list. Unique so re-ingest does not duplicate rows (review C12).
create table ingest_issues (
  id             bigint generated always as identity primary key,
  kind           text not null check (kind in ('unparsed_version', 'unmapped_product', 'vendor_near_miss')),
  cve_id         text not null,                          -- no FK: a near-miss record is not stored
  vendor_raw     text not null default '',
  product_raw    text not null default '',
  raw_value      text not null default '',               -- the version string, or the matched pattern
  first_seen_at  timestamptz not null default now(),
  last_seen_at   timestamptz not null default now(),
  alerted_at     timestamptz,                            -- unmapped_product alerts after 24 hours (D-13)
  resolved_at    timestamptz
);
create unique index ingest_issues_key
  on ingest_issues (kind, cve_id, lower(vendor_raw), lower(product_raw), raw_value);
create index ingest_issues_open on ingest_issues (kind, first_seen_at) where resolved_at is null;

-- One row per record change: when it appeared upstream, was ingested and reached
-- a published file. Read by the ops check for the D-11 p95 target (re-review A7).
-- upstream_at is the cvelistV5 deltaLog time for the change (**verify** field name in Phase 1).
create table publish_log (
  id            bigint generated always as identity primary key,
  cve_id        text not null,
  upstream_at   timestamptz not null,
  ingested_at   timestamptz not null,
  published_at  timestamptz
);
create index publish_log_recent on publish_log (ingested_at desc);
create index publish_log_unpublished on publish_log (cve_id) where published_at is null;

-- ------------------------------------------------------------ deny by default

alter table vendors           enable row level security;
alter table products          enable row level security;
alter table product_aliases   enable row level security;
alter table cve_records       enable row level security;
alter table cve_signals       enable row level security;
alter table affected_entries  enable row level security;
alter table jobs              enable row level security;
alter table ingest_state      enable row level security;
alter table ingest_runs       enable row level security;
alter table ingest_issues     enable row level security;
alter table publish_log       enable row level security;

-- Review C24: no privileges for the public roles, now or for future objects.
-- service_role keeps the grants Supabase gives it by default (**verify** in Phase 0
-- that the worker can still call claim_jobs after the revoke from public).
revoke all on all tables    in schema public from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;
revoke all on all functions in schema public from anon, authenticated, public;
alter default privileges in schema public revoke all on tables    from anon, authenticated;
alter default privileges in schema public revoke all on sequences from anon, authenticated;
alter default privileges in schema public revoke all on functions from anon, authenticated, public;
-- EXECUTE for PUBLIC is a global default; a per-schema entry cannot remove it (re-review A4).
alter default privileges revoke execute on functions from public;
-- DEMO ONLY: edit to an applied migration
