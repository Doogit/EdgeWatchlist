-- Initial schema. Draft for review; see docs/ARCHITECTURE.md section 3.
-- Access model: every table has row-level security enabled and NO policies.
-- Only the service role (used by server functions) can read or write.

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
  id          bigint generated always as identity primary key,
  slug        text not null unique,
  name        text not null,
  profile     text not null default 'generic',          -- matcher profile id
  own_filers  text[] not null default '{}',             -- CVE filers that are this vendor
  status      text not null default 'pilot' check (status in ('pilot', 'supported', 'paused')),
  created_at  timestamptz not null default now()
);

create table products (
  id            bigint generated always as identity primary key,
  vendor_id     bigint not null references vendors (id),
  slug          text not null,
  name          text not null,
  kind          text check (kind in ('os', 'firmware', 'application', 'hardware', 'service')),
  version_hint  text,                                    -- where to find the version, and an example
  platforms     text[] not null default '{}',            -- models the vendor distinguishes, if any
  reviewed      boolean not null default false,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  unique (vendor_id, slug)
);
create trigger products_updated before update on products
  for each row execute function set_updated_at();

-- The strings filers actually use, mapped to one product.
create table product_aliases (
  id              bigint generated always as identity primary key,
  product_id      bigint not null references products (id) on delete cascade,
  source          text not null check (source in ('cna', 'cpe', 'purl', 'manual')),
  vendor_string   text not null default '',
  product_string  text not null,
  reviewed        boolean not null default false,
  created_at      timestamptz not null default now()
);
create unique index product_aliases_lookup
  on product_aliases (source, lower(vendor_string), lower(product_string));

-- -------------------------------------------------------- vulnerabilities

create table cve_records (
  cve_id             text primary key check (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
  state              text not null default 'PUBLISHED',
  filed_by           text,
  title              text,
  description        text,
  published_at       timestamptz,
  record_updated_at  timestamptz,
  cvss_version       text,
  cvss_score         numeric(3, 1),
  cvss_severity      text,
  cvss_vector        text,
  cvss_source        text,                               -- 'cna' or the ADP short name
  refs               jsonb not null default '[]',
  raw                jsonb,                              -- the full CVE record
  raw_sha256         text not null,
  first_seen_at      timestamptz not null default now(),
  last_changed_at    timestamptz not null default now()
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

-- One row per entry in a record's "affected" array. Replaced wholesale when the record changes.
create table affected_entries (
  id               bigint generated always as identity primary key,
  cve_id           text not null references cve_records (cve_id) on delete cascade,
  container        text not null default 'cna',          -- 'cna' or an ADP short name
  filed_by         text,
  vendor_raw       text not null default '',
  product_raw      text not null default '',
  product_id       bigint references products (id),      -- null until an alias resolves it
  default_status   text not null default 'unknown' check (default_status in ('affected', 'unaffected', 'unknown')),
  platforms        text[] not null default '{}',
  rules            jsonb not null,                       -- matcher Rule[]; packages/matcher/src/types.ts
  has_unparsed     boolean not null default false,
  exact_only       boolean not null default false,       -- every rule is an enumerated version (see D-26)
  matcher_version  text not null,
  entry_sha256     text not null,
  created_at       timestamptz not null default now()
);
create index affected_entries_product on affected_entries (product_id);
create index affected_entries_cve on affected_entries (cve_id);
create index affected_entries_unresolved
  on affected_entries (lower(vendor_raw), lower(product_raw)) where product_id is null;

-- ---------------------------------------------------------------- tenants

create table watchlists (
  id                 uuid primary key default gen_random_uuid(),
  feed_token_hash    bytea not null unique,              -- sha256 of the read-only token
  manage_token_hash  bytea not null unique,              -- sha256 of the edit token
  label              text check (length(label) <= 80),
  item_limit         integer not null default 200,
  created_at         timestamptz not null default now(),
  last_seen_at       timestamptz not null default now(), -- last feed fetch or edit
  expires_at         timestamptz not null default now() + interval '180 days'
);
create index watchlists_expiry on watchlists (expires_at);

create table watch_items (
  id                    uuid primary key default gen_random_uuid(),
  watchlist_id          uuid not null references watchlists (id) on delete cascade,
  product_id            bigint not null references products (id),
  version               text not null check (length(version) between 1 and 80),
  platform              text check (length(platform) <= 80),
  qualifier             text check (length(qualifier) <= 80),
  label                 text check (length(label) <= 80),
  internet_facing       boolean not null default false,
  criticality           smallint not null default 2 check (criticality between 1 and 3),
  version_confirmed_at  timestamptz not null default now(),
  created_at            timestamptz not null default now(),
  updated_at            timestamptz not null default now()
);
create index watch_items_watchlist on watch_items (watchlist_id);
create index watch_items_product on watch_items (product_id);
create trigger watch_items_updated before update on watch_items
  for each row execute function set_updated_at();

-- One row per watch item and CVE, for every verdict, so the history is complete.
create table matches (
  id                 bigint generated always as identity primary key,
  watch_item_id      uuid not null references watch_items (id) on delete cascade,
  cve_id             text not null references cve_records (cve_id) on delete cascade,
  verdict            text not null check (verdict in ('affected', 'not_affected', 'not_listed', 'unverified')),
  reason             text not null,
  note               text,
  fix_kind           text check (fix_kind in ('first_fixed', 'later_than')),
  fix_version        text,
  priority           text check (priority in ('act', 'schedule', 'track', 'check')),  -- null when not shown
  priority_reasons   text[] not null default '{}',
  first_matched_at   timestamptz not null default now(),
  first_shown_at     timestamptz,                        -- first time the verdict was affected or unverified
  changed_at         timestamptz not null default now(), -- drives the feed's "since"
  last_evaluated_at  timestamptz not null default now(),
  acknowledged_at    timestamptz,
  unique (watch_item_id, cve_id)
);
create index matches_feed on matches (watch_item_id, changed_at desc)
  where verdict in ('affected', 'unverified');
create index matches_cve on matches (cve_id);

create table match_events (
  id        bigint generated always as identity primary key,
  match_id  bigint not null references matches (id) on delete cascade,
  at        timestamptz not null default now(),
  event     text not null check (event in ('created', 'verdict_changed', 'priority_changed', 'record_updated', 'version_changed', 'acknowledged')),
  detail    jsonb not null default '{}'
);
create index match_events_match on match_events (match_id, at);

-- ------------------------------------------------------------- operations

create table jobs (
  id           bigint generated always as identity primary key,
  kind         text not null check (kind in ('evaluate_cve', 'evaluate_watch_item', 'recompute_priority')),
  payload      jsonb not null,
  status       text not null default 'pending' check (status in ('pending', 'running', 'done', 'failed')),
  attempts     integer not null default 0,
  run_after    timestamptz not null default now(),
  created_at   timestamptz not null default now(),
  started_at   timestamptz,
  finished_at  timestamptz,
  last_error   text
);
create index jobs_pending on jobs (run_after) where status = 'pending';

create table ingest_runs (
  id           bigint generated always as identity primary key,
  source       text not null check (source in ('cvelist', 'kev', 'epss')),
  status       text not null default 'running' check (status in ('running', 'ok', 'failed')),
  cursor       text,
  stats        jsonb not null default '{}',
  error        text,
  started_at   timestamptz not null default now(),
  finished_at  timestamptz
);
create index ingest_runs_recent on ingest_runs (source, started_at desc);

-- Version strings the matcher could not parse. The maintainer's to-do list.
create table parse_issues (
  id             bigint generated always as identity primary key,
  cve_id         text not null references cve_records (cve_id) on delete cascade,
  vendor_raw     text not null,
  product_raw    text not null,
  raw_version    text,
  raw_upper      text,
  first_seen_at  timestamptz not null default now(),
  resolved_at    timestamptz
);
create index parse_issues_open on parse_issues (first_seen_at) where resolved_at is null;

-- Products users looked for that the catalog lacks. No link to a watchlist, on purpose.
create table product_requests (
  id            bigint generated always as identity primary key,
  vendor_text   text not null check (length(vendor_text) <= 120),
  product_text  text not null check (length(product_text) <= 160),
  version_text  text check (length(version_text) <= 80),
  created_at    timestamptz not null default now()
);

-- ------------------------------------------------------------ deny by default

alter table vendors            enable row level security;
alter table products           enable row level security;
alter table product_aliases    enable row level security;
alter table cve_records        enable row level security;
alter table cve_signals        enable row level security;
alter table affected_entries   enable row level security;
alter table watchlists         enable row level security;
alter table watch_items        enable row level security;
alter table matches            enable row level security;
alter table match_events       enable row level security;
alter table jobs               enable row level security;
alter table ingest_runs        enable row level security;
alter table parse_issues       enable row level security;
alter table product_requests   enable row level security;
