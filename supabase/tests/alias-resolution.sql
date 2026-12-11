-- U2.1 alias resolution (pgTAP, run by `supabase test db`). Migration 0011 is the
-- thing under test; this file is its spec. Rule everywhere (same as ingest's):
-- alias.source = 'cna', entry.container = 'cna', entry.vendor_id = alias.vendor_id,
-- ops.alias_key(entry.product_raw) = ops.alias_key(alias.product_string) (lower
-- case, JS-style trim; see R2-4).
-- Own vendors u21v and u21w, products u21p1, u21p2 (of u21v) and u21q1 (of u21w),
-- own CVE ids CVE-2026-9210x to CVE-2026-9219x. One transaction, rolled back.
-- Alias changes are made as postgres (as seed_catalog does); ingest's write RPC
-- is called as service_role. U2.1 only enqueues: no worker runs here.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(119);

-- ------------------------------------------------------------------ helpers

create function pg_temp.val(q text) returns text
language plpgsql as $$
declare r text;
begin
  execute q into r;
  return coalesce(r, '(null)');
exception when others then
  return 'ERR ' || sqlstate || ' ' || sqlerrm;
end;
$$;

create function pg_temp.state(q text) returns text
language plpgsql as $$
begin
  execute q;
  return 'ok';
exception when others then
  return sqlstate;
end;
$$;

create function pg_temp.attempt(r text, q text) returns text
language plpgsql as $$
declare st text := 'ok';
begin
  execute format('set local role %I', r);
  begin
    execute q;
  exception when others then
    st := sqlstate;
  end;
  execute 'reset role';
  return st;
end;
$$;

create function pg_temp.vid(slug text) returns bigint language sql as $$ select id from public.vendors where vendors.slug = vid.slug $$;
create function pg_temp.pid(slug text) returns bigint language sql as $$ select id from public.products where products.slug = pid.slug $$;

-- A stored CNA (or other container) entry for vendor slug v with product string p; the record is created if needed.
create function pg_temp.ent(cve text, container text, v text, p text) returns void
language plpgsql as $$
begin
  insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
  values (cve, 'since_2024', '{}'::jsonb, repeat('a', 64)) on conflict (cve_id) do nothing;
  insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
  values (cve, container, upper(v), p, pg_temp.vid(v), '[]'::jsonb, 'u21', repeat('b', 64));
end;
$$;

-- An ingest_issues row as ingest writes it.
create function pg_temp.iss(cve text, v text, p text, kind text default 'unmapped_product',
                            seen interval default interval '0', raw_value text default '') returns void
language sql as $$
  insert into public.ingest_issues (kind, cve_id, vendor_raw, product_raw, raw_value, first_seen_at)
  values (kind, cve, upper(v), p, raw_value, now() - seen);
$$;

create function pg_temp.alias(v text, p text, prod text, src text default 'cna', scope_reason text default null) returns void
language sql as $$
  insert into public.product_aliases (vendor_id, product_id, out_of_scope_reason, source, vendor_string, product_string)
  values (pg_temp.vid(v), case when scope_reason is null then pg_temp.pid(prod) end, scope_reason, src, upper(v), p);
$$;

create function pg_temp.product_of(cve text) returns text
language sql as $$ select coalesce(string_agg(coalesce(product_id::text, 'null'), ',' order by id), '(none)') from public.affected_entries where cve_id = cve $$;

create function pg_temp.open_n(cve text, kind text default 'unmapped_product') returns int
language sql as $$ select count(*)::int from public.ingest_issues where cve_id = cve and ingest_issues.kind = open_n.kind and resolved_at is null $$;

create function pg_temp.jobs_n(v text) returns int
language sql as $$ select count(*)::int from public.jobs where kind = 'publish_vendor' and status = 'pending' and dedup_key = 'vendor:' || v $$;

-- Clears pending publish work: jobs rows and (R5-1) the alias publish queue. The queue table
-- may not exist yet (red run), so it is reached through dynamic SQL.
create function pg_temp.clear_jobs() returns void
language plpgsql as $$
begin
  delete from public.jobs where kind = 'publish_vendor';
  begin
    execute 'delete from ops.alias_publish_queue';
  exception when others then null;
  end;
end;
$$;

-- Rows in the alias publish queue for vendor slug v (text; 'ERR ...' if the table is missing).
create function pg_temp.queue_n(v text) returns text
language sql as $$ select pg_temp.val('select count(*)::text from ops.alias_publish_queue where vendor_id = ' || pg_temp.vid(v)) $$;

-- Ingest's write RPC (as service_role) for one record with one CNA entry, with or
-- without the unmapped_product issue ingest would send. Returns 'ok' or the SQLSTATE.
create function pg_temp.apply(cve text, v text, p text, with_issue boolean, p_id bigint default null) returns text
language plpgsql as $$
declare
  run_id bigint;
  cur    text;
  started jsonb;
  st     text := 'ok';
  entry  jsonb;
  rec    jsonb;
  issues jsonb := '[]';
begin
  entry := jsonb_build_object('container', 'cna', 'vendor_raw', upper(v), 'product_raw', p,
    'vendor_id', pg_temp.vid(v), 'product_id', p_id, 'default_status', 'unknown', 'platforms', '[]'::jsonb,
    'rules', '[]'::jsonb, 'has_unparsed', false, 'exact_only', false, 'normalizer_version', 'u21',
    'entry_sha256', repeat('b', 64));
  rec := jsonb_build_object('cve_id', cve, 'state', 'published', 'window', 'since_2024', 'raw', '{}'::jsonb,
    'raw_sha256', repeat('a', 64), 'entries', jsonb_build_array(entry));
  if with_issue then
    issues := jsonb_build_array(jsonb_build_object('kind', 'unmapped_product', 'cve_id', cve,
      'vendor_raw', upper(v), 'product_raw', p, 'raw_value', ''));
  end if;
  execute 'set local role service_role';
  begin
    started := public.ingest_cvelist_start();
    run_id := (started->>'run_id')::bigint;
    cur := started->>'cursor';
    perform public.ingest_cvelist_apply(run_id, cur, 'u21-' || cve, jsonb_build_array(rec), issues, '[]'::jsonb, '{}'::jsonb);
  exception when others then
    st := sqlstate;
  end;
  execute 'reset role';
  return st;
end;
$$;

-- ------------------------------------------------------------------- fixtures

insert into public.vendors (slug, name) values ('u21v', 'U21V'), ('u21w', 'U21W');
insert into public.products (vendor_id, slug, name) values
  (pg_temp.vid('u21v'), 'u21p1', 'U21 P1'),
  (pg_temp.vid('u21v'), 'u21p2', 'U21 P2'),
  (pg_temp.vid('u21w'), 'u21q1', 'U21 Q1');

-- ------------------------------------------------ P1 (regression): no alias

select pg_temp.clear_jobs();
select 'apply: ' || pg_temp.apply('CVE-2026-92101', 'u21v', 'p1str', true);

select is(pg_temp.product_of('CVE-2026-92101'), 'null',
  'P1a an ingested CNA entry for a catalog vendor with no alias has product_id null');
select is(pg_temp.open_n('CVE-2026-92101'), 1,
  'P1b and exactly one open unmapped_product issue');

-- --------------------------------------------- P2 cna alias resolves entries

select pg_temp.ent('CVE-2026-92102', 'cna', 'u21v', ' P2Str ');
select pg_temp.ent('CVE-2026-92103', 'cna', 'u21v', 'p2STR');
select pg_temp.iss('CVE-2026-92102', 'u21v', ' P2Str ');
select pg_temp.iss('CVE-2026-92103', 'u21v', 'p2STR');
select pg_temp.clear_jobs();
insert into public.jobs (kind, payload, dedup_key) values ('publish_vendor', '{"vendor":"u21v"}', 'vendor:u21v');
select 'alias: ' || pg_temp.state($q$select pg_temp.alias('u21v', 'p2str', 'u21p1')$q$);

select is(pg_temp.product_of('CVE-2026-92102') || '|' || pg_temp.product_of('CVE-2026-92103'),
  pg_temp.pid('u21p1') || '|' || pg_temp.pid('u21p1'),
  'P2a a cna alias sets product_id on every matching entry (case and edge spaces ignored)');
select is(pg_temp.open_n('CVE-2026-92102') + pg_temp.open_n('CVE-2026-92103'), 0,
  'P2b their open unmapped_product issues are resolved');
select is((select count(*)::int from public.ingest_issues
            where cve_id in ('CVE-2026-92102', 'CVE-2026-92103') and resolved_at is not null), 2,
  'P2c resolved_at is set on each of them');
select is(pg_temp.queue_n('u21v'), '1', 'P2d the alias insert writes exactly one ops.alias_publish_queue row for the vendor (R5-1: not a job)');
select is((select count(*)::int from public.jobs where kind = 'publish_vendor' and dedup_key = 'vendor:u21v'), 1,
  'P2e and no second job row of any status (only the one inserted by hand)');

-- ------------------------------------------------ P3 out-of-scope alias

select pg_temp.ent('CVE-2026-92104', 'cna', 'u21v', 'p3str');
select pg_temp.iss('CVE-2026-92104', 'u21v', 'p3str');
select pg_temp.clear_jobs();
select 'alias: ' || pg_temp.state($q$select pg_temp.alias('u21v', 'p3str', null, 'cna', 'not edge gear')$q$);

select is(pg_temp.product_of('CVE-2026-92104'), 'null', 'P3a an out-of-scope alias leaves product_id null');
select is(pg_temp.open_n('CVE-2026-92104'), 0, 'P3b and resolves the entry''s issue');
select ok(pg_temp.queue_n('u21v') ~ '^[1-9]' and pg_temp.jobs_n('u21v') = 0, 'P3c and writes a queue row for the vendor, no job (R5-1)');

-- ------------------------------------------------- P4 alias product changes

select pg_temp.ent('CVE-2026-92105', 'cna', 'u21v', 'p4str');
select pg_temp.alias('u21v', 'p4str', 'u21p1');
select pg_temp.clear_jobs();
update public.product_aliases set product_id = pg_temp.pid('u21p2')
 where source = 'cna' and lower(product_string) = 'p4str' and vendor_id = pg_temp.vid('u21v');

select is(pg_temp.product_of('CVE-2026-92105'), pg_temp.pid('u21p2')::text,
  'P4a updating an alias''s product_id moves matching entries to the new product');
select ok(pg_temp.queue_n('u21v') ~ '^[1-9]' and pg_temp.jobs_n('u21v') = 0, 'P4b and writes a queue row for the vendor, no job (R5-1)');

-- --------------------------------------------------------- P5 alias deleted

select pg_temp.ent('CVE-2026-92106', 'cna', 'u21v', 'p5str');
select pg_temp.iss('CVE-2026-92106', 'u21v', 'p5str');
select pg_temp.alias('u21v', 'p5str', 'u21p1');            -- resolves 92106 and its issue
select pg_temp.ent('CVE-2026-92107', 'cna', 'u21v', 'p5str');   -- stored resolved, never had an issue
select pg_temp.clear_jobs();
delete from public.product_aliases
 where source = 'cna' and lower(product_string) = 'p5str' and vendor_id = pg_temp.vid('u21v');

select is(pg_temp.product_of('CVE-2026-92106') || '|' || pg_temp.product_of('CVE-2026-92107'), 'null|null',
  'P5a deleting an alias returns matching entries to product_id null (never mapped to a gone alias)');
select is(pg_temp.open_n('CVE-2026-92106'), 1, 'P5b the entry whose issue was resolved gets it reopened (exactly one open)');
select is(pg_temp.open_n('CVE-2026-92107'), 1, 'P5c the entry that never had an issue gets one inserted (exactly one open)');
select ok(pg_temp.queue_n('u21v') ~ '^[1-9]' and pg_temp.jobs_n('u21v') = 0, 'P5d and a queue row is written for the vendor, no job (R5-1)');

-- ------------------------------------------------------------ P6 the race

select pg_temp.alias('u21v', 'p6str', 'u21p1');
select pg_temp.clear_jobs();
select 'apply: ' || pg_temp.apply('CVE-2026-92108', 'u21v', 'p6str', true);

select is(pg_temp.product_of('CVE-2026-92108'), pg_temp.pid('u21p1')::text,
  'P6a ingest''s write RPC with a stale snapshot (product_id null, alias already there) stores the alias''s product_id');
select is(pg_temp.open_n('CVE-2026-92108'), 0,
  'P6b and leaves no open unmapped_product issue, even though the batch sent one');

select pg_temp.ent('CVE-2026-92109', 'cna', 'u21v', 'p6str');

select is(pg_temp.product_of('CVE-2026-92109'), pg_temp.pid('u21p1')::text,
  'P6c a direct insert with product_id null while a matching alias exists is stored with its product_id');
select is(pg_temp.open_n('CVE-2026-92109'), 0, 'P6d and leaves no open unmapped_product issue');

-- ---------------------------------------------- P8 and N5 ops_status field

select pg_temp.clear_jobs();
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
create temp table base on commit drop as
select pg_temp.val('select unmapped_over_24h::text from public.ops_status') as n;

-- Open 23h59m, resolved and very old, and another kind and very old: none counts.
select pg_temp.iss('CVE-2026-92110', 'u21v', 'young', 'unmapped_product', interval '23 hours 59 minutes');
select pg_temp.iss('CVE-2026-92111', 'u21v', 'resolved-old', 'unmapped_product', interval '3 days');
update public.ingest_issues set resolved_at = now() where cve_id = 'CVE-2026-92111';
select pg_temp.iss('CVE-2026-92112', 'u21v', 'other-kind', 'vendor_near_miss', interval '3 days');
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select unmapped_over_24h::text from public.ops_status'),
  (select case when n ~ '^[0-9]+$' then n else 'base unreadable: ' || n end from base),
  'N5 an open issue 23h59m old, a resolved old one and another kind do not count toward unmapped_over_24h');

select pg_temp.iss('CVE-2026-92113', 'u21v', 'old-open', 'unmapped_product', interval '24 hours 1 minute');
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');

select is(pg_temp.val('select unmapped_over_24h::text from public.ops_status'), (select case when n ~ '^[0-9]+$' then (n::int + 1)::text else 'base unreadable: ' || n end from base),
  'P8 unmapped_over_24h counts an open unmapped_product issue first seen more than 24 hours ago');
select is(pg_temp.val($q$select data_type || ' ' || is_nullable from information_schema.columns
                          where table_schema = 'public' and table_name = 'ops_status' and column_name = 'unmapped_over_24h'$q$),
  'integer NO', 'P8 unmapped_over_24h is a non-null integer count');

-- ------------------------------------------------ N1 other vendor, same string

select pg_temp.ent('CVE-2026-92114', 'cna', 'u21v', 'n1str');
select pg_temp.iss('CVE-2026-92114', 'u21v', 'n1str');
select pg_temp.clear_jobs();
select pg_temp.alias('u21w', 'n1str', 'u21q1');

select is(pg_temp.product_of('CVE-2026-92114'), 'null', 'N1a an alias for vendor W does not touch vendor V''s entry');
select is(pg_temp.open_n('CVE-2026-92114'), 1, 'N1b nor resolve its issue');
select is(pg_temp.jobs_n('u21v'), 0, 'N1c nor queue a job for V');

-- ----------------------------------------------------------- N2 ADP entries

select pg_temp.ent('CVE-2026-92115', 'CISA-ADP', 'u21v', 'n2str');
select pg_temp.alias('u21v', 'n2str', 'u21p1');
select pg_temp.ent('CVE-2026-92116', 'CISA-ADP', 'u21v', 'n2str');

select is(pg_temp.product_of('CVE-2026-92115'), 'null', 'N2a an ADP entry that existed before the alias never gets a product_id');
select is(pg_temp.product_of('CVE-2026-92116'), 'null', 'N2b an ADP entry inserted after the alias never gets a product_id');

-- ---------------------------------------------------- N3 non-cna aliases

select pg_temp.ent('CVE-2026-92117', 'cna', 'u21v', 'n3str');
select pg_temp.iss('CVE-2026-92117', 'u21v', 'n3str');
select pg_temp.clear_jobs();
select pg_temp.alias('u21v', 'n3str', 'u21p1', 'console');
select pg_temp.alias('u21v', 'n3str', 'u21p1', 'csv');
select pg_temp.alias('u21v', 'n3str', 'u21p1', 'manual');

select is(pg_temp.product_of('CVE-2026-92117'), 'null', 'N3a console, csv and manual aliases change no entry');
select is(pg_temp.open_n('CVE-2026-92117'), 1, 'N3b nor any issue');
select is((select count(*)::int from public.jobs where kind = 'publish_vendor'), 0, 'N3c nor queue any job');

-- ------------------------------------- N8 other issue kinds are never resolved

select pg_temp.ent('CVE-2026-92118', 'cna', 'u21v', 'n8str');
select pg_temp.iss('CVE-2026-92118', 'u21v', 'n8str', 'vendor_near_miss', interval '0', 'x');
select pg_temp.iss('CVE-2026-92118', 'u21v', 'n8str', 'unparsed_version', interval '0', '1.x');
select pg_temp.iss('CVE-2026-92118', 'u21v', 'n8str', 'invalid_record', interval '0', 'y');
select pg_temp.alias('u21v', 'n8str', 'u21p1');

select is((select count(*)::int from public.ingest_issues
            where cve_id = 'CVE-2026-92118' and kind in ('vendor_near_miss', 'unparsed_version', 'invalid_record') and resolved_at is null), 3,
  'N8a vendor_near_miss, unparsed_version and invalid_record issues stay open when an alias is added');
select is(pg_temp.product_of('CVE-2026-92118'), pg_temp.pid('u21p1')::text, 'N8b while the entry itself is resolved');

delete from public.product_aliases
 where source = 'cna' and lower(product_string) = 'n8str' and vendor_id = pg_temp.vid('u21v');

select is((select count(*)::int from public.ingest_issues
            where cve_id = 'CVE-2026-92118' and kind in ('vendor_near_miss', 'unparsed_version', 'invalid_record') and resolved_at is null), 3,
  'N8c and when it is deleted (one issue of each kind, none duplicated or resolved)');
select is(pg_temp.open_n('CVE-2026-92118'), 1, 'N8d the delete reopens only unmapped_product');

-- ------------------------------------------- R2-1 the DB is authoritative at write

-- a: alias deleted before the write, writer sends the stale product
select pg_temp.alias('u21v', 'r1astr', 'u21p1');
delete from public.product_aliases where source = 'cna' and product_string = 'r1astr' and vendor_id = pg_temp.vid('u21v');
select 'apply: ' || pg_temp.apply('CVE-2026-92120', 'u21v', 'r1astr', false, pg_temp.pid('u21p1'));
select is(pg_temp.product_of('CVE-2026-92120'), 'null', 'R2-1a1 a write with a stale product_id and no alias stores null');
select is(pg_temp.open_n('CVE-2026-92120'), 1, 'R2-1a2 and exactly one open unmapped_product issue exists although none was sent');

-- b: alias moved P to Q, writer sends P
select pg_temp.alias('u21v', 'r1bstr', 'u21p1');
update public.product_aliases set product_id = pg_temp.pid('u21p2')
 where source = 'cna' and product_string = 'r1bstr' and vendor_id = pg_temp.vid('u21v');
select 'apply: ' || pg_temp.apply('CVE-2026-92121', 'u21v', 'r1bstr', false, pg_temp.pid('u21p1'));
select is(pg_temp.product_of('CVE-2026-92121'), pg_temp.pid('u21p2')::text, 'R2-1b1 a write with the old product stores the alias''s current product');
select is(pg_temp.open_n('CVE-2026-92121'), 0, 'R2-1b2 and opens no issue');

-- c: out-of-scope alias removed, writer sends null and no issue
select pg_temp.alias('u21v', 'r1cstr', null, 'cna', 'not edge gear');
delete from public.product_aliases where source = 'cna' and product_string = 'r1cstr' and vendor_id = pg_temp.vid('u21v');
select 'apply: ' || pg_temp.apply('CVE-2026-92122', 'u21v', 'r1cstr', false);
select is(pg_temp.product_of('CVE-2026-92122'), 'null', 'R2-1c1 a write after an out-of-scope alias was removed stores null');
select is(pg_temp.open_n('CVE-2026-92122'), 1, 'R2-1c2 and exactly one open unmapped_product issue exists');

-- d: no regression, alias still maps to P
select pg_temp.alias('u21v', 'r1dstr', 'u21p1');
select 'apply: ' || pg_temp.apply('CVE-2026-92123', 'u21v', 'r1dstr', false, pg_temp.pid('u21p1'));
select is(pg_temp.product_of('CVE-2026-92123'), pg_temp.pid('u21p1')::text, 'R2-1d1 a write with P while the alias maps to P stores P');
select is(pg_temp.open_n('CVE-2026-92123'), 0, 'R2-1d2 and opens no issue');

-- ------------------------------------------- R2-4 one matching key (JS trim)

select pg_temp.alias('u21v', 'r4str', 'u21p1');
select pg_temp.ent('CVE-2026-92124', 'cna', 'u21v', 'r4str' || chr(9));
select pg_temp.ent('CVE-2026-92125', 'cna', 'u21v', ' r4str' || chr(10));
select pg_temp.ent('CVE-2026-92126', 'cna', 'u21v', 'r4str' || chr(160));
select is(pg_temp.product_of('CVE-2026-92124'), pg_temp.pid('u21p1')::text, 'R2-4a an entry with a trailing tab resolves via the alias');
select is(pg_temp.product_of('CVE-2026-92125'), pg_temp.pid('u21p1')::text, 'R2-4b an entry with a leading space and trailing newline resolves');
select is(pg_temp.product_of('CVE-2026-92126'), pg_temp.pid('u21p1')::text, 'R2-4c an entry with a trailing NBSP (U+00A0) resolves');
delete from public.product_aliases where source = 'cna' and product_string = 'r4str' and vendor_id = pg_temp.vid('u21v');
select is(pg_temp.product_of('CVE-2026-92124') || '|' || pg_temp.product_of('CVE-2026-92125') || '|' || pg_temp.product_of('CVE-2026-92126'),
  'null|null|null', 'R2-4d1 deleting the alias unmaps all three entries');
select is(pg_temp.open_n('CVE-2026-92124') + pg_temp.open_n('CVE-2026-92125') + pg_temp.open_n('CVE-2026-92126'), 3,
  'R2-4d2 and each has an open unmapped_product issue');

-- ------------------------------------------- R2-6 recompute old and new keys

select pg_temp.alias('u21v', 'r6aold', 'u21p1');
select pg_temp.ent('CVE-2026-92127', 'cna', 'u21v', 'r6aold');
select pg_temp.ent('CVE-2026-92128', 'cna', 'u21v', 'r6anew');
select pg_temp.iss('CVE-2026-92128', 'u21v', 'r6anew');
update public.product_aliases set product_string = 'r6anew'
 where source = 'cna' and product_string = 'r6aold' and vendor_id = pg_temp.vid('u21v');
select is(pg_temp.product_of('CVE-2026-92127'), 'null', 'R2-6a1 changing an alias''s product_string unmaps entries of the old string');
select is(pg_temp.open_n('CVE-2026-92127'), 1, 'R2-6a2 and opens an unmapped_product issue for them');
select is(pg_temp.product_of('CVE-2026-92128'), pg_temp.pid('u21p1')::text, 'R2-6a3 and resolves entries of the new string');
select is(pg_temp.open_n('CVE-2026-92128'), 0, 'R2-6a4 and resolves their issue');

select pg_temp.alias('u21v', 'r6bstr', 'u21p1');
-- product_aliases has a unique index on (source, lower vendor_string, lower product_string), so a second cna alias for the same vendor_id and key uses another vendor string
insert into public.product_aliases (vendor_id, product_id, source, vendor_string, product_string)
values (pg_temp.vid('u21v'), pg_temp.pid('u21p2'), 'cna', 'U21V-ALT', 'r6bstr');
select pg_temp.ent('CVE-2026-92129', 'cna', 'u21v', 'r6bstr');
select is(pg_temp.product_of('CVE-2026-92129'), pg_temp.pid('u21p1')::text, 'R2-6b1 with two cna aliases on one key the lower id decides');
delete from public.product_aliases where source = 'cna' and product_string = 'r6bstr' and vendor_string = 'U21V';
select is(pg_temp.product_of('CVE-2026-92129'), pg_temp.pid('u21p2')::text, 'R2-6b2 deleting it hands over to the other alias');

-- ------------------------------------------------ P7 and N4 through seed_catalog

select pg_temp.ent('CVE-2026-92119', 'cna', 'u21v', 'p7str');
select pg_temp.iss('CVE-2026-92119', 'u21v', 'p7str');
select pg_temp.clear_jobs();

-- From 0016 the seed also removes out-of-scope alias rows that are not in its payload, so this
-- first seed deletes P3's hand-made 'p3str' row and reopens CVE-2026-92104's unmapped issue.
-- No later assertion reads CVE-2026-92104.
create function pg_temp.seed() returns text language sql as $q$
  select pg_temp.state($$select public.seed_catalog('[{"vendor":{"slug":"u21v","name":"U21V","profile":"generic","status":"pilot","own_filers":[]},"products":[{"slug":"u21p1","name":"U21 P1","kind":null,"reviewed":false,"platforms":[],"aliases":[{"source":"cna","vendor":"U21V","product":"p7str"}]}]},{"vendor":{"slug":"u21w","name":"U21W","profile":"generic","status":"pilot","own_filers":[]},"products":[{"slug":"u21q1","name":"U21 Q1","kind":null,"reviewed":false,"platforms":[],"aliases":[{"source":"cna","vendor":"U21W","product":"n1str"}]}]}]'::jsonb)$$)
$q$;
select is(pg_temp.seed(), 'ok', 'R2-3a seed_catalog (catalog names u21v and u21w) succeeds before P7');

select is(pg_temp.product_of('CVE-2026-92119'), pg_temp.pid('u21p1')::text,
  'P7a seed_catalog with a new alias resolves the existing unmapped entry');
select is(pg_temp.open_n('CVE-2026-92119'), 0, 'P7b resolves its issue');
select ok(pg_temp.queue_n('u21v') ~ '^[1-9]' and pg_temp.jobs_n('u21v') = 0, 'P7c and writes a queue row for the vendor, no job (R5-1)');

select pg_temp.clear_jobs();
create temp table before_entries on commit drop as
select id, cve_id, product_id, ctid::text as ct from public.affected_entries where cve_id like 'CVE-2026-921%';
select is(pg_temp.seed(), 'ok', 'R2-3b seed_catalog re-run succeeds before N4');

select is((select count(*)::int from public.jobs where kind = 'publish_vendor'), 0,
  'N4a re-running seed_catalog with an unchanged catalog creates no job');
select is((select count(*)::int from public.affected_entries a join before_entries b using (id)
            where a.product_id is not distinct from b.product_id and a.ctid::text = b.ct),
  (select count(*)::int from before_entries), 'N4b and changes no entry (same product_id, row untouched)');

-- ------------------------------------------------- R3 the reconcile sweep
-- ops.alias_reconcile() corrects what the lock-free triggers can miss. Drift is
-- simulated by disabling the user triggers as postgres for one statement.
-- Calls are guarded (pg_temp.state) so a missing function fails assertions only.

select has_function('ops', 'alias_reconcile', 'R3-0 ops.alias_reconcile() exists');

-- R3-1a: entry left mapped to a deleted alias
select pg_temp.alias('u21v', 'r3astr', 'u21p1');
select pg_temp.ent('CVE-2026-92130', 'cna', 'u21v', 'r3astr');
alter table public.product_aliases disable trigger user;
delete from public.product_aliases where source = 'cna' and product_string = 'r3astr' and vendor_id = pg_temp.vid('u21v');
alter table public.product_aliases enable trigger user;

-- R3-1b: entry left null with an open issue while an alias exists (vendor W)
select pg_temp.ent('CVE-2026-92131', 'cna', 'u21w', 'r3bstr');
select pg_temp.iss('CVE-2026-92131', 'u21w', 'r3bstr');
alter table public.product_aliases disable trigger user;
select pg_temp.alias('u21w', 'r3bstr', 'u21q1');
alter table public.product_aliases enable trigger user;

-- R3-2a: the record's product string changed; the old string's issue is an orphan
select pg_temp.alias('u21v', 'r3newstr', 'u21p1');
select pg_temp.ent('CVE-2026-92132', 'cna', 'u21v', 'r3newstr');
select pg_temp.iss('CVE-2026-92132', 'u21v', 'r3oldstr', 'unmapped_product', interval '3 days');
-- R3-2b: descoped record, issue left behind with no entries at all
select pg_temp.iss('CVE-2026-92133', 'u21v', 'r3descoped', 'unmapped_product', interval '3 days');
-- R3-2c: an unaliased entry whose open issue is 3 hours old; the sweep must keep that row (and its
-- first_seen_at), or the 24-hour alert would be hidden. Under 24 h, so the R4-2 counts are unchanged.
-- The issue goes in first: with the entry first, its trigger opens a fresh issue and the backdated insert is dropped.
select pg_temp.iss('CVE-2026-92134', 'u21v', 'r3keepstr', 'unmapped_product', interval '3 hours');
select pg_temp.ent('CVE-2026-92134', 'cna', 'u21v', 'r3keepstr');

select is(pg_temp.product_of('CVE-2026-92130') || '|' || pg_temp.product_of('CVE-2026-92131') || '|' || pg_temp.open_n('CVE-2026-92130') || '|' || pg_temp.open_n('CVE-2026-92131'),
  pg_temp.pid('u21p1') || '|null|0|1', 'R3-setup the simulated drift is in place before the sweep');

-- R4-2: expected counts are concrete, not recomputed with refresh_status's own query. Open
-- unmapped_product issues over 24 h before the sweep: the P8 one (no entries, an orphan) and
-- the two 3-day-old orphans above = 3. The issue the sweep opens for 92130 is first seen now,
-- and the 92131 issue is also new, so neither counts; every old one is an orphan the sweep resolves = 0.
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
select is(pg_temp.val('select unmapped_over_24h::text from public.ops_status'), '3',
  'R4-2a before the sweep unmapped_over_24h counts the three open issues older than 24 hours (P8 and both orphans)');

select pg_temp.clear_jobs();
select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'R3-1 ops.alias_reconcile() runs');

select is(pg_temp.product_of('CVE-2026-92130'), 'null', 'R3-1a1 reconcile unmaps an entry left mapped to a deleted alias');
select is(pg_temp.open_n('CVE-2026-92130'), 1, 'R3-1a2 and opens exactly one unmapped_product issue for it');
select is(pg_temp.product_of('CVE-2026-92131'), pg_temp.pid('u21q1')::text, 'R3-1b1 reconcile maps an entry left null while an alias exists');
select is(pg_temp.open_n('CVE-2026-92131'), 0, 'R3-1b2 and resolves its open issue');

-- R6-1: the drain runs last, so this same sweep turns its own drift fixes into jobs
select is(pg_temp.jobs_n('u21v'), 1, 'R6-1a the first sweep already queued one pending publish_vendor job for u21v (drain after steps 1-3)');
select is(pg_temp.jobs_n('u21w'), 1, 'R6-1b and one for u21w');
select is(pg_temp.val('select count(*)::text from ops.alias_publish_queue'), '0', 'R6-1c and left the queue empty');

select is(pg_temp.open_n('CVE-2026-92132'), 0, 'R3-2a an open issue for a product string the record no longer has is resolved');
select is(pg_temp.open_n('CVE-2026-92133'), 0, 'R3-2b an open issue for a record with no entries is resolved');
select ok((select count(*) = 1 and bool_and(first_seen_at < now() - interval '2 hours')
             from public.ingest_issues
            where cve_id = 'CVE-2026-92134' and kind = 'unmapped_product' and resolved_at is null),
  'R3-2c the sweep keeps one open issue for a still-unmapped entry and does not reset its first_seen_at');

select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
select is(pg_temp.val('select unmapped_over_24h::text from public.ops_status'), '0',
  'R4-2b after the sweep unmapped_over_24h is 0: the resolved orphans no longer count and the newly opened issues are under 24 hours old');

-- R4-5: the sweep records its success, refresh_status copies it
select ok(pg_temp.val($q$select (alias_reconcile_last_ok_at >= now() and alias_reconcile_last_ok_at <= clock_timestamp())::text
                          from public.ops_status$q$) = 'true',
  'R4-5a after a successful sweep and a refresh, ops_status.alias_reconcile_last_ok_at is the time of the sweep');

-- R3-1a3/b3 (R5-1): the sweep's drift fixes reach the queue, not jobs under entry locks; the drain
-- (step 4, last) turns them into one job per vendor. After one more sweep each vendor still has exactly
-- one pending job (no duplicate). This sweep also settles the queue for R3-3.
select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'R3-1c a second sweep runs after the drift fixes');
select is(pg_temp.jobs_n('u21v'), 1, 'R3-1a3 the drift fix for vendor u21v ends as exactly one pending publish_vendor job');
select is(pg_temp.jobs_n('u21w'), 1, 'R3-1b3 the drift fix for vendor u21w ends as exactly one pending publish_vendor job');
select is(pg_temp.val('select count(*)::text from ops.alias_publish_queue'), '0', 'R3-1d and the queue is empty after it');

-- R3-3: idempotent on consistent data
select pg_temp.clear_jobs();
create temp table r3_before on commit drop as
select id, product_id, ctid::text as ct from public.affected_entries;
create temp table r3_second on commit drop as
select pg_temp.val('select ops.alias_reconcile()::text') as s;
select ok((select s ~ '^\{' and not exists (select 1 from jsonb_each_text(s::jsonb) where value <> '0') from r3_second),
  'R3-3a a second run returns a summary with every count 0');
select is((select count(*)::int from public.jobs where kind = 'publish_vendor'), 0, 'R3-3b and queues no job');
select is((select count(*)::int from public.affected_entries a join r3_before b using (id)
            where a.product_id is not distinct from b.product_id and a.ctid::text = b.ct),
  (select count(*)::int from r3_before), 'R3-3c and leaves every entry row untouched');

-- R3-4: scheduled
select is((select schedule from cron.job where jobname = 'alias-reconcile'), '*/15 * * * *', 'R3-4a cron job alias-reconcile runs every 15 minutes');
select ok(coalesce((select command ~ 'ops\.alias_reconcile\(\)' from cron.job where jobname = 'alias-reconcile'), false),
  'R3-4b and calls ops.alias_reconcile()');
select is((select username from cron.job where jobname = 'alias-reconcile'), 'postgres',
  'R3-4c the cron job runs as postgres');

-- R3-5: not callable from the API roles
select is(pg_temp.attempt('anon', 'select ops.alias_reconcile()'), '42501', 'R3-5a anon cannot execute ops.alias_reconcile()');
select is(pg_temp.attempt('authenticated', 'select ops.alias_reconcile()'), '42501', 'R3-5b authenticated cannot execute it');
select is(pg_temp.attempt('service_role', 'select ops.alias_reconcile()'), '42501', 'R3-5c service_role cannot execute it');
select ok(not has_function_privilege('service_role', 'ops.alias_reconcile()', 'execute'),
  'R3-5d service_role has no execute privilege on ops.alias_reconcile()');

-- ---------------------------------- R5-1 alias changes queue, the sweep publishes
-- The alias trigger path never inserts into jobs (a seed vs ingest deadlock on pending job rows);
-- it appends to ops.alias_publish_queue and the sweep turns the queue into jobs.

select pg_temp.ent('CVE-2026-92140', 'cna', 'u21v', 'r5astr');
select pg_temp.clear_jobs();
select pg_temp.alias('u21v', 'r5astr', 'u21p1');
select is(pg_temp.queue_n('u21v'), '1', 'R5-1a1 an alias insert writes one ops.alias_publish_queue row for its vendor');
select is((select count(*)::int from public.jobs where kind = 'publish_vendor'), 0, 'R5-1a2 and no jobs row');

select pg_temp.clear_jobs();
delete from public.product_aliases where source = 'cna' and product_string = 'r5astr' and vendor_id = pg_temp.vid('u21v');
select is(pg_temp.queue_n('u21v'), '1', 'R5-1b1 an alias delete writes one queue row for its vendor');
select is((select count(*)::int from public.jobs where kind = 'publish_vendor'), 0, 'R5-1b2 and no jobs row');

-- the sweep: 2 queue rows for u21v and 1 for u21w become exactly 2 pending jobs and an empty queue
select pg_temp.clear_jobs();
select 'queue: ' || pg_temp.state($q$insert into ops.alias_publish_queue (vendor_id) values (pg_temp.vid('u21v')), (pg_temp.vid('u21v')), (pg_temp.vid('u21w'))$q$);
select is(pg_temp.val('select count(*)::text from ops.alias_publish_queue'), '3', 'R5-1c0 three queue rows are in place before the sweep');
select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'R5-1c1 the sweep runs');
select is(pg_temp.jobs_n('u21v'), 1, 'R5-1c2 two queue rows for one vendor become one pending publish_vendor job');
select is(pg_temp.jobs_n('u21w'), 1, 'R5-1c3 and one queue row for another becomes one job');
select is((select count(*)::int from public.jobs where kind = 'publish_vendor' and status = 'pending'), 2, 'R5-1c4 exactly 2 pending publish_vendor jobs in total');
select is(pg_temp.val('select count(*)::text from ops.alias_publish_queue'), '0', 'R5-1c5 and the queue is empty');

delete from public.jobs where kind = 'publish_vendor';
select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'R5-1d1 a second sweep runs');
select is((select count(*)::int from public.jobs where kind = 'publish_vendor'), 0, 'R5-1d2 and queues nothing');

select is(pg_temp.val($q$select relrowsecurity::text from pg_class where oid = 'ops.alias_publish_queue'::regclass$q$), 'true',
  'R5-1e1 ops.alias_publish_queue has row-level security on');
select is(pg_temp.val($q$select count(*)::text from unnest(array['anon', 'authenticated']) r,
                          unnest(array['select', 'insert', 'update', 'delete', 'truncate', 'references', 'trigger']) p
                         where has_table_privilege(r, 'ops.alias_publish_queue', p)$q$), '0',
  'R5-1e2 and anon and authenticated have no privilege on it');

-- ------------------------- R5-2 an issue whose only matching entry has vendor_id null
-- No alias can ever fix such an entry (aliases match entries with the alias's vendor_id), so the
-- issue is an orphan and the sweep resolves it.

insert into public.cve_records (cve_id, in_scope, raw, raw_sha256) values ('CVE-2026-92141', 'since_2024', '{}'::jsonb, repeat('a', 64));
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
values ('CVE-2026-92141', 'cna', 'U21V', 'r5nullp', null, '[]'::jsonb, 'u21', repeat('b', 64));
select pg_temp.iss('CVE-2026-92141', 'u21v', 'r5nullp', 'unmapped_product', interval '2 days');
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
create temp table r5_base on commit drop as
select pg_temp.val('select unmapped_over_24h::text from public.ops_status') as n;
select is(pg_temp.open_n('CVE-2026-92141'), 1, 'R5-2a0 the issue is open before the sweep');

select is(pg_temp.state('select ops.alias_reconcile()'), 'ok', 'R5-2a1 the sweep runs');
select is(pg_temp.open_n('CVE-2026-92141'), 0, 'R5-2a the open issue whose only matching entry has vendor_id null is resolved');
select 'refresh: ' || pg_temp.state('select ops.refresh_status()');
select is(pg_temp.val('select unmapped_over_24h::text from public.ops_status'),
  (select case when n ~ '^[0-9]+$' then (n::int - 1)::text else 'base unreadable: ' || n end from r5_base),
  'R5-2b unmapped_over_24h no longer counts it after the sweep and a refresh');

-- ------------------------------------------------- N7 deny by default

select ok((select count(*) from pg_trigger where tgrelid = 'public.product_aliases'::regclass and not tgisinternal) >= 1,
  'N7a product_aliases has a trigger (alias changes drive resolution)');
select ok((select count(*) from pg_trigger where tgrelid = 'public.affected_entries'::regclass and not tgisinternal) >= 1,
  'N7b affected_entries has a trigger (the race fix)');
select is(
  (select count(*)::int from pg_proc p
    where p.pronamespace in ('public'::regnamespace, 'ops'::regnamespace)
      and p.prosrc ~ '(unmapped_product|product_aliases)'
      and (has_function_privilege('anon', p.oid, 'execute') or has_function_privilege('authenticated', p.oid, 'execute'))),
  0, 'N7c no function that touches aliases or unmapped issues is executable by anon or authenticated');
select is(pg_temp.attempt('anon', $q$insert into public.product_aliases (vendor_id, product_id, source, product_string)
                                      values (1, 1, 'cna', 'x')$q$), '42501',
  'N7d anon cannot insert an alias (42501)');
select is(pg_temp.attempt('authenticated', 'select 1 from public.affected_entries limit 1'), '42501',
  'N7e authenticated cannot read affected_entries (42501)');

-- R10-1: step 3 opens issues in batches of 500 keys. 1200 unaliased entries with no
-- open issue (own vendor u21z, own CVE ids CVE-2026-93xxxx) span three batches (500,
-- 500, 200); one sweep must open exactly one issue per key, skip none, defer none.
insert into public.vendors (slug, name) values ('u21z', 'U21 Z');
insert into public.cve_records (cve_id, in_scope, raw, raw_sha256)
select 'CVE-2026-93' || lpad(g::text, 4, '0'), 'since_2024', '{}'::jsonb, repeat('a', 64) from generate_series(1, 1200) g;
insert into public.affected_entries (cve_id, container, vendor_raw, product_raw, vendor_id, rules, normalizer_version, entry_sha256)
select 'CVE-2026-93' || lpad(g::text, 4, '0'), 'cna', 'U21Z', 'r10nokey', v.id, '[]'::jsonb, 'u21', repeat('b', 64)
  from generate_series(1, 1200) g cross join public.vendors v where v.slug = 'u21z';
delete from public.ingest_issues where cve_id like 'CVE-2026-93%';
create temp table r10_sweep on commit drop as
select ops.alias_reconcile() as r;

select is((select (r ->> 'issues_opened')::int from r10_sweep), 1200,
  'R10-1a a sweep over 1200 unaliased entries (three batches) reports 1200 issues opened');
select is((select (r ->> 'issues_deferred')::int from r10_sweep), 0, 'R10-1b and defers none');
select is((select count(*)::int from public.ingest_issues
            where kind = 'unmapped_product' and cve_id like 'CVE-2026-93%' and resolved_at is null), 1200,
  'R10-1c 1200 open issues exist, one per entry, none skipped at a batch boundary');
select is((select (count(*) - count(distinct cve_id))::int from public.ingest_issues
            where kind = 'unmapped_product' and cve_id like 'CVE-2026-93%'), 0,
  'R10-1d each key has exactly one issue row (none duplicated)');

-- R3-6: no advisory lock. Transaction locks live until the end of this test, so
-- this covers every entry insert, alias change, ingest write and seed above.
select is((select count(*)::int from pg_locks where locktype = 'advisory' and pid = pg_backend_pid()), 0,
  'R3-6 no advisory lock was taken by any entry write, alias change, ingest write or seed in this transaction');

select * from finish();
rollback;
