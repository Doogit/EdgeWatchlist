-- U1.2 publish_log re-run guard (pgTAP, run by `supabase test db`). One row per
-- record change: (cve_id, upstream_at), where upstream_at is the deltaLog
-- item's dateUpdated. Ingest writes with `on conflict (cve_id, upstream_at) do
-- nothing`, so a re-run of the same delta adds nothing. Each test uses its own
-- cve_id so a failure in one does not move another's count. Rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(6);

-- Runs q and returns its SQLSTATE, or 'ok' if it ran.
create function pg_temp.state(q text) returns text
language plpgsql as $$
begin
  execute q;
  return 'ok';
exception when others then
  return sqlstate;
end;
$$;

-- Runs q, then returns 'ok, <n> rows' for the publish_log rows of the given
-- cve_ids, or q's SQLSTATE if it failed (42P10 while the guard is missing).
create function pg_temp.outcome(q text, ids text[]) returns text
language plpgsql as $$
declare
  s text := pg_temp.state(q);
begin
  if s <> 'ok' then
    return s;
  end if;
  return format('ok, %s rows', (select count(*) from public.publish_log where cve_id = any(ids)));
end;
$$;

-- ------------------------------------------------------------- the guard

-- From the catalog: unique, not partial, exactly (cve_id, upstream_at) in that
-- order, on public.publish_log. to_regclass is null if the index is missing.
select is(
  (select format('%s unique=%s partial=%s (%s)', i.indrelid::regclass, i.indisunique, i.indpred is not null,
                 (select string_agg(a.attname, ', ' order by k.ord)
                    from unnest(i.indkey::int2[]) with ordinality k (attnum, ord)
                    join pg_attribute a on a.attrelid = i.indrelid and a.attnum = k.attnum))
     from pg_index i where i.indexrelid = to_regclass('public.publish_log_change_key')),
  'publish_log unique=t partial=f (cve_id, upstream_at)',
  'P1 publish_log_change_key is a unique, non-partial index on publish_log (cve_id, upstream_at)');

-- ------------------------------------------------------------- behaviour

insert into public.publish_log (cve_id, upstream_at, ingested_at)
values ('CVE-2026-0001', '2026-11-27T04:56:32.627Z', now()),
       ('CVE-2026-0002', '2026-11-27T04:56:32.627Z', now()),
       ('CVE-2026-0003', '2026-11-27T04:56:32.627Z', now()),
       ('CVE-2026-0004', '2026-11-27T04:56:32.627Z', now());

select is(pg_temp.outcome($q$
  insert into public.publish_log (cve_id, upstream_at, ingested_at)
  values ('CVE-2026-0001', '2026-11-27T04:56:32.627Z', now())
  on conflict (cve_id, upstream_at) do nothing
$q$, array['CVE-2026-0001']), 'ok, 1 rows',
  'P2 replaying the same delta with on conflict do nothing leaves exactly one row');

select is(pg_temp.state($q$
  insert into public.publish_log (cve_id, upstream_at, ingested_at)
  values ('CVE-2026-0002', '2026-11-27T04:56:32.627Z', now())
$q$), '23505',
  'N1 a plain second insert of the same (cve_id, upstream_at) fails with 23505');

select is(pg_temp.outcome($q$
  insert into public.publish_log (cve_id, upstream_at, ingested_at)
  values ('CVE-2026-0003', '2026-11-28T09:12:05.114Z', now())
  on conflict (cve_id, upstream_at) do nothing
$q$, array['CVE-2026-0003']), 'ok, 2 rows',
  'P3 the same cve_id with a later upstream_at is logged as a second row');

select is(pg_temp.outcome($q$
  insert into public.publish_log (cve_id, upstream_at, ingested_at)
  values ('CVE-2026-0005', '2026-11-27T04:56:32.627Z', now())
  on conflict (cve_id, upstream_at) do nothing
$q$, array['CVE-2026-0004', 'CVE-2026-0005']), 'ok, 2 rows',
  'P4 a different cve_id with the same upstream_at is logged as a second row');

-- --------------------------------------------------------------- comment

select ok(coalesce(col_description('public.publish_log'::regclass,
            (select attnum from pg_attribute
              where attrelid = 'public.publish_log'::regclass and attname = 'upstream_at')), '')
          like '%dateUpdated%',
  'P5 the comment on publish_log.upstream_at names the deltaLog dateUpdated');

select * from finish();
rollback;
