-- U3.11 publish end-of-life fields (pgTAP, run by `supabase test db`). Written before the code (CI plan 4a):
-- migration 0023 is the thing under test.
--   E1 publish_catalog_source returns vendor hosts and hardware_eol_url, product trains and upgrade_url, as stored.
--   E2 each is json null when the column is null.
--   E3 publish_safe_versions_source returns the product's trains (json null when none); known_trains stays [].
--   E4 both stay SECURITY DEFINER with an empty search_path, execute for service_role only (rule 4, D-42).
-- One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(10);

insert into public.vendors (slug, name, hosts, hardware_eol_url)
values ('u311a', 'U311 A', array['www.u311.example', 'support.u311.example'], 'https://support.u311.example/hw'),
       ('u311b', 'U311 B', null, null);
insert into public.products (vendor_id, slug, name, trains, upgrade_url)
select v.id, x.slug, x.name, x.trains::jsonb, x.up
  from public.vendors v,
       (values ('u311a', 'u311a-p1', 'P1',
                '[{"train": "7.4", "eol_date": "2026-01-01", "status": "end_of_life", "source_url": "https://support.u311.example/eol", "as_of": "2026-12-01"}]',
                'https://support.u311.example/upgrade'),
               ('u311a', 'u311a-p2', 'P2',
                '[{"train": "*", "eol_date": null, "status": "unknown", "source_url": null, "as_of": "2026-12-01"}]', null),
               ('u311b', 'u311b-p1', 'P1', null, null)) x (vendor, slug, name, trains, up)
 where v.slug = x.vendor;

create temp table t_cat as
select v from jsonb_array_elements(public.publish_catalog_source() -> 'vendors') v where v ->> 'slug' like 'u311%';

select is((select v -> 'hosts' from t_cat where v ->> 'slug' = 'u311a'),
  '["www.u311.example", "support.u311.example"]'::jsonb, 'E1 vendor hosts');
select is((select v ->> 'hardware_eol_url' from t_cat where v ->> 'slug' = 'u311a'),
  'https://support.u311.example/hw', 'E1 vendor hardware_eol_url');
select is((select p -> 'trains' from t_cat, jsonb_array_elements(v -> 'products') p where p ->> 'slug' = 'u311a-p1'),
  '[{"train": "7.4", "eol_date": "2026-01-01", "status": "end_of_life", "source_url": "https://support.u311.example/eol", "as_of": "2026-12-01"}]'::jsonb,
  'E1 product trains as stored');
select is((select p ->> 'upgrade_url' from t_cat, jsonb_array_elements(v -> 'products') p where p ->> 'slug' = 'u311a-p1'),
  'https://support.u311.example/upgrade', 'E1 product upgrade_url');
select is((select (v -> 'hosts') = 'null'::jsonb and (v -> 'hardware_eol_url') = 'null'::jsonb from t_cat where v ->> 'slug' = 'u311b'),
  true, 'E2 a vendor with no hosts or hardware_eol_url gives json null for both keys');
select is((select (p -> 'trains') = 'null'::jsonb and (p -> 'upgrade_url') = 'null'::jsonb
             from t_cat, jsonb_array_elements(v -> 'products') p where p ->> 'slug' = 'u311b-p1'),
  true, 'E2 a product with no trains or upgrade_url gives json null for both keys');

select is(public.publish_safe_versions_source('u311a-p2') -> 'trains',
  '[{"train": "*", "eol_date": null, "status": "unknown", "source_url": null, "as_of": "2026-12-01"}]'::jsonb,
  'E3 the product''s trains');
select is(public.publish_safe_versions_source('u311b-p1') -> 'trains', 'null'::jsonb, 'E3 no trains: json null');
select is(public.publish_safe_versions_source('u311a-p1') -> 'known_trains', '[]'::jsonb, 'E3 known_trains unchanged');

select is((select count(*)::int from pg_catalog.pg_proc f
            where f.oid in ('public.publish_catalog_source()'::regprocedure, 'public.publish_safe_versions_source(text)'::regprocedure)
              and f.prosecdef and f.proconfig @> array['search_path=""']
              and has_function_privilege('service_role', f.oid, 'execute')
              and not has_function_privilege('anon', f.oid, 'execute')
              and not has_function_privilege('authenticated', f.oid, 'execute')),
  2, 'E4 both RPCs: security definer, empty search_path, service_role only');

select * from finish();
rollback;
