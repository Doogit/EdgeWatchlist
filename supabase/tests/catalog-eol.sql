-- U3.9 catalog end-of-life columns (pgTAP, run by `supabase test db`). Written
-- before the code (CI plan 4a): migration 0020 is the thing under test.
--   * products.trains jsonb (a JSON array or null) and products.upgrade_url text;
--     vendors.hosts text[] and vendors.hardware_eol_url text; all nullable, as
--     the seven vendor files carry none yet (U3.10 adds them).
--   * deny by default still holds (rule 4, D-42): anon and authenticated cannot
--     read products or vendors, any column of them, or call seed_catalog; RLS
--     stays on with no policies.
--   * seed_catalog stays SECURITY DEFINER with an empty search_path, execute for
--     service_role only.
-- The seed's writes are specified in scripts/test/db/seed-catalog.db.ts.
-- One transaction, rolled back.

begin;

create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(28);

-- Runs one statement as role r and returns its SQLSTATE, or 'ok' if it ran.
create function pg_temp.attempt(r text, q text) returns text
language plpgsql as $$
declare
  state text := 'ok';
begin
  execute format('set local role %I', r);
  begin
    execute q;
  exception when others then
    state := sqlstate;
  end;
  execute 'reset role';
  return state;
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

-- ------------------------------------------------------------------ columns

select col_type_is('public', 'products', 'trains', 'jsonb', 'products.trains is jsonb');
select col_is_null('public', 'products', 'trains', 'products.trains is nullable');
select col_type_is('public', 'products', 'upgrade_url', 'text', 'products.upgrade_url is text');
select col_is_null('public', 'products', 'upgrade_url', 'products.upgrade_url is nullable');
select col_type_is('public', 'vendors', 'hosts', 'text[]', 'vendors.hosts is text[]');
select col_is_null('public', 'vendors', 'hosts', 'vendors.hosts is nullable');
select col_type_is('public', 'vendors', 'hardware_eol_url', 'text', 'vendors.hardware_eol_url is text');
select col_is_null('public', 'vendors', 'hardware_eol_url', 'vendors.hardware_eol_url is nullable');

-- ------------------------------------------------- trains holds an array only

insert into public.vendors (slug, name) values ('u39-eol', 'U3.9 test vendor');
insert into public.products (vendor_id, slug, name)
select id, 'u39-os', 'U3.9 test product' from public.vendors where slug = 'u39-eol';

select is(pg_temp.state($q$update public.products set trains = '[{"train": "*", "eol_date": null, "status": "unknown", "source_url": null, "as_of": "2026-12-01"}]'::jsonb where slug = 'u39-os'$q$),
  'ok', 'trains accepts a JSON array');
select is(pg_temp.state($q$update public.products set trains = '[]'::jsonb where slug = 'u39-os'$q$),
  'ok', 'trains accepts an empty array');
select is(pg_temp.state($q$update public.products set trains = null where slug = 'u39-os'$q$),
  'ok', 'trains accepts null');
select is(pg_temp.state($q$update public.products set trains = '{"train": "7.4"}'::jsonb where slug = 'u39-os'$q$),
  '23514', 'trains refuses a JSON object (check constraint)');
select is(pg_temp.state($q$update public.products set trains = '"7.4"'::jsonb where slug = 'u39-os'$q$),
  '23514', 'trains refuses a JSON string (check constraint)');
select is(pg_temp.state($q$update public.vendors set hosts = array['docs.example.com'], hardware_eol_url = 'https://docs.example.com/eol' where slug = 'u39-eol'$q$),
  'ok', 'vendors takes hosts and hardware_eol_url');

-- ---------------------------------------------------------- deny by default

select ok(not has_table_privilege('anon', 'public.products', 'select')
          and not has_table_privilege('authenticated', 'public.products', 'select'),
  'anon and authenticated have no select on products');
select ok(not has_table_privilege('anon', 'public.vendors', 'select')
          and not has_table_privilege('authenticated', 'public.vendors', 'select'),
  'anon and authenticated have no select on vendors');
select ok(not has_any_column_privilege('anon', 'public.products', 'select, insert, update, references')
          and not has_any_column_privilege('authenticated', 'public.products', 'select, insert, update, references'),
  'anon and authenticated have no column privilege on products');
select ok(not has_any_column_privilege('anon', 'public.vendors', 'select, insert, update, references')
          and not has_any_column_privilege('authenticated', 'public.vendors', 'select, insert, update, references'),
  'anon and authenticated have no column privilege on vendors');
select is(pg_temp.attempt('anon', 'select trains, upgrade_url from public.products'), '42501',
  'anon cannot read products.trains or upgrade_url');
select is(pg_temp.attempt('authenticated', 'select trains, upgrade_url from public.products'), '42501',
  'authenticated cannot read products.trains or upgrade_url');
select is(pg_temp.attempt('anon', 'select hosts, hardware_eol_url from public.vendors'), '42501',
  'anon cannot read vendors.hosts or hardware_eol_url');
select is(pg_temp.attempt('authenticated', 'select hosts, hardware_eol_url from public.vendors'), '42501',
  'authenticated cannot read vendors.hosts or hardware_eol_url');
select ok((select relrowsecurity from pg_class where oid = 'public.products'::regclass)
          and (select relrowsecurity from pg_class where oid = 'public.vendors'::regclass),
  'RLS stays on for products and vendors');
select is((select count(*)::int from pg_policies where schemaname = 'public' and tablename in ('products', 'vendors')),
  0, 'products and vendors have no policies');

-- ------------------------------------------------------------- seed_catalog

select ok((select prosecdef and coalesce(proconfig, '{}') @> array['search_path=""']
             from pg_proc where oid = 'public.seed_catalog(jsonb, text[])'::regprocedure),
  'seed_catalog is SECURITY DEFINER with an empty search_path');
select ok(not has_function_privilege('anon', 'public.seed_catalog(jsonb, text[])', 'execute')
          and not has_function_privilege('authenticated', 'public.seed_catalog(jsonb, text[])', 'execute'),
  'anon and authenticated cannot call seed_catalog');
select ok(has_function_privilege('service_role', 'public.seed_catalog(jsonb, text[])', 'execute'),
  'service_role can call seed_catalog');
select ok((select prosrc like '%''trains''%' and prosrc like '%''hosts''%'
             from pg_proc where oid = 'public.seed_catalog(jsonb, text[])'::regprocedure),
  'seed_catalog reads trains and hosts from the payload (0020)');

select * from finish();
rollback;
