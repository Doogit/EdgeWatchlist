-- When seed_catalog moves a mapped alias to another vendor (its alias upsert does
-- `on conflict ... do update set vendor_id = excluded.vendor_id`), it returns and
-- queues only the NEW vendor. The old vendor's published file kept the alias's
-- entries until something else changed that vendor.
--
-- An AFTER UPDATE OF vendor_id trigger on public.product_aliases appends the old
-- vendor to ops.alias_publish_queue, so the next alias-reconcile sweep republishes
-- it. seed_catalog is not redefined: its `vendors_queued` result still lists only
-- the new vendor, and the old vendor reaches the queue through this trigger.
-- The trigger inserts into the queue only (never into jobs), like the other alias
-- triggers (0011).

create function ops.product_aliases_old_vendor_trg()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if old.vendor_id is not null and old.vendor_id is distinct from new.vendor_id then
    insert into ops.alias_publish_queue (vendor_id) values (old.vendor_id);
  end if;
  return null;
end;
$$;

revoke all on function ops.product_aliases_old_vendor_trg() from public, anon, authenticated, service_role;

create trigger product_aliases_old_vendor_upd
  after update of vendor_id on public.product_aliases
  for each row
  when (old.vendor_id is not null and old.vendor_id is distinct from new.vendor_id)
  execute function ops.product_aliases_old_vendor_trg();
