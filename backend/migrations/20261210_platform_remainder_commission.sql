-- Derive the platform share from the approved pool and partner rate.
-- Existing admin_percent values are retained as deprecated history and are not rewritten.
begin;
alter table public.deal_commission_terms
  add column if not exists platform_percent numeric(5,2)
  generated always as (total_pool_percent - partner_percent) stored;
alter table public.deal_commission_terms alter column admin_percent drop not null;
do $migration$
declare constraint_row record;
begin
  for constraint_row in
    select conname from pg_constraint
    where conrelid='public.deal_commission_terms'::regclass
      and contype='c' and pg_get_constraintdef(oid) ilike '%admin_percent%'
  loop
    execute format('alter table public.deal_commission_terms drop constraint %I',constraint_row.conname);
  end loop;
end
$migration$;
alter table public.deal_commission_terms
  add constraint deal_commission_platform_percent_range check (platform_percent between 2 and 7),
  add constraint deal_commission_platform_amount_match check (round(admin_amount,2)=round(estimate_amount*platform_percent/100,2)),
  add constraint deal_commission_partner_amount_match check (round(partner_amount,2)=round(estimate_amount*partner_percent/100,2)),
  add constraint deal_commission_pool_amount_match check (round(admin_amount+partner_amount,2)=round(estimate_amount*total_pool_percent/100,2));
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if exists(select 1 from commission_payments where lead_id=old.lead_id) then
    if row(new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_PAYMENT';
    end if;
  end if;
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  return new;
end;
$terms_guard$;
commit;
