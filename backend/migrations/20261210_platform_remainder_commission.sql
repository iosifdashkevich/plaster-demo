-- Derive the platform share from the approved pool and partner rate.
-- Paid historical terms remain immutable, including legacy amounts. Unpaid terms must
-- already match the derived formula before this migration proceeds.
-- The existing enforce_commission_admin_residual trigger validates all new/unpaid terms.
begin;

alter table public.deal_commission_terms
  add column if not exists platform_percent numeric(5,2)
  generated always as (total_pool_percent - partner_percent) stored;

alter table public.deal_commission_terms
  alter column admin_percent drop not null;

do $migration$
declare
  constraint_row record;
  invalid_rows bigint;
begin
  for constraint_row in
    select conname from pg_constraint
    where conrelid='public.deal_commission_terms'::regclass
      and contype='c' and pg_get_constraintdef(oid) ilike '%admin_percent%'
  loop
    execute format('alter table public.deal_commission_terms drop constraint %I',constraint_row.conname);
  end loop;

  -- Historical payouts are immutable and may legitimately reflect the former
  -- contract. Only unpaid terms are required to satisfy the new allocation.
  select count(*) into invalid_rows
  from public.deal_commission_terms t
  where not exists (select 1 from public.commission_payments p where p.lead_id=t.lead_id)
    and (t.platform_percent not between 2 and 7
      or round(t.admin_amount,2) is distinct from round(t.estimate_amount*t.total_pool_percent/100,2)-round(t.estimate_amount*t.partner_percent/100,2)
      or round(t.partner_amount,2) is distinct from round(t.estimate_amount*t.partner_percent/100,2)
      or round(t.admin_amount+t.partner_amount,2) is distinct from round(t.estimate_amount*t.total_pool_percent/100,2));

  if invalid_rows > 0 then
    raise exception 'PLATFORM_REMAINDER_MIGRATION_REQUIRES_RECONCILIATION: % unpaid deal_commission_terms rows do not match the derived platform remainder formula; no data was rewritten',
      invalid_rows;
  end if;

  if not exists(select 1 from pg_constraint where conrelid='public.deal_commission_terms'::regclass and conname='deal_commission_platform_percent_range') then
    alter table public.deal_commission_terms
      add constraint deal_commission_platform_percent_range check (platform_percent between 2 and 7) not valid;
  end if;
end
$migration$;

-- Preserve the existing BEFORE INSERT/UPDATE residual guard installed by
-- 20261209_commission_partner_1_3_admin_residual.sql. It checks amounts for
-- unpaid obligations and deliberately permits immutable paid historical rows.

commit;
