-- OBEKTIKA: partner rate 1–3%; all unused pool percentage is added to the administrator payout.
-- Additive migration for databases where the earlier commission migrations have already run.
-- Historical commission payments are immutable. Existing unpaid terms are recalculated;
-- paid terms are preserved as historical records. New/updated terms enforce this formula.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_partner_range_check,
  drop constraint if exists deal_commission_terms_partner_percent_check,
  drop constraint if exists deal_commission_admin_amount_check,
  drop constraint if exists deal_commission_amount_split_check;

-- Replace any legacy unnamed checks tied to the old administrator amount formula.
do $commission_formula_constraints$
declare constraint_row record;
begin
  for constraint_row in
    select conname
    from pg_constraint
    where conrelid = 'deal_commission_terms'::regclass
      and contype = 'c'
      and (
        (pg_get_constraintdef(oid) ilike '%admin_amount%' and pg_get_constraintdef(oid) ilike '%admin_percent%')
        or pg_get_constraintdef(oid) ilike '%admin_amount%partner_amount%'
      )
  loop
    execute format('alter table deal_commission_terms drop constraint %I', constraint_row.conname);
  end loop;
end;
$commission_formula_constraints$;

alter table deal_commission_terms
  add constraint deal_commission_partner_range_check
    check (partner_percent between 1 and 3) not valid,
  add constraint deal_commission_admin_amount_check
    check (round(admin_amount,2)=round(estimate_amount*(total_pool_percent-partner_percent)/100,2)) not valid,
  add constraint deal_commission_amount_split_check
    check (round(admin_amount+partner_amount,2)=round(estimate_amount*total_pool_percent/100,2)) not valid;

-- Recalculate only deals with no recorded commission transfer. Recorded transfers
-- cannot be altered; their existing amount remains a historical obligation.
update deal_commission_terms t
set admin_amount = round(t.estimate_amount*(t.total_pool_percent-t.partner_percent)/100,2),
    updated_at = now()
where not exists (
  select 1 from commission_payments p where p.lead_id = t.lead_id
);

-- All existing partner rates were within the former 1–2% range, so this is safe to validate.
alter table deal_commission_terms validate constraint deal_commission_partner_range_check;

commit;
