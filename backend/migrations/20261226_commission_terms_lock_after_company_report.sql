-- Freeze approved commission terms once the construction company has submitted financial facts.
-- A pending company report is not verified cash, but it is an immutable financial declaration.
begin;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;
