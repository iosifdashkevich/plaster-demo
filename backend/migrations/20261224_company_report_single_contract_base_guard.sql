-- OBEKTIKA: one canonical approved amount for estimate and main contract.
-- Company reports may repeat the canonical value for legacy storage compatibility,
-- but may never submit two different values or redefine the approved base.
begin;

create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;

  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;

  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;

  select l.contract_amount
    into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;

  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;

  return new;
end;
$company_report_amount_guard$;

drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row
execute function enforce_company_report_single_contract_base();

commit;
