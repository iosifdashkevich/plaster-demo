-- OBEKTIKA: keep the canonical lead contract amount tied to the approved estimate.
-- The approved estimate in deal_commission_terms is the sole commission and payment cap.
-- This closes the direct-SQL/API path that could otherwise alter leads.contract_amount
-- independently after commission terms had been approved.
begin;

create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount
    into approved_estimate
    from deal_commission_terms
   where lead_id = new.lead_id;

  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;

  return new;
end;
$lead_contract_guard$;

drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row
execute function enforce_lead_commission_contract_amount();

commit;
