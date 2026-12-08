-- PLASTER PARTNERS: approved estimate is the contract amount and commission base.
-- Apply once to the connected PostgreSQL database after reviewing the affected rows.
-- Extra work outside the approved estimate is intentionally excluded.
begin;

-- Preview before running:
-- select l.lead_id, l.contract_amount as old_contract_amount, t.estimate_amount as approved_estimate
-- from leads l join deal_commission_terms t using (lead_id)
-- where l.contract_amount is distinct from t.estimate_amount;

update leads l
set contract_amount = t.estimate_amount,
    updated_at = now()
from deal_commission_terms t
where t.lead_id = l.lead_id
  and t.estimate_amount > 0
  and l.contract_amount is distinct from t.estimate_amount;

commit;
