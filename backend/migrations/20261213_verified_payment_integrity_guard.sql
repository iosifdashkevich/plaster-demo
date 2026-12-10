-- OBEKTIKA: enforce verified customer-payment integrity at the database layer.
-- Future inserts are checked against the confirmed company report and approved contract.
-- Existing payment history is not rewritten or deleted.
begin;

create or replace function enforce_verified_payment_integrity() returns trigger
language plpgsql as $verified_payment_guard$
declare
  v_report record;
  v_report_paid numeric(14,2);
  v_lead_paid numeric(14,2);
begin
  if length(trim(coalesce(new.reference_hash,'')))=0 or length(trim(coalesce(new.reference_cipher,'')))=0 then
    raise exception 'VERIFIED_PAYMENT_REFERENCE_REQUIRED';
  end if;

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
  select r.report_id,r.lead_id,r.company_id,r.partner_id,r.payment_amount,
         r.contract_amount,r.review_status,l.contract_amount as approved_contract
    into v_report
    from company_deal_reports r
    join leads l on l.lead_id=r.lead_id
                and l.company_id=r.company_id
                and l.partner_id=r.partner_id
   where r.report_id=new.report_id
     and r.lead_id=new.lead_id
     and r.company_id=new.company_id
     and r.partner_id=new.partner_id
   for update of r,l;

  if not found then
    raise exception 'VERIFIED_PAYMENT_REPORT_SCOPE_MISMATCH';
  end if;
  if v_report.review_status<>'confirmed' then
    raise exception 'VERIFIED_PAYMENT_REPORT_NOT_CONFIRMED';
  end if;
  if coalesce(v_report.payment_amount,0)<=0 then
    raise exception 'VERIFIED_PAYMENT_REPORT_HAS_NO_PAYMENT';
  end if;
  if v_report.approved_contract<=0
     or v_report.contract_amount is distinct from v_report.approved_contract then
    raise exception 'VERIFIED_PAYMENT_CONTRACT_MISMATCH';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2) into v_report_paid
    from verified_payments where report_id=new.report_id;
  if v_report_paid+new.amount>v_report.payment_amount then
    raise exception 'VERIFIED_PAYMENT_EXCEEDS_REPORT_AMOUNT';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2) into v_lead_paid
    from verified_payments where lead_id=new.lead_id;
  if v_lead_paid+new.amount>v_report.approved_contract then
    raise exception 'VERIFIED_PAYMENT_EXCEEDS_APPROVED_CONTRACT';
  end if;

  return new;
end;
$verified_payment_guard$;

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();


commit;
