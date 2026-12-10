-- OBEKTIKA: company report review is a one-way administrative decision.
-- Once confirmed/disputed, the review state and reviewer metadata are immutable.
-- This prevents direct SQL changes from reclassifying a report after verified receipts
-- have been recorded against it.
begin;

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
begin
  if tg_op = 'DELETE' then
    raise exception 'COMPANY_DEAL_REPORT_DELETE_FORBIDDEN';
  end if;

  if row(new.lead_id,new.company_id,new.partner_id,new.contacted_at,new.estimate_amount,
         new.contract_amount,new.payment_amount,new.payment_date,new.note_cipher,new.created_at)
     is distinct from
     row(old.lead_id,old.company_id,old.partner_id,old.contacted_at,old.estimate_amount,
         old.contract_amount,old.payment_amount,old.payment_date,old.note_cipher,old.created_at) then
    raise exception 'COMPANY_DEAL_REPORT_FACTS_IMMUTABLE';
  end if;

  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;

  return new;
end;
$company_report_guard$;

drop trigger if exists company_deal_report_facts_immutable on company_deal_reports;
create trigger company_deal_report_facts_immutable
before update or delete on company_deal_reports
for each row execute function protect_company_deal_report_facts();

commit;
