-- OBEKTIKA: one active company-transfer consent per lead and exact recipient.
-- Fail closed rather than silently revoking or rewriting historical consent evidence.
do $$
begin
  if exists (
    select 1
    from consent_records
    where purpose='company_transfer' and status='active'
    group by lead_id,company_id
    having count(*)>1
  ) then
    raise exception 'CONSENT_DUPLICATE_ACTIVE_COMPANY_TRANSFER';
  end if;
end
$$;

create unique index if not exists consent_records_one_active_company_transfer_idx
  on consent_records(lead_id,company_id)
  where purpose='company_transfer' and status='active';
