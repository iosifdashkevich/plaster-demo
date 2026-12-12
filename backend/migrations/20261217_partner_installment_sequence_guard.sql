-- Require the first partner commission installment before the second can be recorded.
-- The lead row lock serializes direct SQL inserts with the repository payout workflow.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard
before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();
