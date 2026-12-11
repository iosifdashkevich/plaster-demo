-- OBEKTIKA: independently enforce commission payout eligibility and exact amounts in PostgreSQL.
-- Additive guard for new rows only. Existing payout history is not modified.
begin;

create or replace function enforce_commission_payout_integrity()
returns trigger
language plpgsql
as $commission_payout_guard$
declare
  v_terms record;
  v_lead record;
  v_customer_paid numeric(14,2);
  v_expected numeric(14,2);
  v_today_moscow date;
  v_first_exists boolean;
begin
  if length(trim(coalesce(new.reference_hash,'')))=0
     or length(trim(coalesce(new.reference_cipher,'')))=0 then
    raise exception 'COMMISSION_PAYMENT_REFERENCE_REQUIRED';
  end if;

  -- Serialize all payout kinds for a lead and match the API lock order.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,admin_amount,partner_amount,customer_advance_required,
         contract_signed_at,object_accepted_at
    into v_terms
    from deal_commission_terms
   where lead_id=new.lead_id
   for update;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;

  if new.partner_id is distinct from v_terms.partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;

  select status,contract_amount into v_lead
    from leads where lead_id=new.lead_id;

  v_today_moscow := (now() at time zone 'Europe/Moscow')::date;
  if new.payment_date < v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_BACKDATED';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into v_customer_paid
    from verified_payments
   where lead_id=new.lead_id;

  if v_terms.contract_signed_at is null
     or (v_terms.contract_signed_at at time zone 'Europe/Moscow')::date > v_today_moscow
     or v_customer_paid < v_terms.customer_advance_required
     or v_customer_paid <= 0 then
    raise exception 'COMMISSION_PAYMENT_TRIGGER_NOT_MET';
  end if;

  if new.payment_kind='admin_single' then
    v_expected := v_terms.admin_amount;
  elsif new.payment_kind='partner_first' then
    v_expected := round(v_terms.partner_amount*50/100,2);
  elsif new.payment_kind='partner_second' then
    select exists(
      select 1 from commission_payments
       where lead_id=new.lead_id
         and partner_id=new.partner_id
         and payment_kind='partner_first'
    ) into v_first_exists;

    if not v_first_exists then
      raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
    end if;

    if v_terms.object_accepted_at is null
       or (v_terms.object_accepted_at at time zone 'Europe/Moscow')::date > v_today_moscow
       or v_lead.status <> 'paid'
       or coalesce(v_lead.contract_amount,0) <= 0
       or v_customer_paid < v_lead.contract_amount then
      raise exception 'COMMISSION_PAYMENT_TRIGGER_NOT_MET';
    end if;

    v_expected := v_terms.partner_amount-round(v_terms.partner_amount*50/100,2);
  else
    raise exception 'COMMISSION_PAYMENT_KIND_INVALID';
  end if;

  if new.amount is distinct from v_expected then
    raise exception 'COMMISSION_PAYMENT_AMOUNT_MISMATCH';
  end if;

  return new;
end;
$commission_payout_guard$;

drop trigger if exists commission_payout_integrity_guard on commission_payments;
create trigger commission_payout_integrity_guard
before insert on commission_payments
for each row execute function enforce_commission_payout_integrity();

commit;
