-- OBEKTIKA: append-only corrections for administrator-verified customer receipts.
-- This migration adds a dormant correction ledger only. Existing financial aggregates
-- intentionally remain unchanged until the API/read-model rollout is completed.
begin;

create table if not exists verified_payment_adjustments (
  adjustment_id uuid primary key default gen_random_uuid(),
  payment_id uuid not null references verified_payments(payment_id) on delete restrict,
  report_id uuid not null references company_deal_reports(report_id) on delete restrict,
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  adjustment_kind text not null check (adjustment_kind in ('refund','reversal')),
  amount numeric(14,2) not null check (amount > 0),
  adjustment_date date not null,
  reference_cipher text,
  reference_hash text,
  reason_cipher text not null,
  idempotency_key text not null,
  created_by text not null,
  created_at timestamptz not null default now(),
  constraint verified_payment_adjustments_idempotency_uidx unique(payment_id,idempotency_key),
  check (
    (adjustment_kind='refund'
      and length(trim(coalesce(reference_cipher,'')))>0
      and length(trim(coalesce(reference_hash,'')))>0)
    or
    (adjustment_kind='reversal'
      and reference_cipher is null
      and reference_hash is null)
  ),
  check (length(trim(reason_cipher))>0),
  check (length(trim(idempotency_key))>0),
  check (length(trim(created_by))>0)
);

create unique index if not exists verified_payment_adjustments_company_reference_uidx
  on verified_payment_adjustments(company_id,reference_hash)
  where reference_hash is not null;
create index if not exists verified_payment_adjustments_payment_date_idx
  on verified_payment_adjustments(payment_id,adjustment_date,created_at);
create index if not exists verified_payment_adjustments_lead_date_idx
  on verified_payment_adjustments(lead_id,adjustment_date,created_at);

create or replace function enforce_verified_payment_adjustment_integrity()
returns trigger
language plpgsql
as $verified_payment_adjustment_guard$
declare
  v_payment record;
  v_adjusted numeric(14,2);
  v_today_moscow date;
begin
  if length(trim(coalesce(new.reason_cipher,'')))=0
     or length(trim(coalesce(new.idempotency_key,'')))=0
     or length(trim(coalesce(new.created_by,'')))=0 then
    raise exception 'VERIFIED_PAYMENT_ADJUSTMENT_METADATA_REQUIRED';
  end if;

  if new.adjustment_kind='refund'
     and (length(trim(coalesce(new.reference_cipher,'')))=0
       or length(trim(coalesce(new.reference_hash,'')))=0) then
    raise exception 'VERIFIED_PAYMENT_REFUND_REFERENCE_REQUIRED';
  end if;
  if new.adjustment_kind='reversal'
     and (new.reference_cipher is not null or new.reference_hash is not null) then
    raise exception 'VERIFIED_PAYMENT_REVERSAL_MUST_NOT_HAVE_BANK_REFERENCE';
  end if;

  v_today_moscow := (now() at time zone 'Europe/Moscow')::date;
  if new.adjustment_date>v_today_moscow then
    raise exception 'VERIFIED_PAYMENT_ADJUSTMENT_DATE_IN_FUTURE';
  end if;

  -- Serialize every correction against the same source payment. Lock the owning
  -- lead first, matching the financial write paths, then lock the source row.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'VERIFIED_PAYMENT_ADJUSTMENT_LEAD_NOT_FOUND';
  end if;

  if new.reference_hash is not null and exists(
    select 1 from verified_payments p
     where p.company_id=new.company_id and p.reference_hash=new.reference_hash
  ) then
    raise exception 'VERIFIED_PAYMENT_ADJUSTMENT_REFERENCE_ALREADY_REGISTERED';
  end if;

  select payment_id,report_id,lead_id,company_id,partner_id,amount
    into v_payment
    from verified_payments
   where payment_id=new.payment_id
   for update;

  if not found
     or v_payment.report_id is distinct from new.report_id
     or v_payment.lead_id is distinct from new.lead_id
     or v_payment.company_id is distinct from new.company_id
     or v_payment.partner_id is distinct from new.partner_id then
    raise exception 'VERIFIED_PAYMENT_ADJUSTMENT_SOURCE_SCOPE_MISMATCH';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into v_adjusted
    from verified_payment_adjustments
   where payment_id=new.payment_id;

  if v_adjusted+new.amount>v_payment.amount then
    raise exception 'VERIFIED_PAYMENT_ADJUSTMENT_EXCEEDS_SOURCE';
  end if;

  return new;
end;
$verified_payment_adjustment_guard$;

drop trigger if exists verified_payment_adjustment_integrity_guard on verified_payment_adjustments;
create trigger verified_payment_adjustment_integrity_guard
before insert on verified_payment_adjustments
for each row execute function enforce_verified_payment_adjustment_integrity();

create or replace function prevent_verified_payment_adjustment_mutation()
returns trigger
language plpgsql
as $verified_payment_adjustment_immutable$
begin
  raise exception 'VERIFIED_PAYMENT_ADJUSTMENT_IMMUTABLE';
end;
$verified_payment_adjustment_immutable$;

drop trigger if exists verified_payment_adjustment_immutable on verified_payment_adjustments;
create trigger verified_payment_adjustment_immutable
before update or delete on verified_payment_adjustments
for each row execute function prevent_verified_payment_adjustment_mutation();


-- Keep bank references unique across both the original receipt ledger and its
-- correction ledger. The original verified-payment trigger already serializes
-- on the owning report/lead before this cross-ledger check.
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

  if exists(
    select 1 from verified_payment_adjustments a
     where a.company_id=new.company_id and a.reference_hash=new.reference_hash
  ) then
    raise exception 'VERIFIED_PAYMENT_REFERENCE_ALREADY_USED_BY_ADJUSTMENT';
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

commit;
