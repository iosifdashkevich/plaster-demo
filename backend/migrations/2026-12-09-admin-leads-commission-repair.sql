-- OBEKTIKA / PLASTER PARTNERS production additive repair
-- Safe, additive migration: does not drop tables, columns, or business rows.
-- Run only against the existing application PostgreSQL database after backup.
-- Prerequisites: baseline schema (users, partners, companies, leads, audit_log) is deployed.

begin;

-- Company report submissions and verified customer payments.
create table if not exists company_deal_reports (
  report_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  contacted_at timestamptz,
  estimate_amount numeric(14,2) check (estimate_amount is null or estimate_amount >= 0),
  contract_amount numeric(14,2) check (contract_amount is null or contract_amount >= 0),
  payment_amount numeric(14,2) check (payment_amount is null or payment_amount >= 0),
  payment_date date,
  note_cipher text,
  review_status text not null default 'pending_review' check (review_status in ('pending_review','confirmed','disputed')),
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  check (contacted_at is not null or estimate_amount is not null or contract_amount is not null or payment_amount is not null or note_cipher is not null)
);
alter table company_deal_reports add column if not exists review_note_cipher text;
create index if not exists company_deal_reports_company_date_idx on company_deal_reports(company_id,created_at desc);
create index if not exists company_deal_reports_lead_date_idx on company_deal_reports(lead_id,created_at desc);
create index if not exists company_deal_reports_review_idx on company_deal_reports(review_status,created_at);

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then raise exception 'COMPANY_DEAL_REPORT_DELETE_FORBIDDEN'; end if;
  if row(new.lead_id,new.company_id,new.partner_id,new.contacted_at,new.estimate_amount,
         new.contract_amount,new.payment_amount,new.payment_date,new.note_cipher,new.created_at)
     is distinct from
     row(old.lead_id,old.company_id,old.partner_id,old.contacted_at,old.estimate_amount,
         old.contract_amount,old.payment_amount,old.payment_date,old.note_cipher,old.created_at) then
    raise exception 'COMPANY_DEAL_REPORT_FACTS_IMMUTABLE';
  end if;
  return new;
end;
$$;
drop trigger if exists company_deal_report_facts_immutable on company_deal_reports;
create trigger company_deal_report_facts_immutable
before update or delete on company_deal_reports
for each row execute function protect_company_deal_report_facts();

create table if not exists verified_payments (
  payment_id uuid primary key default gen_random_uuid(),
  report_id uuid not null references company_deal_reports(report_id) on delete restrict,
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null,
  created_by text not null,
  created_at timestamptz not null default now(),
  unique(company_id,reference_hash)
);
create index if not exists verified_payments_lead_date_idx on verified_payments(lead_id,payment_date desc);
create index if not exists verified_payments_report_idx on verified_payments(report_id,created_at desc);

create or replace function prevent_verified_payment_mutation() returns trigger
language plpgsql as $payment_guard$
begin
  if tg_op='DELETE' then raise exception 'VERIFIED_PAYMENT_DELETE_FORBIDDEN'; end if;
  raise exception 'VERIFIED_PAYMENT_IMMUTABLE';
end;
$payment_guard$;
drop trigger if exists verified_payment_immutable on verified_payments;
create trigger verified_payment_immutable before update or delete on verified_payments
for each row execute function prevent_verified_payment_mutation();

-- Required before admin leads can check whether both contracts were recorded.
create table if not exists lead_contract_clearances (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  platform_contract_number text not null,
  platform_contract_date date not null,
  partner_contract_number text not null,
  partner_contract_date date not null,
  recorded_by text not null,
  recorded_at timestamptz not null default now(),
  check (length(trim(platform_contract_number)) > 0),
  check (length(trim(partner_contract_number)) > 0)
);
create index if not exists lead_contract_clearances_recorded_idx on lead_contract_clearances(recorded_at desc);

-- Commission terms and immutable payout ledger.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2) not null check (admin_percent between 3 and 5),
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (round(admin_percent + partner_percent,2)<=round(total_pool_percent,2)),
  check (round(admin_amount,2)=round(estimate_amount*(total_pool_percent-partner_percent)/100,2)),
  check (round(partner_amount,2)=round(estimate_amount*partner_percent/100,2)),
  check (round(admin_amount+partner_amount,2)=round(estimate_amount*total_pool_percent/100,2))
);
create index if not exists deal_commission_terms_partner_idx on deal_commission_terms(partner_id,confirmed_at desc);

create table if not exists commission_payments (
  commission_payment_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  payment_kind text not null check (payment_kind in ('admin_single','partner_first','partner_second')),
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null,
  recorded_by text not null,
  recorded_at timestamptz not null default now(),
  unique(lead_id,payment_kind),
  unique(reference_hash)
);
create index if not exists commission_payments_partner_idx on commission_payments(partner_id,payment_date desc);
create index if not exists commission_payments_lead_idx on commission_payments(lead_id,payment_date desc);

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if exists(select 1 from commission_payments where lead_id=old.lead_id) then
    if row(new.estimate_amount,new.total_pool_percent,new.admin_percent,new.partner_percent,new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.estimate_amount,old.total_pool_percent,old.admin_percent,old.partner_percent,old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_PAYMENT';
    end if;
  end if;
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

commit;
