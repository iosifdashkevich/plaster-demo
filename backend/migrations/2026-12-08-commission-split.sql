-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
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
  check (round(admin_amount,2)=round(estimate_amount*total_pool_percent/100,2)-round(estimate_amount*partner_percent/100,2)),
  check (round(partner_amount,2)=round(estimate_amount*partner_percent/100,2)),
  check (round(admin_amount+partner_amount,2)=round(estimate_amount*total_pool_percent/100,2))
);
create index if not exists deal_commission_terms_partner_idx on deal_commission_terms(partner_id,confirmed_at desc);

-- One immutable confirmation per commission obligation: admin paid once; partner in two tranches.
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

-- Protect commission terms from silent edits after any commission transfer was recorded.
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
