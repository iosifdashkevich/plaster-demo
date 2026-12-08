-- PLASTER PARTNERS: require both signed agreements before disclosing a lead to a construction company.
-- Additive migration. Apply to the configured PostgreSQL database before deploying the matching API.
-- Ensure the terms table exists even when this migration is applied to a fresh reference database.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null,
  admin_percent numeric(5,2) not null,
  partner_percent numeric(5,2) not null,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount)
);
DO $commission_constraint_update$
DECLARE constraint_row record;
BEGIN
  FOR constraint_row IN
    SELECT conname FROM pg_constraint
    WHERE conrelid = 'deal_commission_terms'::regclass
      AND contype = 'c'
      AND (pg_get_constraintdef(oid) ILIKE '%total_pool_percent%'
        OR pg_get_constraintdef(oid) ILIKE '%admin_percent%'
        OR pg_get_constraintdef(oid) ILIKE '%partner_percent%')
  LOOP
    EXECUTE format('ALTER TABLE deal_commission_terms DROP CONSTRAINT %I', constraint_row.conname);
  END LOOP;
END;
$commission_constraint_update$;
ALTER TABLE deal_commission_terms
  ADD CONSTRAINT deal_commission_pool_range_check CHECK (total_pool_percent BETWEEN 5 AND 8) NOT VALID,
  ADD CONSTRAINT deal_commission_admin_range_check CHECK (admin_percent BETWEEN 3 AND 5) NOT VALID,
  ADD CONSTRAINT deal_commission_partner_range_check CHECK (partner_percent BETWEEN 1 AND 3) NOT VALID,
  ADD CONSTRAINT deal_commission_split_within_pool_check CHECK (round(admin_percent + partner_percent,2) <= round(total_pool_percent,2)) NOT VALID,
  ADD CONSTRAINT deal_commission_admin_amount_check CHECK (round(admin_amount,2)=round(estimate_amount*(total_pool_percent-partner_percent)/100,2)) NOT VALID,
  ADD CONSTRAINT deal_commission_partner_amount_check CHECK (round(partner_amount,2)=round(estimate_amount*partner_percent/100,2)) NOT VALID,
  ADD CONSTRAINT deal_commission_amount_split_check CHECK (round(admin_amount+partner_amount,2)=round(estimate_amount*total_pool_percent/100,2)) NOT VALID;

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
