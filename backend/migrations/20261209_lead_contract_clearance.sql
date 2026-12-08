-- PLASTER PARTNERS: require both signed agreements before disclosing a lead to a construction company.
-- Additive migration. Apply to the configured PostgreSQL database before deploying the matching API.
-- Update existing commission constraints to the approved 5–8% pool and 3–5% / 1–2% split.
DO $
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
END $;
ALTER TABLE deal_commission_terms
  ADD CONSTRAINT deal_commission_pool_range_check CHECK (total_pool_percent BETWEEN 5 AND 8),
  ADD CONSTRAINT deal_commission_admin_range_check CHECK (admin_percent BETWEEN 3 AND 5),
  ADD CONSTRAINT deal_commission_partner_range_check CHECK (partner_percent BETWEEN 1 AND 2),
  ADD CONSTRAINT deal_commission_split_within_pool_check CHECK (round(admin_percent + partner_percent,2) <= round(total_pool_percent,2)),
  ADD CONSTRAINT deal_commission_amount_split_check CHECK (round(admin_amount+partner_amount,2)=round(estimate_amount*(admin_percent+partner_percent)/100,2));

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
