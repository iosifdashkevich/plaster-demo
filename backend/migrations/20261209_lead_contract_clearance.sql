-- PLASTER PARTNERS: require both signed agreements before disclosing a lead to a construction company.
-- Additive migration. Apply to the configured PostgreSQL database before deploying the matching API.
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
