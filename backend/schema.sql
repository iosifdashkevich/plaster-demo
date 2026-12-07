-- PLASTER PARTNERS: PostgreSQL schema (provider-neutral base)
-- Apply to a NEW project database only after choosing the hosting provider.
-- This migration does not configure authentication, API endpoints, or backups.
-- Do not hard-code final reward rates before PLASTER confirms partner terms.

create extension if not exists pgcrypto;

create table if not exists partners (
  id uuid primary key default gen_random_uuid(),
  auth_subject text unique not null,
  full_name text not null,
  phone_normalized text not null,
  email text,
  city text not null default 'Екатеринбург',
  partner_type text not null check (partner_type in
    ('acceptance_inspector','technical_supervision','real_estate_agent','designer','supplier','other')),
  status text not null default 'pending' check (status in ('pending','approved','blocked')),
  referral_code text not null unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists referrals (
  id uuid primary key default gen_random_uuid(),
  partner_id uuid not null references partners(id) on delete restrict,
  client_name text not null,
  client_phone_normalized text not null,
  client_email text,
  project_city text not null default 'Екатеринбург',
  project_type text not null default 'repair',
  property_or_project text,
  brief text,
  consent_confirmed boolean not null default false,
  consent_recorded_at timestamptz,
  consent_text_version text,
  status text not null default 'new' check (status in
    ('new','checking','duplicate','approved','rejected','transferred','completed')),
  duplicate_of uuid references referrals(id) on delete restrict,
  admin_note text,
  submitted_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  approved_at timestamptz,
  transferred_at timestamptz,
  check (not consent_confirmed or consent_recorded_at is not null)
);

create index if not exists referrals_partner_date_idx
  on referrals(partner_id, submitted_at desc);
create index if not exists referrals_status_date_idx
  on referrals(status, submitted_at desc);
create index if not exists referrals_phone_idx
  on referrals(client_phone_normalized);

create table if not exists referral_status_events (
  id uuid primary key default gen_random_uuid(),
  referral_id uuid not null references referrals(id) on delete restrict,
  old_status text,
  new_status text not null,
  actor_subject text not null,
  note text,
  created_at timestamptz not null default now()
);

create index if not exists referral_events_idx
  on referral_status_events(referral_id, created_at);

create table if not exists rewards (
  id uuid primary key default gen_random_uuid(),
  referral_id uuid not null unique references referrals(id) on delete restrict,
  partner_id uuid not null references partners(id) on delete restrict,
  status text not null default 'pending' check (status in
    ('pending','confirmed','payable','paid','cancelled')),
  calculation_base numeric(14,2),
  rate_percent numeric(5,2),
  amount numeric(14,2),
  currency char(3) not null default 'RUB',
  terms_version text,
  confirmed_by text,
  confirmed_at timestamptz,
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  check (calculation_base is null or calculation_base >= 0),
  check (rate_percent is null or rate_percent >= 0),
  check (amount is null or amount >= 0)
);

create index if not exists rewards_partner_status_idx
  on rewards(partner_id, status, created_at desc);

create table if not exists audit_log (
  id uuid primary key default gen_random_uuid(),
  actor_subject text not null,
  action text not null,
  entity_type text not null,
  entity_id uuid,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists audit_log_date_idx on audit_log(created_at desc);

-- Production security checklist:
-- * Enable row-level security or equivalent server-side authorization.
-- * Partners can read only their own profile, referrals and rewards.
-- * Partners cannot set admin statuses or approve/pay rewards.
-- * All writes and duplicate checks run server-side in transactions.
-- * Store only normalized phone for matching; restrict raw contact details.
-- * Keep audit events append-only and restrict export to authorized staff.
-- * Use TLS, backups, retention/deletion rules, and provider-specific access controls.
