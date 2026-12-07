-- PLASTER PARTNERS: portable PostgreSQL foundation
-- Apply only to a new project database after reviewing hosting and privacy requirements.
-- Never store passwords here; authentication belongs to the backend identity provider.
-- Partner reward percentages and calculation base are deliberately not hard-coded.

create extension if not exists pgcrypto;

create table if not exists partners (
  id uuid primary key default gen_random_uuid(),
  auth_subject text unique not null,
  full_name text not null,
  phone text not null,
  email text,
  city text not null default 'Екатеринбург',
  partner_type text not null check (partner_type in
    ('acceptance_inspector','technical_supervision','real_estate_agent','designer','supplier','other')),
  referral_code text not null unique,
  status text not null default 'pending' check (status in ('pending','approved','blocked')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists referrals (
  id uuid primary key default gen_random_uuid(),
  partner_id uuid not null references partners(id),
  client_name text not null,
  client_phone text not null,
  client_email text,
  project_city text not null default 'Екатеринбург',
  project_type text not null default 'repair',
  brief text,
  consent_to_contact boolean not null default false,
  consent_captured_at timestamptz,
  consent_text_version text,
  status text not null default 'submitted' check (status in
    ('submitted','verification','contacted','estimate','contracted','in_progress','completed','rejected','duplicate')),
  duplicate_of uuid references referrals(id),
  submitted_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (consent_to_contact = false or consent_captured_at is not null)
);

create index if not exists referrals_partner_submitted_idx
  on referrals(partner_id, submitted_at desc);
create index if not exists referrals_status_idx on referrals(status);
create index if not exists referrals_phone_idx on referrals(client_phone);

create table if not exists referral_status_events (
  id uuid primary key default gen_random_uuid(),
  referral_id uuid not null references referrals(id) on delete restrict,
  old_status text,
  new_status text not null,
  actor_subject text not null,
  note text,
  created_at timestamptz not null default now()
);

create index if not exists referral_events_referral_idx
  on referral_status_events(referral_id, created_at);

create table if not exists partner_rewards (
  id uuid primary key default gen_random_uuid(),
  referral_id uuid not null unique references referrals(id) on delete restrict,
  partner_id uuid not null references partners(id),
  status text not null default 'pending' check (status in ('pending','approved','payable','paid','cancelled')),
  calculation_base numeric(14,2),
  rate_percent numeric(5,2),
  reward_amount numeric(14,2),
  currency char(3) not null default 'RUB',
  terms_version text,
  approved_by text,
  approved_at timestamptz,
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  check (calculation_base is null or calculation_base >= 0),
  check (rate_percent is null or rate_percent >= 0),
  check (reward_amount is null or reward_amount >= 0)
);

create index if not exists rewards_partner_status_idx
  on partner_rewards(partner_id, status, created_at desc);

-- Production backend must enforce:
-- 1) partners can read only their own profile, referrals and reward records;
-- 2) partner status must be approved before referral submission;
-- 3) client consent is captured before contacting the client;
-- 4) duplicate checks and all writes run server-side in one transaction;
-- 5) only authorized staff may change referral status or approve/pay rewards;
-- 6) audit events are append-only; do not expose client phone/email in public pages;
-- 7) protect personal data with TLS, access controls, retention/deletion policy,
--    backups and a Russian-compliant data-location decision before production.
