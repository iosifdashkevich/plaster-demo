-- PLASTER PARTNERS: PostgreSQL reference schema, aligned with the API's encrypted DTOs.
-- This is NOT a deployed migration. Apply only after choosing/approving a host and
-- confirming Russian personal-data localization, billing and backup arrangements.
-- Direct identifiers are ciphertext; normalized contact matching uses keyed HMAC.
-- Never store plaintext client/partner phone or email in this schema.

create extension if not exists pgcrypto;

create table if not exists users (
  user_id uuid primary key default gen_random_uuid(),
  email_hash text not null unique,
  email_cipher text not null,
  password_hash text not null,
  role text not null check (role in ('admin','partner','company')),
  partner_id uuid,
  company_id uuid,
  active boolean not null default true,
  token_version bigint not null default 0,
  created_at timestamptz not null default now()
);

alter table users add column if not exists company_id uuid;
alter table users drop constraint if exists users_role_check;
alter table users add constraint users_role_check check (role in ('admin','partner','company'));

create table if not exists companies (
  company_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null unique,
  status text not null default 'active' check (status in ('active','paused')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Company legal profile and representative verification (also in the additive migration).
alter table companies add column if not exists inn varchar(12);
alter table companies add column if not exists ogrn varchar(15);
alter table companies add column if not exists kpp varchar(9);
alter table companies add column if not exists full_name_cipher text;
alter table companies add column if not exists legal_address_cipher text;
alter table companies add column if not exists registry_status text;
alter table companies add column if not exists registration_date date;
alter table companies add column if not exists okved text;
alter table companies add column if not exists registry_checked_at timestamptz;
alter table companies add column if not exists registry_source text;
alter table companies add column if not exists representative_name_cipher text;
alter table companies add column if not exists representative_position_cipher text;
alter table companies add column if not exists representative_verification_status text not null default 'unverified';
alter table companies add column if not exists representative_verified_at timestamptz;
alter table companies add column if not exists representative_verified_by text;
alter table companies add column if not exists representative_note_cipher text;
alter table companies drop constraint if exists companies_inn_format_check;
alter table companies add constraint companies_inn_format_check check (inn is null or length(inn) in (10,12));
alter table companies drop constraint if exists companies_representative_verification_check;
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);
create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  comment_cipher text,
  consent_at timestamptz not null,
  consent_version text not null,
  status text not null default 'pending_review' check (status in ('pending_review','approved','rejected','needs_info')),
  created_at timestamptz not null default now(),
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text
);
create index if not exists partner_applications_status_date_idx
  on partner_applications(status, created_at desc);
create index if not exists partner_applications_contact_hash_idx
  on partner_applications(contact_hash);

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked')),
  referral_code text not null unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table users drop constraint if exists users_partner_id_fkey;
alter table users add constraint users_partner_id_fkey
  foreign key (partner_id) references partners(partner_id) on delete restrict;

alter table users drop constraint if exists users_company_id_fkey;
alter table users add constraint users_company_id_fkey
  foreign key (company_id) references companies(company_id) on delete restrict;

create table if not exists leads (
  lead_id uuid primary key default gen_random_uuid(),
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  company_assigned_at timestamptz,
  company_responded_at timestamptz,
  client_name_cipher text not null,
  client_phone_cipher text not null,
  phone_hash text not null,
  city text,
  object_type text,
  requested_service text,
  budget_amount numeric(14,2) not null default 0 check (budget_amount >= 0),
  consent_at timestamptz not null,
  consent_version text not null,
  referral_token_hash text,
  status text not null default 'submitted' check (status in
    ('submitted','duplicate_check','approved','duplicate','rejected','needs_info',
     'transferred','in_progress','contract','paid','reward_due','reward_paid','closed')),
  duplicate_of uuid references leads(lead_id) on delete restrict,
  contract_amount numeric(14,2) not null default 0 check (contract_amount >= 0),
  paid_amount numeric(14,2) not null default 0 check (paid_amount >= 0),
  internal_note_cipher text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  reviewed_by text,
  reviewed_at timestamptz
);
alter table leads add column if not exists company_id uuid references companies(company_id) on delete restrict;
alter table leads add column if not exists company_assigned_at timestamptz;
alter table leads add column if not exists company_responded_at timestamptz;
create index if not exists leads_partner_date_idx on leads(partner_id, created_at desc);
create index if not exists leads_status_date_idx on leads(status, created_at desc);
create index if not exists leads_company_date_idx on leads(company_id, created_at desc) where company_id is not null;
create index if not exists leads_phone_hash_idx on leads(phone_hash);
create index if not exists leads_duplicate_of_idx on leads(duplicate_of);

create table if not exists auth_sessions (
  session_hash text primary key,
  user_id uuid not null references users(user_id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  token_version bigint not null
);
create index if not exists auth_sessions_user_idx on auth_sessions(user_id, expires_at);

create table if not exists lead_status_events (
  event_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  old_status text,
  new_status text not null,
  actor_subject text not null,
  note_cipher text,
  created_at timestamptz not null default now()
);
create index if not exists lead_events_idx on lead_status_events(lead_id, created_at);

create table if not exists rewards (
  reward_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null unique references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  status text not null default 'pending' check (status in ('pending','confirmed','payable','paid','cancelled')),
  calculation_base numeric(14,2) check (calculation_base is null or calculation_base >= 0),
  rate_percent numeric(5,2) check (rate_percent is null or rate_percent >= 0),
  amount numeric(14,2) check (amount is null or amount >= 0),
  currency char(3) not null default 'RUB',
  terms_version text,
  confirmed_by text,
  confirmed_at timestamptz,
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists rewards_partner_status_idx on rewards(partner_id, status, created_at desc);

create table if not exists audit_log (
  audit_id uuid primary key default gen_random_uuid(),
  actor_subject text not null,
  action text not null,
  entity_type text not null,
  entity_id uuid,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists audit_log_date_idx on audit_log(created_at desc);

-- Required repository transaction boundaries:
-- * application approval creates partner + user + audit event atomically.
-- * lead insert checks phone_hash and creates duplicate attribution atomically.
-- * lead status update uses UPDATE ... WHERE status = ANY(allowedPreviousStatuses)
--   and inserts lead_status_events + audit_log in the same transaction.
-- * partner queries always constrain partner_id from authenticated principal.
-- * restrict direct table access; append-only audit/event tables for app role.

-- Admin-approved partner account activation: only the token hash is stored.
create table if not exists partner_invitations (
  invitation_id uuid primary key default gen_random_uuid(),
  application_id uuid not null references partner_applications(application_id) on delete restrict,
  token_hash text not null unique,
  contact_hash text not null,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_by text not null,
  created_at timestamptz not null default now()
);
create index if not exists partner_invitations_expiry_idx on partner_invitations(expires_at) where consumed_at is null;

-- Shared fixed-window API rate limits. bucket_key is an HMAC, not a raw IP.
create table if not exists api_rate_limits (
  bucket_key text not null,
  bucket_start timestamptz not null,
  hits integer not null check (hits > 0),
  primary key (bucket_key, bucket_start)
);
create index if not exists api_rate_limits_retention_idx on api_rate_limits(bucket_start);


-- Company-submitted deal reports are immutable submissions; reported payments are not
-- treated as verified platform payments until administrator reconciliation.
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

-- Submitted company report facts cannot be edited or deleted. Reconciliation metadata
-- (review_status/reviewed_by/reviewed_at) may be updated by a future admin-only route.
create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    raise exception 'COMPANY_DEAL_REPORT_DELETE_FORBIDDEN';
  end if;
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

);
alter table companies drop constraint if exists companies_representative_verification_check;
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  comment_cipher text,
  consent_at timestamptz not null,
  consent_version text not null,
  status text not null default 'pending_review' check (status in ('pending_review','approved','rejected','needs_info')),
  created_at timestamptz not null default now(),
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text
);
create index if not exists partner_applications_status_date_idx
  on partner_applications(status, created_at desc);
create index if not exists partner_applications_contact_hash_idx
  on partner_applications(contact_hash);

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked')),
  referral_code text not null unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table users drop constraint if exists users_partner_id_fkey;
alter table users add constraint users_partner_id_fkey
  foreign key (partner_id) references partners(partner_id) on delete restrict;

alter table users drop constraint if exists users_company_id_fkey;
alter table users add constraint users_company_id_fkey
  foreign key (company_id) references companies(company_id) on delete restrict;

create table if not exists leads (
  lead_id uuid primary key default gen_random_uuid(),
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  company_assigned_at timestamptz,
  company_responded_at timestamptz,
  client_name_cipher text not null,
  client_phone_cipher text not null,
  phone_hash text not null,
  city text,
  object_type text,
  requested_service text,
  budget_amount numeric(14,2) not null default 0 check (budget_amount >= 0),
  consent_at timestamptz not null,
  consent_version text not null,
  referral_token_hash text,
  status text not null default 'submitted' check (status in
    ('submitted','duplicate_check','approved','duplicate','rejected','needs_info',
     'transferred','in_progress','contract','paid','reward_due','reward_paid','closed')),
  duplicate_of uuid references leads(lead_id) on delete restrict,
  contract_amount numeric(14,2) not null default 0 check (contract_amount >= 0),
  paid_amount numeric(14,2) not null default 0 check (paid_amount >= 0),
  internal_note_cipher text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  reviewed_by text,
  reviewed_at timestamptz
);
alter table leads add column if not exists company_id uuid references companies(company_id) on delete restrict;
alter table leads add column if not exists company_assigned_at timestamptz;
alter table leads add column if not exists company_responded_at timestamptz;
create index if not exists leads_partner_date_idx on leads(partner_id, created_at desc);
create index if not exists leads_status_date_idx on leads(status, created_at desc);
create index if not exists leads_company_date_idx on leads(company_id, created_at desc) where company_id is not null;
create index if not exists leads_phone_hash_idx on leads(phone_hash);
create index if not exists leads_duplicate_of_idx on leads(duplicate_of);

create table if not exists auth_sessions (
  session_hash text primary key,
  user_id uuid not null references users(user_id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  token_version bigint not null
);
create index if not exists auth_sessions_user_idx on auth_sessions(user_id, expires_at);

create table if not exists lead_status_events (
  event_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  old_status text,
  new_status text not null,
  actor_subject text not null,
  note_cipher text,
  created_at timestamptz not null default now()
);
create index if not exists lead_events_idx on lead_status_events(lead_id, created_at);

create table if not exists rewards (
  reward_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null unique references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  status text not null default 'pending' check (status in ('pending','confirmed','payable','paid','cancelled')),
  calculation_base numeric(14,2) check (calculation_base is null or calculation_base >= 0),
  rate_percent numeric(5,2) check (rate_percent is null or rate_percent >= 0),
  amount numeric(14,2) check (amount is null or amount >= 0),
  currency char(3) not null default 'RUB',
  terms_version text,
  confirmed_by text,
  confirmed_at timestamptz,
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists rewards_partner_status_idx on rewards(partner_id, status, created_at desc);

create table if not exists audit_log (
  audit_id uuid primary key default gen_random_uuid(),
  actor_subject text not null,
  action text not null,
  entity_type text not null,
  entity_id uuid,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists audit_log_date_idx on audit_log(created_at desc);

-- Required repository transaction boundaries:
-- * application approval creates partner + user + audit event atomically.
-- * lead insert checks phone_hash and creates duplicate attribution atomically.
-- * lead status update uses UPDATE ... WHERE status = ANY(allowedPreviousStatuses)
--   and inserts lead_status_events + audit_log in the same transaction.
-- * partner queries always constrain partner_id from authenticated principal.
-- * restrict direct table access; append-only audit/event tables for app role.

-- Admin-approved partner account activation: only the token hash is stored.
create table if not exists partner_invitations (
  invitation_id uuid primary key default gen_random_uuid(),
  application_id uuid not null references partner_applications(application_id) on delete restrict,
  token_hash text not null unique,
  contact_hash text not null,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_by text not null,
  created_at timestamptz not null default now()
);
create index if not exists partner_invitations_expiry_idx on partner_invitations(expires_at) where consumed_at is null;

-- Shared fixed-window API rate limits. bucket_key is an HMAC, not a raw IP.
create table if not exists api_rate_limits (
  bucket_key text not null,
  bucket_start timestamptz not null,
  hits integer not null check (hits > 0),
  primary key (bucket_key, bucket_start)
);
create index if not exists api_rate_limits_retention_idx on api_rate_limits(bucket_start);


-- Company-submitted deal reports are immutable submissions; reported payments are not
-- treated as verified platform payments until administrator reconciliation.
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

-- Submitted company report facts cannot be edited or deleted. Reconciliation metadata
-- (review_status/reviewed_by/reviewed_at) may be updated by a future admin-only route.
create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    raise exception 'COMPANY_DEAL_REPORT_DELETE_FORBIDDEN';
  end if;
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

);
alter table companies drop constraint if exists companies_representative_verification_check;
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  comment_cipher text,
  consent_at timestamptz not null,
  consent_version text not null,
  status text not null default 'pending_review' check (status in ('pending_review','approved','rejected','needs_info')),
  created_at timestamptz not null default now(),
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text
);
create index if not exists partner_applications_status_date_idx
  on partner_applications(status, created_at desc);
create index if not exists partner_applications_contact_hash_idx
  on partner_applications(contact_hash);

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked')),
  referral_code text not null unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table users drop constraint if exists users_partner_id_fkey;
alter table users add constraint users_partner_id_fkey
  foreign key (partner_id) references partners(partner_id) on delete restrict;

alter table users drop constraint if exists users_company_id_fkey;
alter table users add constraint users_company_id_fkey
  foreign key (company_id) references companies(company_id) on delete restrict;

create table if not exists leads (
  lead_id uuid primary key default gen_random_uuid(),
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  company_assigned_at timestamptz,
  company_responded_at timestamptz,
  client_name_cipher text not null,
  client_phone_cipher text not null,
  phone_hash text not null,
  city text,
  object_type text,
  requested_service text,
  budget_amount numeric(14,2) not null default 0 check (budget_amount >= 0),
  consent_at timestamptz not null,
  consent_version text not null,
  referral_token_hash text,
  status text not null default 'submitted' check (status in
    ('submitted','duplicate_check','approved','duplicate','rejected','needs_info',
     'transferred','in_progress','contract','paid','reward_due','reward_paid','closed')),
  duplicate_of uuid references leads(lead_id) on delete restrict,
  contract_amount numeric(14,2) not null default 0 check (contract_amount >= 0),
  paid_amount numeric(14,2) not null default 0 check (paid_amount >= 0),
  internal_note_cipher text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  reviewed_by text,
  reviewed_at timestamptz
);
alter table leads add column if not exists company_id uuid references companies(company_id) on delete restrict;
alter table leads add column if not exists company_assigned_at timestamptz;
alter table leads add column if not exists company_responded_at timestamptz;
create index if not exists leads_partner_date_idx on leads(partner_id, created_at desc);
create index if not exists leads_status_date_idx on leads(status, created_at desc);
create index if not exists leads_company_date_idx on leads(company_id, created_at desc) where company_id is not null;
create index if not exists leads_phone_hash_idx on leads(phone_hash);
create index if not exists leads_duplicate_of_idx on leads(duplicate_of);

create table if not exists auth_sessions (
  session_hash text primary key,
  user_id uuid not null references users(user_id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  token_version bigint not null
);
create index if not exists auth_sessions_user_idx on auth_sessions(user_id, expires_at);

create table if not exists lead_status_events (
  event_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  old_status text,
  new_status text not null,
  actor_subject text not null,
  note_cipher text,
  created_at timestamptz not null default now()
);
create index if not exists lead_events_idx on lead_status_events(lead_id, created_at);

create table if not exists rewards (
  reward_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null unique references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  status text not null default 'pending' check (status in ('pending','confirmed','payable','paid','cancelled')),
  calculation_base numeric(14,2) check (calculation_base is null or calculation_base >= 0),
  rate_percent numeric(5,2) check (rate_percent is null or rate_percent >= 0),
  amount numeric(14,2) check (amount is null or amount >= 0),
  currency char(3) not null default 'RUB',
  terms_version text,
  confirmed_by text,
  confirmed_at timestamptz,
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists rewards_partner_status_idx on rewards(partner_id, status, created_at desc);

create table if not exists audit_log (
  audit_id uuid primary key default gen_random_uuid(),
  actor_subject text not null,
  action text not null,
  entity_type text not null,
  entity_id uuid,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists audit_log_date_idx on audit_log(created_at desc);

-- Required repository transaction boundaries:
-- * application approval creates partner + user + audit event atomically.
-- * lead insert checks phone_hash and creates duplicate attribution atomically.
-- * lead status update uses UPDATE ... WHERE status = ANY(allowedPreviousStatuses)
--   and inserts lead_status_events + audit_log in the same transaction.
-- * partner queries always constrain partner_id from authenticated principal.
-- * restrict direct table access; append-only audit/event tables for app role.

-- Admin-approved partner account activation: only the token hash is stored.
create table if not exists partner_invitations (
  invitation_id uuid primary key default gen_random_uuid(),
  application_id uuid not null references partner_applications(application_id) on delete restrict,
  token_hash text not null unique,
  contact_hash text not null,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_by text not null,
  created_at timestamptz not null default now()
);
create index if not exists partner_invitations_expiry_idx on partner_invitations(expires_at) where consumed_at is null;

-- Shared fixed-window API rate limits. bucket_key is an HMAC, not a raw IP.
create table if not exists api_rate_limits (
  bucket_key text not null,
  bucket_start timestamptz not null,
  hits integer not null check (hits > 0),
  primary key (bucket_key, bucket_start)
);
create index if not exists api_rate_limits_retention_idx on api_rate_limits(bucket_start);


-- Company-submitted deal reports are immutable submissions; reported payments are not
-- treated as verified platform payments until administrator reconciliation.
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

-- Submitted company report facts cannot be edited or deleted. Reconciliation metadata
-- (review_status/reviewed_by/reviewed_at) may be updated by a future admin-only route.
create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    raise exception 'COMPANY_DEAL_REPORT_DELETE_FORBIDDEN';
  end if;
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

);
alter table companies drop constraint if exists companies_representative_verification_check;
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  comment_cipher text,
  consent_at timestamptz not null,
  consent_version text not null,
  status text not null default 'pending_review' check (status in ('pending_review','approved','rejected','needs_info')),
  created_at timestamptz not null default now(),
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text
);
create index if not exists partner_applications_status_date_idx
  on partner_applications(status, created_at desc);
create index if not exists partner_applications_contact_hash_idx
  on partner_applications(contact_hash);

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked')),
  referral_code text not null unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table users drop constraint if exists users_partner_id_fkey;
alter table users add constraint users_partner_id_fkey
  foreign key (partner_id) references partners(partner_id) on delete restrict;

alter table users drop constraint if exists users_company_id_fkey;
alter table users add constraint users_company_id_fkey
  foreign key (company_id) references companies(company_id) on delete restrict;

create table if not exists leads (
  lead_id uuid primary key default gen_random_uuid(),
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  company_assigned_at timestamptz,
  company_responded_at timestamptz,
  client_name_cipher text not null,
  client_phone_cipher text not null,
  phone_hash text not null,
  city text,
  object_type text,
  requested_service text,
  budget_amount numeric(14,2) not null default 0 check (budget_amount >= 0),
  consent_at timestamptz not null,
  consent_version text not null,
  referral_token_hash text,
  status text not null default 'submitted' check (status in
    ('submitted','duplicate_check','approved','duplicate','rejected','needs_info',
     'transferred','in_progress','contract','paid','reward_due','reward_paid','closed')),
  duplicate_of uuid references leads(lead_id) on delete restrict,
  contract_amount numeric(14,2) not null default 0 check (contract_amount >= 0),
  paid_amount numeric(14,2) not null default 0 check (paid_amount >= 0),
  internal_note_cipher text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  reviewed_by text,
  reviewed_at timestamptz
);
alter table leads add column if not exists company_id uuid references companies(company_id) on delete restrict;
alter table leads add column if not exists company_assigned_at timestamptz;
alter table leads add column if not exists company_responded_at timestamptz;
create index if not exists leads_partner_date_idx on leads(partner_id, created_at desc);
create index if not exists leads_status_date_idx on leads(status, created_at desc);
create index if not exists leads_company_date_idx on leads(company_id, created_at desc) where company_id is not null;
create index if not exists leads_phone_hash_idx on leads(phone_hash);
create index if not exists leads_duplicate_of_idx on leads(duplicate_of);

create table if not exists auth_sessions (
  session_hash text primary key,
  user_id uuid not null references users(user_id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  token_version bigint not null
);
create index if not exists auth_sessions_user_idx on auth_sessions(user_id, expires_at);

create table if not exists lead_status_events (
  event_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  old_status text,
  new_status text not null,
  actor_subject text not null,
  note_cipher text,
  created_at timestamptz not null default now()
);
create index if not exists lead_events_idx on lead_status_events(lead_id, created_at);

create table if not exists rewards (
  reward_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null unique references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  status text not null default 'pending' check (status in ('pending','confirmed','payable','paid','cancelled')),
  calculation_base numeric(14,2) check (calculation_base is null or calculation_base >= 0),
  rate_percent numeric(5,2) check (rate_percent is null or rate_percent >= 0),
  amount numeric(14,2) check (amount is null or amount >= 0),
  currency char(3) not null default 'RUB',
  terms_version text,
  confirmed_by text,
  confirmed_at timestamptz,
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists rewards_partner_status_idx on rewards(partner_id, status, created_at desc);

create table if not exists audit_log (
  audit_id uuid primary key default gen_random_uuid(),
  actor_subject text not null,
  action text not null,
  entity_type text not null,
  entity_id uuid,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists audit_log_date_idx on audit_log(created_at desc);

-- Required repository transaction boundaries:
-- * application approval creates partner + user + audit event atomically.
-- * lead insert checks phone_hash and creates duplicate attribution atomically.
-- * lead status update uses UPDATE ... WHERE status = ANY(allowedPreviousStatuses)
--   and inserts lead_status_events + audit_log in the same transaction.
-- * partner queries always constrain partner_id from authenticated principal.
-- * restrict direct table access; append-only audit/event tables for app role.

-- Admin-approved partner account activation: only the token hash is stored.
create table if not exists partner_invitations (
  invitation_id uuid primary key default gen_random_uuid(),
  application_id uuid not null references partner_applications(application_id) on delete restrict,
  token_hash text not null unique,
  contact_hash text not null,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_by text not null,
  created_at timestamptz not null default now()
);
create index if not exists partner_invitations_expiry_idx on partner_invitations(expires_at) where consumed_at is null;

-- Shared fixed-window API rate limits. bucket_key is an HMAC, not a raw IP.
create table if not exists api_rate_limits (
  bucket_key text not null,
  bucket_start timestamptz not null,
  hits integer not null check (hits > 0),
  primary key (bucket_key, bucket_start)
);
create index if not exists api_rate_limits_retention_idx on api_rate_limits(bucket_start);


-- Company-submitted deal reports are immutable submissions; reported payments are not
-- treated as verified platform payments until administrator reconciliation.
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

-- Submitted company report facts cannot be edited or deleted. Reconciliation metadata
-- (review_status/reviewed_by/reviewed_at) may be updated by a future admin-only route.
create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    raise exception 'COMPANY_DEAL_REPORT_DELETE_FORBIDDEN';
  end if;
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

