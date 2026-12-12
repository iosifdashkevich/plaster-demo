-- PLASTER PARTNERS: PostgreSQL reference schema, aligned with the API's encrypted DTOs.
-- This is NOT a deployed migration. Apply only after choosing/approving a host and
-- confirming Russian personal-data localization, billing and backup arrangements.
-- Direct identifiers are ciphertext; normalized contact matching uses keyed HMAC.
-- Never store plaintext client/partner phone or email in this schema.

create extension if not exists pgcrypto;

create table if not exists users (
  user_id uuid primary key default gen_random_uuid(),
  login_hash text not null unique,
  login_cipher text not null,
  email_hash text unique,
  email_cipher text,
  email_verified_at timestamptz,
  pending_email_hash text unique,
  pending_email_cipher text,
  phone_cipher text,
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
alter table companies add column if not exists privacy_policy_url text;

do $
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid=to_regclass('companies')
      and conname='companies_privacy_policy_url_https_check'
  ) then
    alter table companies
      add constraint companies_privacy_policy_url_https_check
      check (privacy_policy_url is null or (
        length(privacy_policy_url) between 12 and 500
        and privacy_policy_url ~ '^https://[^[:space:]]+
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
alter table companies add constraint companies_inn_format_check check (inn is null or length(inn) in (10,12));
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

alter table companies add column if not exists company_phone_cipher text;

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  email_hash text,
  email_cipher text,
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

create table if not exists partner_application_consent_text_versions (
  version text primary key,
  text_content text not null,
  sha256_hex char(64) not null check (sha256_hex ~ '^[0-9a-f]{64}$'),
  active boolean not null default false,
  created_at timestamptz not null default now()
);
create unique index if not exists partner_application_consent_one_active_idx
  on partner_application_consent_text_versions((active)) where active=true;

create table if not exists partner_application_consent_records (
  application_id uuid primary key references partner_applications(application_id) on delete restrict,
  text_version text not null references partner_application_consent_text_versions(version) on delete restrict,
  template_sha256 char(64) not null check (template_sha256 ~ '^[0-9a-f]{64}$'),
  text_sha256 char(64) not null check (text_sha256 ~ '^[0-9a-f]{64}$'),
  text_snapshot_cipher text not null,
  subject_email_hash char(64) not null check (subject_email_hash ~ '^[0-9a-f]{64}$'),
  granted_at timestamptz not null,
  capture_method text not null check (capture_method in ('separate_checkbox','server_signed_receipt')),
  checkbox_checked boolean not null check (checkbox_checked=true),
  receipt_nonce char(64) check (receipt_nonce is null or receipt_nonce ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now()
);
create index if not exists partner_application_consent_date_idx
  on partner_application_consent_records(granted_at desc);
create unique index if not exists partner_application_consent_receipt_nonce_idx
  on partner_application_consent_records(receipt_nonce) where receipt_nonce is not null;
create unique index if not exists partner_application_consent_receipt_nonce_uidx
  on partner_application_consent_records(receipt_nonce)
  where receipt_nonce is not null;

create or replace function protect_partner_application_consent_record()
returns trigger language plpgsql as $partner_consent$
begin
  raise exception 'PARTNER_APPLICATION_CONSENT_EVIDENCE_IMMUTABLE';
end;
$partner_consent$;
drop trigger if exists partner_application_consent_immutable_guard on partner_application_consent_records;
create trigger partner_application_consent_immutable_guard
before update or delete on partner_application_consent_records
for each row execute function protect_partner_application_consent_record();

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';

      ));
  end if;
end $;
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
alter table companies add constraint companies_inn_format_check check (inn is null or length(inn) in (10,12));
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

alter table companies add column if not exists company_phone_cipher text;

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  email_hash text,
  email_cipher text,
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
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';
),
  active boolean not null default false,
  created_at timestamptz not null default now()
);
create unique index if not exists partner_application_consent_one_active_idx
  on partner_application_consent_text_versions((active)) where active=true;

create table if not exists partner_application_consent_records (
  application_id uuid primary key references partner_applications(application_id) on delete restrict,
  text_version text not null references partner_application_consent_text_versions(version) on delete restrict,
  template_sha256 char(64) not null check (template_sha256 ~ '^[0-9a-f]{64}

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';

      ));
  end if;
end $;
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
alter table companies add constraint companies_inn_format_check check (inn is null or length(inn) in (10,12));
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

alter table companies add column if not exists company_phone_cipher text;

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  email_hash text,
  email_cipher text,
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
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';
),
  text_sha256 char(64) not null check (text_sha256 ~ '^[0-9a-f]{64}

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';

      ));
  end if;
end $;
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
alter table companies add constraint companies_inn_format_check check (inn is null or length(inn) in (10,12));
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

alter table companies add column if not exists company_phone_cipher text;

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  email_hash text,
  email_cipher text,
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
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';
),
  text_snapshot_cipher text not null,
  subject_email_hash char(64) not null check (subject_email_hash ~ '^[0-9a-f]{64}

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';

      ));
  end if;
end $;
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
alter table companies add constraint companies_inn_format_check check (inn is null or length(inn) in (10,12));
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

alter table companies add column if not exists company_phone_cipher text;

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  email_hash text,
  email_cipher text,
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
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';
),
  granted_at timestamptz not null,
  capture_method text not null check (capture_method in ('separate_checkbox','server_signed_receipt')),
  receipt_nonce char(64) check (receipt_nonce is null or receipt_nonce ~ '^[0-9a-f]{64}
  checkbox_checked boolean not null check (checkbox_checked=true),
  created_at timestamptz not null default now()
);
create index if not exists partner_application_consent_date_idx
  on partner_application_consent_records(granted_at desc);

create or replace function protect_partner_application_consent_record()
returns trigger language plpgsql as $partner_consent$
begin
  raise exception 'PARTNER_APPLICATION_CONSENT_EVIDENCE_IMMUTABLE';
end;
$partner_consent$;
drop trigger if exists partner_application_consent_immutable_guard on partner_application_consent_records;
create trigger partner_application_consent_immutable_guard
before update or delete on partner_application_consent_records
for each row execute function protect_partner_application_consent_record();

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';

      ));
  end if;
end $;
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
alter table companies add constraint companies_inn_format_check check (inn is null or length(inn) in (10,12));
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

alter table companies add column if not exists company_phone_cipher text;

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  email_hash text,
  email_cipher text,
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
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';
),
  checkbox_checked boolean not null check (checkbox_checked=true),
  created_at timestamptz not null default now()
);
create index if not exists partner_application_consent_date_idx
  on partner_application_consent_records(granted_at desc);

create or replace function protect_partner_application_consent_record()
returns trigger language plpgsql as $partner_consent$
begin
  raise exception 'PARTNER_APPLICATION_CONSENT_EVIDENCE_IMMUTABLE';
end;
$partner_consent$;
drop trigger if exists partner_application_consent_immutable_guard on partner_application_consent_records;
create trigger partner_application_consent_immutable_guard
before update or delete on partner_application_consent_records
for each row execute function protect_partner_application_consent_record();

create table if not exists partners (
  partner_id uuid primary key default gen_random_uuid(),
  user_id uuid unique references users(user_id) on delete restrict,
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  city text not null,
  role text not null,
  company_cipher text,
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';

      ));
  end if;
end $;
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
alter table companies add constraint companies_inn_format_check check (inn is null or length(inn) in (10,12));
alter table companies add constraint companies_representative_verification_check check (representative_verification_status in ('unverified','pending','verified','rejected'));
create unique index if not exists companies_inn_unique_idx on companies(inn) where inn is not null;
create index if not exists companies_representative_verification_idx on companies(representative_verification_status,created_at desc);

alter table companies add column if not exists company_phone_cipher text;

create table if not exists partner_applications (
  application_id uuid primary key default gen_random_uuid(),
  name_cipher text not null,
  contact_cipher text not null,
  contact_hash text not null,
  email_hash text,
  email_cipher text,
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
  status text not null default 'pending' check (status in ('pending','active','blocked','archived')),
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
  client_email_cipher text,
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


-- Account email verification and password-reset tokens. Persist only token HMACs.
create table if not exists auth_email_tokens (
  token_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  email_hash text not null,
  token_hash text not null unique,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at)
);
create index if not exists auth_email_tokens_user_purpose_idx on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx on auth_email_tokens(expires_at) where consumed_at is null;

create table if not exists transactional_email_outbox (
  outbox_id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(user_id) on delete cascade,
  recipient_cipher text not null,
  subject_cipher text not null,
  text_cipher text not null,
  html_cipher text,
  purpose text not null check (purpose in ('verify_email','password_reset')),
  status text not null default 'pending' check (status in ('pending','sending','sent','failed')),
  attempts integer not null default 0 check (attempts >= 0),
  provider_message_id text,
  last_error_code text,
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists transactional_email_outbox_pending_idx on transactional_email_outbox(created_at) where status in ('pending','failed');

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


-- In-app notifications are separate from immutable lead events and financial records.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;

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
-- Company reports repeat one canonical amount only; they cannot redefine it.
create or replace function enforce_company_report_single_contract_base()
returns trigger
language plpgsql
as $company_report_amount_guard$
declare
  approved_contract numeric(14,2);
begin
  if (new.estimate_amount is null) <> (new.contract_amount is null) then
    raise exception 'COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED';
  end if;
  if new.estimate_amount is null then
    if coalesce(new.payment_amount, 0) > 0 then
      raise exception 'COMPANY_REPORT_PAYMENT_REQUIRES_CANONICAL_AMOUNT';
    end if;
    return new;
  end if;
  if new.estimate_amount is distinct from new.contract_amount then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  select l.contract_amount into approved_contract
    from leads l
   where l.lead_id = new.lead_id
     and l.company_id = new.company_id
     and l.partner_id = new.partner_id;
  if not found or approved_contract is null or approved_contract <= 0
     or new.estimate_amount is distinct from approved_contract then
    raise exception 'COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT';
  end if;
  return new;
end;
$company_report_amount_guard$;
drop trigger if exists company_report_single_contract_base_guard on company_deal_reports;
create trigger company_report_single_contract_base_guard
before insert or update of lead_id, company_id, partner_id, estimate_amount, contract_amount, payment_amount
on company_deal_reports
for each row execute function enforce_company_report_single_contract_base();

create or replace function protect_company_deal_report_facts() returns trigger
language plpgsql as $company_report_guard$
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
  if old.review_status <> 'pending_review' then
    if row(new.review_status,new.reviewed_by,new.reviewed_at,new.review_note_cipher)
       is distinct from
       row(old.review_status,old.reviewed_by,old.reviewed_at,old.review_note_cipher) then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE';
    end if;
  elsif new.review_status = 'pending_review' then
    if new.reviewed_by is not null or new.reviewed_at is not null or new.review_note_cipher is not null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEW_METADATA_INVALID';
    end if;
  elsif new.review_status in ('confirmed','disputed') then
    if new.reviewed_by is null or new.reviewed_at is null then
      raise exception 'COMPANY_DEAL_REPORT_REVIEWER_REQUIRED';
    end if;
  else
    raise exception 'COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID';
  end if;
  return new;
end;
$company_report_guard$;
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

  -- Lock report and its owning lead in the same order used by the API repository.
  -- This makes the per-report and per-contract caps safe under concurrent inserts.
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

drop trigger if exists verified_payment_integrity_guard on verified_payments;
create trigger verified_payment_integrity_guard
before insert on verified_payments
for each row execute function enforce_verified_payment_integrity();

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

-- Contract prerequisites: both agreements must be recorded before client data is disclosed.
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

-- Reference schema includes commission terms and immutable commission payout ledger.
-- PLASTER PARTNERS: deal-specific commission terms and separate commission payment ledger.
-- Additive migration. Safe to run once; does not drop or rewrite existing business data.
-- Apply in the production/staging PostgreSQL SQL console after reviewing the deployed DB.
create table if not exists deal_commission_terms (
  lead_id uuid primary key references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  estimate_amount numeric(14,2) not null check (estimate_amount > 0),
  total_pool_percent numeric(5,2) not null check (total_pool_percent between 5 and 8),
  admin_percent numeric(5,2), -- deprecated compatibility field; not used for commission calculations
  partner_percent numeric(5,2) not null check (partner_percent between 1 and 3),
  platform_percent numeric(5,2) generated always as (total_pool_percent - partner_percent) stored,
  admin_amount numeric(14,2) not null check (admin_amount >= 0),
  partner_amount numeric(14,2) not null check (partner_amount >= 0),
  customer_advance_required numeric(14,2) not null default 0 check (customer_advance_required >= 0),
  contract_signed_at timestamptz,
  object_accepted_at timestamptz,
  terms_version text not null default 'commission-split-v1',
  confirmed_by text not null,
  confirmed_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (customer_advance_required <= estimate_amount),
  check (platform_percent between 2 and 7),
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

-- Mirror the final payout integrity guard from migrations 20261219 and 20261223.
-- New installations must enforce the same eligibility and amount rules as upgraded databases.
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
  if new.payment_date > v_today_moscow then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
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

-- A commission payout is a record of a transfer that has already occurred.
-- Keep this date guard in the reference schema for new installations.
create or replace function prevent_future_commission_payout_date() returns trigger
language plpgsql as $commission_payout_date_guard$
begin
  if new.payment_date > (now() at time zone 'Europe/Moscow')::date then
    raise exception 'COMMISSION_PAYMENT_DATE_IN_FUTURE';
  end if;
  return new;
end;
$commission_payout_date_guard$;
drop trigger if exists commission_payout_actual_date_guard on commission_payments;
create trigger commission_payout_actual_date_guard
before insert on commission_payments
for each row execute function prevent_future_commission_payout_date();

create or replace function prevent_commission_payment_mutation() returns trigger
language plpgsql as $commission_guard$
begin
  raise exception 'COMMISSION_PAYMENT_IMMUTABLE';
end;
$commission_guard$;
drop trigger if exists commission_payment_immutable on commission_payments;
create trigger commission_payment_immutable before update or delete on commission_payments
for each row execute function prevent_commission_payment_mutation();

-- The second partner tranche is sequential: the first tranche must already exist.
create or replace function enforce_partner_installment_sequence()
returns trigger
language plpgsql
as $partner_installment_guard$
declare
  expected_partner_id uuid;
begin
  -- Always lock the lead first, matching the repository's payout transaction order.
  perform 1 from leads where lead_id = new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;
  select partner_id into expected_partner_id
  from deal_commission_terms
  where lead_id = new.lead_id;
  if not found then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if new.partner_id is distinct from expected_partner_id then
    raise exception 'COMMISSION_PAYMENT_PARTNER_MISMATCH';
  end if;
  if new.payment_kind = 'partner_second' and not exists (
    select 1
    from commission_payments
    where lead_id = new.lead_id
      and partner_id = new.partner_id
      and payment_kind = 'partner_first'
  ) then
    raise exception 'PARTNER_FIRST_INSTALLMENT_REQUIRED';
  end if;
  return new;
end;
$partner_installment_guard$;
drop trigger if exists partner_installment_sequence_guard on commission_payments;
create trigger partner_installment_sequence_guard before insert on commission_payments
for each row execute function enforce_partner_installment_sequence();

-- Protect commission terms from silent edits after any commission transfer was recorded.
create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null or coalesce(payment_amount,0)>0))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;
drop trigger if exists commission_terms_after_payment_guard on deal_commission_terms;
create trigger commission_terms_after_payment_guard before update on deal_commission_terms
for each row execute function protect_commission_terms_after_payment();

 
-- Keep the canonical contract amount equal to the approved estimate. The matching
-- migration is also required for existing databases; this block is part of the
-- reference schema for new installations.
create or replace function enforce_lead_commission_contract_amount()
returns trigger
language plpgsql
as $lead_contract_guard$
declare
  approved_estimate numeric(14,2);
begin
  select estimate_amount into approved_estimate
    from deal_commission_terms where lead_id=new.lead_id;
  if found and new.contract_amount is distinct from approved_estimate then
    raise exception 'LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE';
  end if;
  return new;
end;
$lead_contract_guard$;
drop trigger if exists lead_commission_contract_amount_guard on leads;
create trigger lead_commission_contract_amount_guard
before update of contract_amount on leads
for each row execute function enforce_lead_commission_contract_amount();

-- OBEKTIKA private document registry foundation (reference schema mirror).
-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  access_blocked_at timestamptz,
  access_blocked_by text,
  access_block_note_cipher text,
  constraint documents_access_block_state_check check (
    (access_blocked_at is null and access_blocked_by is null)
    or (access_blocked_at is not null and access_blocked_by is not null)
  ),
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  published_storage_key text unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or sha256_hex ~ '^[0-9a-f]{64}$'),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected','not_scanned')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  -- The signed PUT expiry is persisted so stale pending intents can be rejected and swept safely.
  upload_expires_at timestamptz,
  quarantine_deleted_at timestamptz,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status = 'approved' and published_storage_key is not null))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);
create index if not exists document_versions_pending_upload_expiry_idx
  on document_versions(upload_expires_at)
  where upload_status='pending_upload' and upload_expires_at is not null;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if new.company_id is distinct from old.company_id then
    if old.company_id is not null or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;

  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;

  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted',
    'document.auto_released',
    'document.auto_rejected',
    'document.access_blocked',
    'document.access_unblocked',
    'document.quarantine_cleaned',
    'document.assigned_company_linked'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.

-- OBEKTIKA current model removes the legacy 8% customer advance gate.
-- OBEKTIKA no longer gates platform commission on customer advances.
-- Preserve historical values and rows; remove only the obsolete minimum-advance constraints.
begin;

alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_customer_advance_required_check;
alter table deal_commission_terms
  drop constraint if exists deal_commission_terms_min_advance_8pct;
alter table deal_commission_terms
  alter column customer_advance_required set default 0;

do $advance_nonnegative$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='deal_commission_terms_customer_advance_nonnegative'
      and conrelid='deal_commission_terms'::regclass
  ) then
    alter table deal_commission_terms
      add constraint deal_commission_terms_customer_advance_nonnegative
      check (customer_advance_required >= 0);
  end if;
end $advance_nonnegative$;

create or replace function protect_commission_terms_after_payment() returns trigger
language plpgsql as $terms_guard$
begin
  if new.lead_id is distinct from old.lead_id or new.partner_id is distinct from old.partner_id then
    raise exception 'COMMISSION_TERMS_IDENTITY_IMMUTABLE';
  end if;
  if old.contract_signed_at is not null and new.contract_signed_at is distinct from old.contract_signed_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  if old.object_accepted_at is not null and new.object_accepted_at is distinct from old.object_accepted_at then
    raise exception 'COMMISSION_MILESTONE_IMMUTABLE';
  end if;
  -- Legacy customer receipts and old payouts protect historical terms only.
  -- New operating events are the commission pool received from the company and
  -- actual partner distributions made by OBEKTIKA.
  if exists(select 1 from commission_payments where lead_id=old.lead_id)
     or exists(select 1 from verified_payments where lead_id=old.lead_id)
     or exists(select 1 from company_commission_receipts where lead_id=old.lead_id)
     or exists(select 1 from partner_commission_distributions where lead_id=old.lead_id)
     or exists(select 1 from company_deal_reports
       where lead_id=old.lead_id
         and (estimate_amount is not null or contract_amount is not null))
     or old.contract_signed_at is not null
     or old.object_accepted_at is not null then
    if row(new.company_id,new.estimate_amount,new.total_pool_percent,new.platform_percent,new.partner_percent,
           new.admin_amount,new.partner_amount,new.customer_advance_required)
       is distinct from
       row(old.company_id,old.estimate_amount,old.total_pool_percent,old.platform_percent,old.partner_percent,
           old.admin_amount,old.partner_amount,old.customer_advance_required) then
      raise exception 'COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT';
    end if;
  end if;
  return new;
end;
$terms_guard$;

commit;

-- OBEKTIKA company commission settlement ledgers (2026-12-11).
-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null,
  reference_hash text not null unique,
  recorded_by text not null,
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';
