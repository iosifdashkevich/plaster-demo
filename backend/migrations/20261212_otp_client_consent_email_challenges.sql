-- OBEKTIKA client-consent email OTP challenges.
-- Additive only. Do not apply to production until legal and infrastructure gates are approved.
-- Plaintext email addresses and OTP codes are deliberately never stored here.
create table if not exists consent_email_otp_challenges (
  challenge_id uuid primary key,
  request_id uuid not null references consent_requests(request_id) on delete restrict,
  purpose text not null check (purpose in ('client_processing','company_transfer')),
  lead_id uuid references leads(lead_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  email_hash char(64) not null check (email_hash ~ '^[0-9a-f]{64}$'),
  code_hash char(64) not null check (code_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  attempts smallint not null default 0 check (attempts between 0 and 5),
  resend_count smallint not null default 0 check (resend_count between 0 and 3),
  consumed_at timestamptz,
  invalidated_at timestamptz,
  check (expires_at > created_at),
  check (
    (purpose='client_processing' and lead_id is null and company_id is null)
    or
    (purpose='company_transfer' and lead_id is not null and company_id is not null)
  ),
  check (consumed_at is null or invalidated_at is null)
);
create index if not exists consent_email_otp_request_idx
  on consent_email_otp_challenges(request_id,purpose,created_at desc);
create index if not exists consent_email_otp_expiry_idx
  on consent_email_otp_challenges(expires_at)
  where consumed_at is null and invalidated_at is null;
create unique index if not exists consent_email_otp_one_active_challenge_idx
  on consent_email_otp_challenges(request_id,purpose)
  where consumed_at is null and invalidated_at is null;

create index if not exists consent_email_otp_email_created_idx
  on consent_email_otp_challenges(email_hash,created_at desc);
