-- OBEKTIKA account identity separation.
-- Preserve every existing login identifier while separating partner phone login
-- from the independently verified recovery email. Additive and safe to apply once.
begin;

alter table users add column if not exists login_hash text;
alter table users add column if not exists login_cipher text;
alter table users add column if not exists email_verified_at timestamptz;
alter table users add column if not exists phone_cipher text;
alter table users add column if not exists pending_email_hash text;
alter table users add column if not exists pending_email_cipher text;
create unique index if not exists users_pending_email_hash_unique_idx on users(pending_email_hash) where pending_email_hash is not null;

-- Existing email_hash/email_cipher values are the current login identifier for
-- every role. For partners that identifier is a phone; for admins/companies it
-- is an email. Copy first so no account loses its existing login.
update users
set login_hash = coalesce(login_hash, email_hash),
    login_cipher = coalesce(login_cipher, email_cipher)
where login_hash is null or login_cipher is null;

-- A partner's old email_* columns actually contain their phone. Move that
-- identifier to login_* and leave the recovery-email fields empty until the
-- partner adds and verifies a real email address.
update users
set email_hash = null,
    email_cipher = null,
    email_verified_at = null
where role = 'partner';

alter table users alter column login_hash set not null;
alter table users alter column login_cipher set not null;
alter table users alter column email_hash drop not null;
alter table users alter column email_cipher drop not null;

create unique index if not exists users_login_hash_unique_idx
  on users(login_hash);
create unique index if not exists users_email_hash_unique_idx
  on users(email_hash) where email_hash is not null;

alter table partner_applications add column if not exists email_hash text;
alter table partner_applications add column if not exists email_cipher text;
create index if not exists partner_applications_email_hash_idx
  on partner_applications(email_hash) where email_hash is not null;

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
create index if not exists auth_email_tokens_user_purpose_idx
  on auth_email_tokens(user_id,purpose,created_at desc);
create index if not exists auth_email_tokens_expiry_idx
  on auth_email_tokens(expires_at) where consumed_at is null;

-- Outbox stores encrypted delivery data and opaque provider state only.
-- It permits safe retry after transient provider errors without storing plaintext PII.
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
create index if not exists transactional_email_outbox_pending_idx
  on transactional_email_outbox(created_at) where status in ('pending','failed');

commit;
