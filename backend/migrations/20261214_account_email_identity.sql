-- OBEKTIKA account identity separation.
-- Email becomes the only login identifier. Required phone contacts remain encrypted
-- separately. Existing partner application emails are backfilled where unambiguous.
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

-- Legacy partner email_* values actually contain their phone. Preserve the phone
-- in the dedicated encrypted contact column, then clear the misleading email fields.
update users u
set phone_cipher = coalesce(u.phone_cipher, p.contact_cipher),
    email_hash = null,
    email_cipher = null,
    email_verified_at = null
from partners p
where p.user_id = u.user_id and u.role = 'partner';

-- Recover the real email from the consumed partner invitation/application.
-- Only backfill addresses belonging to exactly one partner and not already used
-- by another account. Ambiguous records remain phone-contact-only and require
-- an administrator-assisted correction; they are never guessed.
with ranked as (
  select p.user_id, a.email_hash, a.email_cipher,
         row_number() over (partition by p.user_id order by i.consumed_at desc, a.created_at desc nulls last) as rn
  from partners p
  join partner_invitations i on i.application_id = (
    select pi.application_id from partner_invitations pi
    where pi.consumed_at is not null
      and pi.application_id in (select pa.application_id from partner_applications pa where pa.email_hash is not null and pa.email_cipher is not null)
    order by pi.consumed_at desc limit 1
  )
  join partner_applications a on a.application_id = i.application_id
  where p.user_id is not null and i.consumed_at is not null
    and a.email_hash is not null and a.email_cipher is not null
),
unique_partner_emails as (
  select r.user_id, r.email_hash, r.email_cipher
  from ranked r
  where r.rn = 1
    and (select count(distinct p2.user_id)
         from partners p2
         join partner_invitations i2 on i2.application_id in (
           select a2.application_id from partner_applications a2 where a2.email_hash = r.email_hash
         )
         where p2.user_id is not null and i2.consumed_at is not null) = 1
)
update users u
set login_hash = e.email_hash,
    login_cipher = e.email_cipher,
    email_hash = e.email_hash,
    email_cipher = e.email_cipher
from unique_partner_emails e
where u.user_id = e.user_id
  and not exists (
    select 1 from users other
    where other.user_id <> u.user_id
      and (other.login_hash = e.email_hash or other.email_hash = e.email_hash)
  );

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
