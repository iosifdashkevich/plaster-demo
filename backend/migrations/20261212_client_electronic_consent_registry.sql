-- OBEKTIKA electronic client-consent registry.
-- Additive, synthetic-first migration. Do not apply to production until hosting/localization
-- and legal approval gates are closed. Client data is collected only after client confirmation.
create table if not exists consent_text_versions (
  purpose text not null check (purpose in ('client_processing','company_transfer')),
  version text not null,
  text_content text not null,
  sha256_hex char(64) not null check (sha256_hex ~ '^[0-9a-f]{64}$'),
  active boolean not null default false,
  created_at timestamptz not null default now(),
  primary key (purpose, version)
);
create unique index if not exists consent_text_one_active_per_purpose_idx
  on consent_text_versions(purpose) where active=true;

insert into consent_text_versions(purpose,version,text_content,sha256_hex,active)
values
('client_processing','client-processing-v1',
'Я, {{SUBJECT_NAME}}, свободно, конкретно, предметно, информированно и однозначно выражаю согласие оператору OBEKTIKA на обработку указанных мной персональных данных (ФИО, номер телефона, адрес электронной почты при указании, сведения о городе, объекте и запрошенной услуге) исключительно для рассмотрения моей заявки, связи со мной, организации взаимодействия по заявке и ведения её статуса. Настоящее согласие не разрешает передачу моих персональных данных строительной компании. С Политикой обработки персональных данных ознакомлен(а): https://obektika.ru/privacy.html. Подтверждение выполнено мной самостоятельно по одноразовой ссылке.',
encode(digest(convert_to('Я, {{SUBJECT_NAME}}, свободно, конкретно, предметно, информированно и однозначно выражаю согласие оператору OBEKTIKA на обработку указанных мной персональных данных (ФИО, номер телефона, адрес электронной почты при указании, сведения о городе, объекте и запрошенной услуге) исключительно для рассмотрения моей заявки, связи со мной, организации взаимодействия по заявке и ведения её статуса. Настоящее согласие не разрешает передачу моих персональных данных строительной компании. С Политикой обработки персональных данных ознакомлен(а): https://obektika.ru/privacy.html. Подтверждение выполнено мной самостоятельно по одноразовой ссылке.','UTF8'),'sha256'),'hex'),true),
('company_transfer','company-transfer-v1',
'Я, {{SUBJECT_NAME}}, отдельно соглашаюсь на передачу оператором OBEKTIKA строительной компании {{COMPANY_NAME}}, ИНН {{COMPANY_INN}}, адрес: {{COMPANY_ADDRESS}}, моих персональных данных, необходимых для рассмотрения и выполнения моей заявки. Политика обработки персональных данных получателя: {{COMPANY_PRIVACY_URL}}. Я понимаю, что это согласие относится только к указанной компании и не распространяется на иных получателей. Подтверждение выполнено мной самостоятельно по одноразовой ссылке.',
encode(digest(convert_to('Я, {{SUBJECT_NAME}}, отдельно соглашаюсь на передачу оператором OBEKTIKA строительной компании {{COMPANY_NAME}}, ИНН {{COMPANY_INN}}, адрес: {{COMPANY_ADDRESS}}, моих персональных данных, необходимых для рассмотрения и выполнения моей заявки. Политика обработки персональных данных получателя: {{COMPANY_PRIVACY_URL}}. Я понимаю, что это согласие относится только к указанной компании и не распространяется на иных получателей. Подтверждение выполнено мной самостоятельно по одноразовой ссылке.','UTF8'),'sha256'),'hex'),true)
on conflict (purpose,version) do nothing;

create table if not exists consent_requests (
  request_id uuid primary key default gen_random_uuid(),
  token_hash char(64) not null unique check (token_hash ~ '^[0-9a-f]{64}$'),
  purpose text not null check (purpose in ('client_processing','company_transfer')),
  text_version text not null,
  template_sha256 char(64) not null check (template_sha256 ~ '^[0-9a-f]{64}
  lead_id uuid references leads(lead_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  company_snapshot jsonb,
  created_by text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at),
  check (
    (purpose='client_processing' and partner_id is not null and lead_id is null and company_id is null and company_snapshot is null)
    or
    (purpose='company_transfer' and partner_id is null and lead_id is not null and company_id is not null and company_snapshot is not null)
  )
);
create index if not exists consent_requests_expiry_idx on consent_requests(expires_at) where consumed_at is null;
create index if not exists consent_requests_lead_idx on consent_requests(lead_id,created_at desc) where lead_id is not null;

create or replace function protect_consent_request()
returns trigger language plpgsql as $consent_request$
begin
  if row(new.token_hash,new.purpose,new.partner_id,new.lead_id,new.company_id,new.company_snapshot,new.created_by,new.created_at,new.expires_at)
     is distinct from
     row(old.token_hash,old.purpose,old.partner_id,old.lead_id,old.company_id,old.company_snapshot,old.created_by,old.created_at,old.expires_at) then
    raise exception 'CONSENT_REQUEST_IDENTITY_IMMUTABLE';
  end if;
  if old.consumed_at is not null and new.consumed_at is distinct from old.consumed_at then
    raise exception 'CONSENT_REQUEST_CONSUMPTION_IMMUTABLE';
  end if;
  if old.consumed_at is null and new.consumed_at is not null and new.consumed_at < old.created_at then
    raise exception 'CONSENT_REQUEST_CONSUMPTION_TIME_INVALID';
  end if;
  return new;
end;
$consent_request$;
drop trigger if exists consent_requests_immutable_guard on consent_requests;
create trigger consent_requests_immutable_guard before update on consent_requests
for each row execute function protect_consent_request();

create table if not exists consent_records (
  consent_id uuid primary key default gen_random_uuid(),
  request_id uuid not null unique references consent_requests(request_id) on delete restrict,
  lead_id uuid not null references leads(lead_id) on delete restrict,
  purpose text not null check (purpose in ('client_processing','company_transfer')),
  company_id uuid references companies(company_id) on delete restrict,
  company_snapshot jsonb,
  subject_name_cipher text,
  subject_phone_cipher text,
  subject_email_cipher text,
  subject_phone_hash text,
  text_version text not null,
  template_sha256 char(64) not null check (template_sha256 ~ '^[0-9a-f]{64} check (text_sha256 ~ '^[0-9a-f]{64}$'),
  text_snapshot text not null,
  granted_at timestamptz not null,
  capture_method text not null check (capture_method='client_one_time_link'),
  verification_method text not null check (verification_method='link_possession'),
  status text not null default 'active' check (status in ('active','revoked')),
  revoked_at timestamptz,
  check ((purpose='client_processing' and company_id is null and company_snapshot is null
          and subject_name_cipher is not null and subject_phone_cipher is not null and subject_phone_hash is not null)
      or (purpose='company_transfer' and company_id is not null and company_snapshot is not null)),
  check ((status='active' and revoked_at is null) or (status='revoked' and revoked_at is not null))
);
create index if not exists consent_records_lead_purpose_idx on consent_records(lead_id,purpose,status,granted_at desc);
create index if not exists consent_records_company_idx on consent_records(company_id,lead_id) where purpose='company_transfer' and status='active';

create or replace function protect_consent_record()
returns trigger language plpgsql as $consent_record$
begin
  if row(new.request_id,new.lead_id,new.purpose,new.company_id,new.company_snapshot,
         new.subject_name_cipher,new.subject_phone_cipher,new.subject_email_cipher,new.subject_phone_hash,
         new.text_version,new.template_sha256,new.text_sha256,new.text_snapshot,new.granted_at,new.capture_method,new.verification_method)
     is distinct from
     row(old.request_id,old.lead_id,old.purpose,old.company_id,old.company_snapshot,
         old.subject_name_cipher,old.subject_phone_cipher,old.subject_email_cipher,old.subject_phone_hash,
         old.text_version,old.template_sha256,old.text_sha256,old.text_snapshot,old.granted_at,old.capture_method,old.verification_method) then
    raise exception 'CONSENT_RECORD_IMMUTABLE';
  end if;
  if old.status='revoked' and (new.status is distinct from old.status or new.revoked_at is distinct from old.revoked_at) then
    raise exception 'CONSENT_REVOCATION_IMMUTABLE';
  end if;
  if old.status='active' and new.status='revoked' and new.revoked_at is null then
    raise exception 'CONSENT_REVOCATION_TIME_REQUIRED';
  end if;
  if new.status not in ('active','revoked') then raise exception 'CONSENT_STATUS_INVALID'; end if;
  return new;
end;
$consent_record$;
drop trigger if exists consent_records_immutable_guard on consent_records;
create trigger consent_records_immutable_guard before update on consent_records
for each row execute function protect_consent_record();

create table if not exists consent_events (
  event_id uuid primary key default gen_random_uuid(),
  consent_id uuid not null references consent_records(consent_id) on delete restrict,
  actor_subject text not null,
  event_type text not null check (event_type in ('consent.granted','consent.revoked')),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists consent_events_record_date_idx on consent_events(consent_id,created_at desc);
create or replace function reject_consent_event_mutation()
returns trigger language plpgsql as $consent_event$
begin
  raise exception 'CONSENT_EVENT_APPEND_ONLY';
end;
$consent_event$;
drop trigger if exists consent_events_no_update on consent_events;
create trigger consent_events_no_update before update or delete on consent_events
for each row execute function reject_consent_event_mutation();

create or replace function reject_consent_text_mutation()
returns trigger language plpgsql as $consent_text$
begin
  raise exception 'CONSENT_TEXT_VERSION_IMMUTABLE';
end;
$consent_text$;
drop trigger if exists consent_text_versions_immutable on consent_text_versions;
create trigger consent_text_versions_immutable before update or delete on consent_text_versions
for each row execute function reject_consent_text_mutation();

comment on table consent_requests is 'Hashed, one-time, short-lived client consent links; GET preview never consumes.';
comment on table consent_records is 'Immutable client-origin consent evidence with exact text snapshot and recipient binding.';
comment on table consent_events is 'Append-only consent grant and revocation history.';
),
  partner_id uuid references partners(partner_id) on delete restrict,
  lead_id uuid references leads(lead_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  company_snapshot jsonb,
  created_by text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at),
  check (
    (purpose='client_processing' and partner_id is not null and lead_id is null and company_id is null and company_snapshot is null)
    or
    (purpose='company_transfer' and partner_id is null and lead_id is not null and company_id is not null and company_snapshot is not null)
  )
);
create index if not exists consent_requests_expiry_idx on consent_requests(expires_at) where consumed_at is null;
create index if not exists consent_requests_lead_idx on consent_requests(lead_id,created_at desc) where lead_id is not null;

create or replace function protect_consent_request()
returns trigger language plpgsql as $consent_request$
begin
  if row(new.token_hash,new.purpose,new.partner_id,new.lead_id,new.company_id,new.company_snapshot,new.created_by,new.created_at,new.expires_at)
     is distinct from
     row(old.token_hash,old.purpose,old.partner_id,old.lead_id,old.company_id,old.company_snapshot,old.created_by,old.created_at,old.expires_at) then
    raise exception 'CONSENT_REQUEST_IDENTITY_IMMUTABLE';
  end if;
  if old.consumed_at is not null and new.consumed_at is distinct from old.consumed_at then
    raise exception 'CONSENT_REQUEST_CONSUMPTION_IMMUTABLE';
  end if;
  if old.consumed_at is null and new.consumed_at is not null and new.consumed_at < old.created_at then
    raise exception 'CONSENT_REQUEST_CONSUMPTION_TIME_INVALID';
  end if;
  return new;
end;
$consent_request$;
drop trigger if exists consent_requests_immutable_guard on consent_requests;
create trigger consent_requests_immutable_guard before update on consent_requests
for each row execute function protect_consent_request();

create table if not exists consent_records (
  consent_id uuid primary key default gen_random_uuid(),
  request_id uuid not null unique references consent_requests(request_id) on delete restrict,
  lead_id uuid not null references leads(lead_id) on delete restrict,
  purpose text not null check (purpose in ('client_processing','company_transfer')),
  company_id uuid references companies(company_id) on delete restrict,
  company_snapshot jsonb,
  subject_name_cipher text,
  subject_phone_cipher text,
  subject_email_cipher text,
  subject_phone_hash text,
  text_version text not null,
  text_sha256 char(64) not null check (text_sha256 ~ '^[0-9a-f]{64}$'),
  text_snapshot text not null,
  granted_at timestamptz not null,
  capture_method text not null check (capture_method='client_one_time_link'),
  verification_method text not null check (verification_method='link_possession'),
  status text not null default 'active' check (status in ('active','revoked')),
  revoked_at timestamptz,
  check ((purpose='client_processing' and company_id is null and company_snapshot is null
          and subject_name_cipher is not null and subject_phone_cipher is not null and subject_phone_hash is not null)
      or (purpose='company_transfer' and company_id is not null and company_snapshot is not null)),
  check ((status='active' and revoked_at is null) or (status='revoked' and revoked_at is not null))
);
create index if not exists consent_records_lead_purpose_idx on consent_records(lead_id,purpose,status,granted_at desc);
create index if not exists consent_records_company_idx on consent_records(company_id,lead_id) where purpose='company_transfer' and status='active';

create or replace function protect_consent_record()
returns trigger language plpgsql as $consent_record$
begin
  if row(new.request_id,new.lead_id,new.purpose,new.company_id,new.company_snapshot,
         new.subject_name_cipher,new.subject_phone_cipher,new.subject_email_cipher,new.subject_phone_hash,
         new.text_version,new.text_sha256,new.text_snapshot,new.granted_at,new.capture_method,new.verification_method)
     is distinct from
     row(old.request_id,old.lead_id,old.purpose,old.company_id,old.company_snapshot,
         old.subject_name_cipher,old.subject_phone_cipher,old.subject_email_cipher,old.subject_phone_hash,
         old.text_version,old.text_sha256,old.text_snapshot,old.granted_at,old.capture_method,old.verification_method) then
    raise exception 'CONSENT_RECORD_IMMUTABLE';
  end if;
  if old.status='revoked' and (new.status is distinct from old.status or new.revoked_at is distinct from old.revoked_at) then
    raise exception 'CONSENT_REVOCATION_IMMUTABLE';
  end if;
  if old.status='active' and new.status='revoked' and new.revoked_at is null then
    raise exception 'CONSENT_REVOCATION_TIME_REQUIRED';
  end if;
  if new.status not in ('active','revoked') then raise exception 'CONSENT_STATUS_INVALID'; end if;
  return new;
end;
$consent_record$;
drop trigger if exists consent_records_immutable_guard on consent_records;
create trigger consent_records_immutable_guard before update on consent_records
for each row execute function protect_consent_record();

create table if not exists consent_events (
  event_id uuid primary key default gen_random_uuid(),
  consent_id uuid not null references consent_records(consent_id) on delete restrict,
  actor_subject text not null,
  event_type text not null check (event_type in ('consent.granted','consent.revoked')),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists consent_events_record_date_idx on consent_events(consent_id,created_at desc);
create or replace function reject_consent_event_mutation()
returns trigger language plpgsql as $consent_event$
begin
  raise exception 'CONSENT_EVENT_APPEND_ONLY';
end;
$consent_event$;
drop trigger if exists consent_events_no_update on consent_events;
create trigger consent_events_no_update before update or delete on consent_events
for each row execute function reject_consent_event_mutation();

create or replace function reject_consent_text_mutation()
returns trigger language plpgsql as $consent_text$
begin
  raise exception 'CONSENT_TEXT_VERSION_IMMUTABLE';
end;
$consent_text$;
drop trigger if exists consent_text_versions_immutable on consent_text_versions;
create trigger consent_text_versions_immutable before update or delete on consent_text_versions
for each row execute function reject_consent_text_mutation();

comment on table consent_requests is 'Hashed, one-time, short-lived client consent links; GET preview never consumes.';
comment on table consent_records is 'Immutable client-origin consent evidence with exact text snapshot and recipient binding.';
comment on table consent_events is 'Append-only consent grant and revocation history.';
),
  text_sha256 char(64) not null check (text_sha256 ~ '^[0-9a-f]{64}$'),
  text_snapshot text not null,
  granted_at timestamptz not null,
  capture_method text not null check (capture_method='client_one_time_link'),
  verification_method text not null check (verification_method='link_possession'),
  status text not null default 'active' check (status in ('active','revoked')),
  revoked_at timestamptz,
  check ((purpose='client_processing' and company_id is null and company_snapshot is null
          and subject_name_cipher is not null and subject_phone_cipher is not null and subject_phone_hash is not null)
      or (purpose='company_transfer' and company_id is not null and company_snapshot is not null)),
  check ((status='active' and revoked_at is null) or (status='revoked' and revoked_at is not null))
);
create index if not exists consent_records_lead_purpose_idx on consent_records(lead_id,purpose,status,granted_at desc);
create index if not exists consent_records_company_idx on consent_records(company_id,lead_id) where purpose='company_transfer' and status='active';

create or replace function protect_consent_record()
returns trigger language plpgsql as $consent_record$
begin
  if row(new.request_id,new.lead_id,new.purpose,new.company_id,new.company_snapshot,
         new.subject_name_cipher,new.subject_phone_cipher,new.subject_email_cipher,new.subject_phone_hash,
         new.text_version,new.text_sha256,new.text_snapshot,new.granted_at,new.capture_method,new.verification_method)
     is distinct from
     row(old.request_id,old.lead_id,old.purpose,old.company_id,old.company_snapshot,
         old.subject_name_cipher,old.subject_phone_cipher,old.subject_email_cipher,old.subject_phone_hash,
         old.text_version,old.text_sha256,old.text_snapshot,old.granted_at,old.capture_method,old.verification_method) then
    raise exception 'CONSENT_RECORD_IMMUTABLE';
  end if;
  if old.status='revoked' and (new.status is distinct from old.status or new.revoked_at is distinct from old.revoked_at) then
    raise exception 'CONSENT_REVOCATION_IMMUTABLE';
  end if;
  if old.status='active' and new.status='revoked' and new.revoked_at is null then
    raise exception 'CONSENT_REVOCATION_TIME_REQUIRED';
  end if;
  if new.status not in ('active','revoked') then raise exception 'CONSENT_STATUS_INVALID'; end if;
  return new;
end;
$consent_record$;
drop trigger if exists consent_records_immutable_guard on consent_records;
create trigger consent_records_immutable_guard before update on consent_records
for each row execute function protect_consent_record();

create table if not exists consent_events (
  event_id uuid primary key default gen_random_uuid(),
  consent_id uuid not null references consent_records(consent_id) on delete restrict,
  actor_subject text not null,
  event_type text not null check (event_type in ('consent.granted','consent.revoked')),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists consent_events_record_date_idx on consent_events(consent_id,created_at desc);
create or replace function reject_consent_event_mutation()
returns trigger language plpgsql as $consent_event$
begin
  raise exception 'CONSENT_EVENT_APPEND_ONLY';
end;
$consent_event$;
drop trigger if exists consent_events_no_update on consent_events;
create trigger consent_events_no_update before update or delete on consent_events
for each row execute function reject_consent_event_mutation();

create or replace function reject_consent_text_mutation()
returns trigger language plpgsql as $consent_text$
begin
  raise exception 'CONSENT_TEXT_VERSION_IMMUTABLE';
end;
$consent_text$;
drop trigger if exists consent_text_versions_immutable on consent_text_versions;
create trigger consent_text_versions_immutable before update or delete on consent_text_versions
for each row execute function reject_consent_text_mutation();

comment on table consent_requests is 'Hashed, one-time, short-lived client consent links; GET preview never consumes.';
comment on table consent_records is 'Immutable client-origin consent evidence with exact text snapshot and recipient binding.';
comment on table consent_events is 'Append-only consent grant and revocation history.';
),
  partner_id uuid references partners(partner_id) on delete restrict,
  lead_id uuid references leads(lead_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  company_snapshot jsonb,
  created_by text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  check (expires_at > created_at),
  check (
    (purpose='client_processing' and partner_id is not null and lead_id is null and company_id is null and company_snapshot is null)
    or
    (purpose='company_transfer' and partner_id is null and lead_id is not null and company_id is not null and company_snapshot is not null)
  )
);
create index if not exists consent_requests_expiry_idx on consent_requests(expires_at) where consumed_at is null;
create index if not exists consent_requests_lead_idx on consent_requests(lead_id,created_at desc) where lead_id is not null;

create or replace function protect_consent_request()
returns trigger language plpgsql as $consent_request$
begin
  if row(new.token_hash,new.purpose,new.partner_id,new.lead_id,new.company_id,new.company_snapshot,new.created_by,new.created_at,new.expires_at)
     is distinct from
     row(old.token_hash,old.purpose,old.partner_id,old.lead_id,old.company_id,old.company_snapshot,old.created_by,old.created_at,old.expires_at) then
    raise exception 'CONSENT_REQUEST_IDENTITY_IMMUTABLE';
  end if;
  if old.consumed_at is not null and new.consumed_at is distinct from old.consumed_at then
    raise exception 'CONSENT_REQUEST_CONSUMPTION_IMMUTABLE';
  end if;
  if old.consumed_at is null and new.consumed_at is not null and new.consumed_at < old.created_at then
    raise exception 'CONSENT_REQUEST_CONSUMPTION_TIME_INVALID';
  end if;
  return new;
end;
$consent_request$;
drop trigger if exists consent_requests_immutable_guard on consent_requests;
create trigger consent_requests_immutable_guard before update on consent_requests
for each row execute function protect_consent_request();

create table if not exists consent_records (
  consent_id uuid primary key default gen_random_uuid(),
  request_id uuid not null unique references consent_requests(request_id) on delete restrict,
  lead_id uuid not null references leads(lead_id) on delete restrict,
  purpose text not null check (purpose in ('client_processing','company_transfer')),
  company_id uuid references companies(company_id) on delete restrict,
  company_snapshot jsonb,
  subject_name_cipher text,
  subject_phone_cipher text,
  subject_email_cipher text,
  subject_phone_hash text,
  text_version text not null,
  text_sha256 char(64) not null check (text_sha256 ~ '^[0-9a-f]{64}$'),
  text_snapshot text not null,
  granted_at timestamptz not null,
  capture_method text not null check (capture_method='client_one_time_link'),
  verification_method text not null check (verification_method='link_possession'),
  status text not null default 'active' check (status in ('active','revoked')),
  revoked_at timestamptz,
  check ((purpose='client_processing' and company_id is null and company_snapshot is null
          and subject_name_cipher is not null and subject_phone_cipher is not null and subject_phone_hash is not null)
      or (purpose='company_transfer' and company_id is not null and company_snapshot is not null)),
  check ((status='active' and revoked_at is null) or (status='revoked' and revoked_at is not null))
);
create index if not exists consent_records_lead_purpose_idx on consent_records(lead_id,purpose,status,granted_at desc);
create index if not exists consent_records_company_idx on consent_records(company_id,lead_id) where purpose='company_transfer' and status='active';

create or replace function protect_consent_record()
returns trigger language plpgsql as $consent_record$
begin
  if row(new.request_id,new.lead_id,new.purpose,new.company_id,new.company_snapshot,
         new.subject_name_cipher,new.subject_phone_cipher,new.subject_email_cipher,new.subject_phone_hash,
         new.text_version,new.text_sha256,new.text_snapshot,new.granted_at,new.capture_method,new.verification_method)
     is distinct from
     row(old.request_id,old.lead_id,old.purpose,old.company_id,old.company_snapshot,
         old.subject_name_cipher,old.subject_phone_cipher,old.subject_email_cipher,old.subject_phone_hash,
         old.text_version,old.text_sha256,old.text_snapshot,old.granted_at,old.capture_method,old.verification_method) then
    raise exception 'CONSENT_RECORD_IMMUTABLE';
  end if;
  if old.status='revoked' and (new.status is distinct from old.status or new.revoked_at is distinct from old.revoked_at) then
    raise exception 'CONSENT_REVOCATION_IMMUTABLE';
  end if;
  if old.status='active' and new.status='revoked' and new.revoked_at is null then
    raise exception 'CONSENT_REVOCATION_TIME_REQUIRED';
  end if;
  if new.status not in ('active','revoked') then raise exception 'CONSENT_STATUS_INVALID'; end if;
  return new;
end;
$consent_record$;
drop trigger if exists consent_records_immutable_guard on consent_records;
create trigger consent_records_immutable_guard before update on consent_records
for each row execute function protect_consent_record();

create table if not exists consent_events (
  event_id uuid primary key default gen_random_uuid(),
  consent_id uuid not null references consent_records(consent_id) on delete restrict,
  actor_subject text not null,
  event_type text not null check (event_type in ('consent.granted','consent.revoked')),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists consent_events_record_date_idx on consent_events(consent_id,created_at desc);
create or replace function reject_consent_event_mutation()
returns trigger language plpgsql as $consent_event$
begin
  raise exception 'CONSENT_EVENT_APPEND_ONLY';
end;
$consent_event$;
drop trigger if exists consent_events_no_update on consent_events;
create trigger consent_events_no_update before update or delete on consent_events
for each row execute function reject_consent_event_mutation();

create or replace function reject_consent_text_mutation()
returns trigger language plpgsql as $consent_text$
begin
  raise exception 'CONSENT_TEXT_VERSION_IMMUTABLE';
end;
$consent_text$;
drop trigger if exists consent_text_versions_immutable on consent_text_versions;
create trigger consent_text_versions_immutable before update or delete on consent_text_versions
for each row execute function reject_consent_text_mutation();

comment on table consent_requests is 'Hashed, one-time, short-lived client consent links; GET preview never consumes.';
comment on table consent_records is 'Immutable client-origin consent evidence with exact text snapshot and recipient binding.';
comment on table consent_events is 'Append-only consent grant and revocation history.';
