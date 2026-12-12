-- Single-use server-issued receipts for separate partner application consent.
-- Additive and repeatable. Existing immutable consent evidence remains unchanged.
alter table partner_application_consent_records
  add column if not exists receipt_nonce char(64);

-- Existing evidence remains readable; new application evidence uses a signed server receipt.
alter table partner_application_consent_records
  drop constraint if exists partner_application_consent_records_capture_method_check;
alter table partner_application_consent_records
  add constraint partner_application_consent_records_capture_method_check
  check (capture_method in ('separate_checkbox','server_signed_receipt')) not valid;
alter table partner_application_consent_records
  validate constraint partner_application_consent_records_capture_method_check;

do $migration$
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid='public.partner_application_consent_records'::regclass
      and conname='partner_application_consent_receipt_nonce_format'
  ) then
    alter table partner_application_consent_records
      add constraint partner_application_consent_receipt_nonce_format
      check (receipt_nonce is null or receipt_nonce ~ '^[0-9a-f]{64}$') not valid;
  end if;
end
$migration$;

alter table partner_application_consent_records
  validate constraint partner_application_consent_receipt_nonce_format;

create unique index if not exists partner_application_consent_receipt_nonce_uidx
  on partner_application_consent_records(receipt_nonce)
  where receipt_nonce is not null;
