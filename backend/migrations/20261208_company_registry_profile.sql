-- Additive PLASTER PARTNERS company registry profile.
-- Safe to apply to an existing database; preserves all existing company/user/lead rows.
begin;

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
alter table companies add constraint companies_inn_format_check
  check (inn is null or inn ~ '^[0-9]{10}([0-9]{2})?$');

alter table companies drop constraint if exists companies_representative_verification_check;
alter table companies add constraint companies_representative_verification_check
  check (representative_verification_status in ('unverified','pending','verified','rejected'));

create unique index if not exists companies_inn_unique_idx
  on companies(inn) where inn is not null;

create index if not exists companies_representative_verification_idx
  on companies(representative_verification_status,created_at desc);

commit;
