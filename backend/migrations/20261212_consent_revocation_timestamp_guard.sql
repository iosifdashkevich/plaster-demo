-- A consent cannot be revoked before it was granted.
-- Additive and repeatable: preserve existing evidence and validate every row.
do $consent_timestamp_guard$
begin
  if not exists (
    select 1
    from pg_constraint
    where conrelid = 'consent_records'::regclass
      and conname = 'consent_records_revoked_at_not_before_granted_at_check'
  ) then
    alter table consent_records
      add constraint consent_records_revoked_at_not_before_granted_at_check
      check (
        status <> 'revoked'
        or (revoked_at is not null and revoked_at >= granted_at)
      ) not valid;
  end if;
end;
$consent_timestamp_guard$;

alter table consent_records
  validate constraint consent_records_revoked_at_not_before_granted_at_check;
