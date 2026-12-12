-- A consent cannot be revoked before it was granted.
-- Additive guard: preserve existing evidence and validate every existing row.
alter table consent_records
  add constraint consent_records_revoked_at_not_before_granted_at_check
  check (
    status <> 'revoked'
    or (revoked_at is not null and revoked_at >= granted_at)
  ) not valid;

alter table consent_records
  validate constraint consent_records_revoked_at_not_before_granted_at_check;
