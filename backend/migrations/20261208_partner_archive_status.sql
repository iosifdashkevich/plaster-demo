BEGIN;

ALTER TABLE partners
  DROP CONSTRAINT IF EXISTS partners_status_check;

ALTER TABLE partners
  ADD CONSTRAINT partners_status_check
  CHECK (status IN ('pending', 'active', 'blocked', 'archived'));

COMMIT;
