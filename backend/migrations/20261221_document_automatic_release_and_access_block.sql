-- OBEKTIKA automatic private document release and administrative access blocking.
-- Additive migration. Does not publish historical uploads or alter existing data.
-- Apply only after backup/restore approval and migration-order verification.

begin;

alter table documents
  add column if not exists access_blocked_at timestamptz,
  add column if not exists access_blocked_by text,
  add column if not exists access_block_note_cipher text;

alter table documents
  drop constraint if exists documents_access_block_state_check;
alter table documents
  add constraint documents_access_block_state_check
  check (
    (access_blocked_at is null and access_blocked_by is null)
    or
    (access_blocked_at is not null and access_blocked_by is not null)
  );

alter table document_audit_events
  drop constraint if exists document_audit_events_action_check;
alter table document_audit_events
  add constraint document_audit_events_action_check
  check (action in (
    'document.created','upload.intent_created','upload.completed','upload.failed',
    'scan.completed','scan.skipped','review.approved','review.rejected',
    'document.published','document.soft_deleted','access.granted',
    'document.auto_released','document.auto_rejected','document.access_blocked','document.access_unblocked'
  ));

commit;
