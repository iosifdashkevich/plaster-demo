-- OBEKTIKA retryable cleanup tracking for published document quarantine objects.
-- A published private copy remains authoritative. This marker only records successful
-- deletion of the original quarantine copy; it does not change document availability.
-- Apply after 20261221_document_automatic_release_and_access_block.sql.

begin;

alter table document_versions
  add column if not exists quarantine_deleted_at timestamptz;

create index if not exists document_versions_pending_quarantine_cleanup_idx
  on document_versions(uploaded_at)
  where upload_status='available' and quarantine_deleted_at is null;

alter table document_audit_events
  drop constraint if exists document_audit_events_action_check;
alter table document_audit_events
  add constraint document_audit_events_action_check
  check (action in (
    'document.created','upload.intent_created','upload.completed','upload.failed',
    'scan.completed','scan.skipped','review.approved','review.rejected',
    'document.published','document.soft_deleted','access.granted',
    'document.auto_released','document.auto_rejected','document.access_blocked',
    'document.access_unblocked','document.quarantine_cleaned'
  ));

commit;
