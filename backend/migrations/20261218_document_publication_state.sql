-- OBEKTIKA two-phase private document publication.
-- Additive only; do not apply until hosting, backups and data-localization are approved.
alter table document_versions add column if not exists published_storage_key text;
create unique index if not exists document_versions_published_storage_key_uq
  on document_versions(published_storage_key) where published_storage_key is not null;

alter table document_versions drop constraint if exists document_versions_available_key_check;
alter table document_versions add constraint document_versions_available_key_check
  check (upload_status <> 'available' or published_storage_key is not null) not valid;
alter table document_versions validate constraint document_versions_available_key_check;

create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
  end if;
  if old.published_storage_key is not null and new.published_storage_key is distinct from old.published_storage_key then
    raise exception 'DOCUMENT_PUBLISHED_STORAGE_KEY_IMMUTABLE';
  end if;
  if old.published_storage_key is null and new.published_storage_key is not null
     and (old.upload_status <> 'quarantined' or new.upload_status <> 'available'
       or old.scan_status <> 'clean' or old.review_status <> 'approved') then
    raise exception 'DOCUMENT_PUBLICATION_TRANSITION_INVALID';
  end if;
  if old.sha256_hex is not null and new.sha256_hex is distinct from old.sha256_hex then
    raise exception 'DOCUMENT_VERSION_DIGEST_IMMUTABLE';
  end if;
  if old.sha256_hex is null and new.sha256_hex is not null
     and (old.upload_status <> 'pending_upload' or new.upload_status not in ('uploaded','quarantined')) then
    raise exception 'DOCUMENT_VERSION_DIGEST_TRANSITION_INVALID';
  end if;
  if old.upload_status in ('available','failed') and new.upload_status is distinct from old.upload_status then
    raise exception 'DOCUMENT_UPLOAD_STATE_IMMUTABLE';
  end if;
  if old.scan_status <> 'pending' and new.scan_status is distinct from old.scan_status then
    raise exception 'DOCUMENT_SCAN_STATE_IMMUTABLE';
  end if;
  if old.review_status <> 'pending_review' and new.review_status is distinct from old.review_status then
    raise exception 'DOCUMENT_REVIEW_DECISION_IMMUTABLE';
  end if;
  if new.review_status <> 'pending_review' and
     (new.scan_status <> 'clean' or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status <> 'clean' or new.review_status <> 'approved' or new.published_storage_key is null) then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

alter table document_audit_events drop constraint if exists document_audit_events_action_check;
alter table document_audit_events add constraint document_audit_events_action_check
  check (action in (
    'document.created','upload.intent_created','upload.completed','upload.failed',
    'scan.completed','review.approved','review.rejected','document.published',
    'document.soft_deleted','access.granted'
  ));
