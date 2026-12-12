-- Permit private document upload while antivirus is deliberately deferred.
-- "not_scanned" is distinct from "clean". Eligible uploads are automatically released
-- after server-side signature/MIME, size and SHA-256 verification; review columns remain
-- for compatibility and system:auto_upload records the automated decision. Apply only
-- after backup/restore approval and the documented data-localization/security gates.
begin;

alter table document_versions drop constraint if exists document_versions_scan_status_check;
alter table document_versions add constraint document_versions_scan_status_check
  check (scan_status in ('pending','clean','rejected','not_scanned'));

alter table document_versions drop constraint if exists document_versions_upload_status_check;
alter table document_versions add constraint document_versions_upload_status_check
  check (upload_status in ('pending_upload','uploaded','quarantined','available','failed'));

alter table document_versions drop constraint if exists document_versions_review_status_check;
alter table document_versions add constraint document_versions_review_status_check
  check (review_status in ('pending_review','approved','rejected'));

-- The original "available" gate was created as an unnamed CHECK constraint.
-- Never rely on PostgreSQL's generated check4/check7 numbering: locate the exact
-- semantic predicate and replace only that gate, preserving the independent
-- scan_completed_at and uploaded_at integrity checks.
do $replace_available_gate$
declare
  available_gate_name text;
begin
  select conname into available_gate_name
  from pg_constraint
  where conrelid = 'public.document_versions'::regclass
    and contype = 'c'
    and pg_get_constraintdef(oid) ~* 'upload_status.*available.*scan_status.*clean.*review_status.*approved';

  if available_gate_name is null then
    raise exception 'DOCUMENT_AVAILABLE_GATE_NOT_FOUND';
  end if;

  execute format('alter table public.document_versions drop constraint %I', available_gate_name);
end;
$replace_available_gate$;

alter table document_versions drop constraint if exists document_versions_available_review_check;
alter table document_versions add constraint document_versions_available_review_check
  check (upload_status <> 'available' or (scan_status in ('clean','not_scanned') and review_status='approved'));

alter table document_audit_events drop constraint if exists document_audit_events_action_check;
alter table document_audit_events add constraint document_audit_events_action_check
  check (action in (
    'document.created','upload.intent_created','upload.completed','upload.failed',
    'scan.completed','scan.skipped','review.approved','review.rejected',
    'document.published','document.soft_deleted','access.granted'
  ));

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
       or old.scan_status not in ('clean','not_scanned') or old.review_status <> 'approved') then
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
     (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_ELIGIBLE_SCAN_STATE';
  end if;
  if new.upload_status = 'available' and
     (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved') then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

commit;
