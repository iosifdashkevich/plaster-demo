-- OBEKTIKA: allow private document uploads with mandatory manual review when AV is not configured.
-- Additive migration: keep the original document registry migration unchanged.
begin;

do $$
declare
  c record;
begin
  -- Remove only the original scan-status CHECK constraint.
  for c in
    select conname
    from pg_constraint
    where conrelid='document_versions'::regclass
      and contype='c'
      and pg_get_constraintdef(oid) ilike '%scan_status%'
      and pg_get_constraintdef(oid) ilike '%clean%'
      and pg_get_constraintdef(oid) ilike '%rejected%'
  loop
    execute format('alter table document_versions drop constraint %I', c.conname);
  end loop;

  -- Remove only the original availability CHECK constraint.
  for c in
    select conname
    from pg_constraint
    where conrelid='document_versions'::regclass
      and contype='c'
      and pg_get_constraintdef(oid) ilike '%upload_status%'
      and pg_get_constraintdef(oid) ilike '%available%'
      and pg_get_constraintdef(oid) ilike '%scan_status%'
  loop
    execute format('alter table document_versions drop constraint %I', c.conname);
  end loop;

  -- Extend the append-only audit action allowlist without assuming its generated name.
  for c in
    select conname
    from pg_constraint
    where conrelid='document_audit_events'::regclass
      and contype='c'
      and pg_get_constraintdef(oid) ilike '%action%'
      and pg_get_constraintdef(oid) ilike '%scan.completed%'
  loop
    execute format('alter table document_audit_events drop constraint %I', c.conname);
  end loop;
end $$;

alter table document_versions
  add constraint document_versions_scan_status_check
  check (scan_status in ('pending','clean','rejected','not_scanned'));

alter table document_versions
  add constraint document_versions_available_state_check
  check (upload_status <> 'available'
    or (scan_status in ('clean','not_scanned') and review_status='approved'));

alter table document_audit_events
  add constraint document_audit_events_action_check
  check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'scan.skipped',
    'review.approved',
    'review.rejected',
    'document.published',
    'document.soft_deleted',
    'access.granted'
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
  if new.review_status <> 'pending_review'
     and (new.scan_status not in ('clean','not_scanned') or new.reviewed_by is null or new.reviewed_at is null) then
    raise exception 'DOCUMENT_REVIEW_REQUIRES_VERIFIABLE_UPLOAD';
  end if;
  if new.upload_status = 'available'
     and (new.scan_status not in ('clean','not_scanned') or new.review_status <> 'approved') then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

commit;
