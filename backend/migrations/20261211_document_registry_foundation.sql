-- OBEKTIKA private document registry foundation.
-- Additive only. No storage provider, bucket, credentials, or public URLs are configured here.
-- Apply only after Russian-data-localized hosting, billing, backup and restore are approved.
-- Object keys are opaque private references; never return them to browser clients.

create table if not exists documents (
  document_id uuid primary key default gen_random_uuid(),
  lead_id uuid references leads(lead_id) on delete restrict,
  partner_id uuid references partners(partner_id) on delete restrict,
  company_id uuid references companies(company_id) on delete restrict,
  category text not null check (category in (
    'partner_source_material',
    'company_estimate',
    'customer_company_contract',
    'platform_company_contract',
    'partner_company_contract',
    'customer_payment_confirmation',
    'acceptance_act',
    'company_registration',
    'representative_authority'
  )),
  audience text not null check (audience in (
    'admin_only',
    'partner_and_admin',
    'company_and_admin',
    'assigned_parties_and_admin'
  )),
  title text,
  created_by text not null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  check (lead_id is not null or category in ('company_registration','representative_authority','platform_company_contract')),
  check (
    (category not in ('company_registration','representative_authority')
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_source_material'
      or (partner_id is not null and lead_id is not null))
    and (category <> 'platform_company_contract'
      or (company_id is not null and lead_id is null))
    and (category <> 'partner_company_contract'
      or (company_id is not null and partner_id is not null and lead_id is not null))
  )
);

create index if not exists documents_lead_created_idx
  on documents(lead_id, created_at desc) where deleted_at is null;
create index if not exists documents_partner_created_idx
  on documents(partner_id, created_at desc) where deleted_at is null;
create index if not exists documents_company_created_idx
  on documents(company_id, created_at desc) where deleted_at is null;
create index if not exists documents_category_created_idx
  on documents(category, created_at desc) where deleted_at is null;

create table if not exists document_versions (
  document_version_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  version_number integer not null check (version_number > 0),
  storage_key text not null unique,
  original_filename text not null,
  detected_mime_type text not null,
  byte_size bigint not null check (byte_size > 0),
  -- Digest is unknown at intent creation; trusted server-side inspection fills it after upload.
  sha256_hex char(64) check (sha256_hex is null or (sha256_hex ~ '^[0-9a-f]{64}$')),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status = 'clean' and review_status = 'approved'))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
begin
  if row(new.lead_id,new.partner_id,new.company_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.company_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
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

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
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
     (new.scan_status <> 'clean' or new.review_status <> 'approved') then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'review.approved',
    'review.rejected',
    'document.soft_deleted',
    'access.granted'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.
),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status <> 'available' or (scan_status = 'clean' and review_status = 'approved'))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
begin
  if row(new.lead_id,new.partner_id,new.company_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.company_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.sha256_hex,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.sha256_hex,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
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
     (new.scan_status <> 'clean' or new.review_status <> 'approved') then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'review.approved',
    'review.rejected',
    'document.soft_deleted',
    'access.granted'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.
)
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or sha256_hex is not null),
  check (upload_status <> 'available' or (scan_status = 'clean' and review_status = 'approved'))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
begin
  if row(new.lead_id,new.partner_id,new.company_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.company_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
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

  -- The SHA-256 is server-derived only after the object has arrived. It may be
  -- filled once while leaving pending_upload; a supplied/client digest is never trusted.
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
     (new.scan_status <> 'clean' or new.review_status <> 'approved') then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'review.approved',
    'review.rejected',
    'document.soft_deleted',
    'access.granted'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.
),
  upload_status text not null default 'pending_upload'
    check (upload_status in ('pending_upload','uploaded','quarantined','available','failed')),
  scan_status text not null default 'pending'
    check (scan_status in ('pending','clean','rejected')),
  review_status text not null default 'pending_review'
    check (review_status in ('pending_review','approved','rejected')),
  uploaded_by text not null,
  uploaded_at timestamptz,
  scan_completed_at timestamptz,
  reviewed_by text,
  reviewed_at timestamptz,
  review_note_cipher text,
  created_at timestamptz not null default now(),
  unique(document_id, version_number),
  check ((review_status = 'pending_review' and reviewed_by is null and reviewed_at is null)
      or (review_status in ('approved','rejected') and reviewed_by is not null and reviewed_at is not null)),
  check (scan_status <> 'clean' or scan_completed_at is not null),
  check (upload_status not in ('uploaded','quarantined','available') or uploaded_at is not null),
  check (upload_status <> 'available' or (scan_status = 'clean' and review_status = 'approved'))
);

create index if not exists document_versions_document_idx
  on document_versions(document_id, version_number desc);
create index if not exists document_versions_review_idx
  on document_versions(review_status, created_at desc);
create index if not exists document_versions_scan_idx
  on document_versions(scan_status, created_at desc);

-- A lead-scoped document must match the lead's partner and, when supplied,
-- the lead's assigned company. A company cannot attach a document to another tenant.
create or replace function enforce_document_lead_scope()
returns trigger
language plpgsql
as $document_scope$
declare
  lead_partner_id uuid;
  lead_company_id uuid;
begin
  if new.lead_id is null then
    return new;
  end if;
  select partner_id, company_id into lead_partner_id, lead_company_id
  from leads where lead_id = new.lead_id;
  if not found then
    raise exception 'DOCUMENT_LEAD_NOT_FOUND';
  end if;
  if new.partner_id is not null and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_SCOPE_MISMATCH';
  end if;
  if new.company_id is not null and new.company_id is distinct from lead_company_id then
    raise exception 'DOCUMENT_COMPANY_SCOPE_MISMATCH';
  end if;
  if new.category = 'partner_source_material' and new.partner_id is distinct from lead_partner_id then
    raise exception 'DOCUMENT_PARTNER_REQUIRED';
  end if;
  if new.category in ('company_estimate','customer_company_contract','customer_payment_confirmation','acceptance_act')
     and (new.company_id is null or new.company_id is distinct from lead_company_id) then
    raise exception 'DOCUMENT_ASSIGNED_COMPANY_REQUIRED';
  end if;
  return new;
end;
$document_scope$;

drop trigger if exists documents_lead_scope_guard on documents;
create trigger documents_lead_scope_guard
before insert or update of lead_id, partner_id, company_id, category on documents
for each row execute function enforce_document_lead_scope();

-- Logical document identity and ownership are immutable. Soft deletion is allowed.
create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
begin
  if row(new.lead_id,new.partner_id,new.company_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.company_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;
  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

drop trigger if exists documents_identity_guard on documents;
create trigger documents_identity_guard
before update on documents
for each row execute function protect_document_identity();

-- Binary metadata and storage key never change. State changes are one-way and
-- approval is impossible until scanning has explicitly completed cleanly.
create or replace function protect_document_version()
returns trigger
language plpgsql
as $document_version$
begin
  if row(new.document_id,new.version_number,new.storage_key,new.original_filename,
         new.detected_mime_type,new.byte_size,new.sha256_hex,new.uploaded_by,new.created_at)
     is distinct from
     row(old.document_id,old.version_number,old.storage_key,old.original_filename,
         old.detected_mime_type,old.byte_size,old.sha256_hex,old.uploaded_by,old.created_at) then
    raise exception 'DOCUMENT_VERSION_CONTENT_IMMUTABLE';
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
     (new.scan_status <> 'clean' or new.review_status <> 'approved') then
    raise exception 'DOCUMENT_NOT_APPROVED_FOR_ACCESS';
  end if;
  return new;
end;
$document_version$;

drop trigger if exists document_versions_immutability_guard on document_versions;
create trigger document_versions_immutability_guard
before update on document_versions
for each row execute function protect_document_version();

create table if not exists document_audit_events (
  event_id uuid primary key default gen_random_uuid(),
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid references document_versions(document_version_id) on delete restrict,
  actor_subject text not null,
  action text not null check (action in (
    'document.created',
    'upload.intent_created',
    'upload.completed',
    'upload.failed',
    'scan.completed',
    'review.approved',
    'review.rejected',
    'document.soft_deleted',
    'access.granted'
  )),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists document_audit_document_date_idx
  on document_audit_events(document_id, created_at desc);
create index if not exists document_audit_actor_date_idx
  on document_audit_events(actor_subject, created_at desc);

create or replace function reject_document_audit_mutation()
returns trigger
language plpgsql
as $document_audit$
begin
  raise exception 'DOCUMENT_AUDIT_APPEND_ONLY';
end;
$document_audit$;

drop trigger if exists document_audit_no_update on document_audit_events;
create trigger document_audit_no_update
before update or delete on document_audit_events
for each row execute function reject_document_audit_mutation();

-- Application role must not bypass API authorization or mutate audit history.
-- Grant statements are intentionally omitted: deployment role names vary by host.
