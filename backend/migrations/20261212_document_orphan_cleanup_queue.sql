-- Retryable cleanup queue for private published objects whose DB publication was denied.
-- Objects remain private and inaccessible; this queue only removes an orphaned copy.
begin;

create table if not exists document_storage_cleanup_queue (
  object_key text primary key,
  document_id uuid not null references documents(document_id) on delete restrict,
  document_version_id uuid not null references document_versions(document_version_id) on delete restrict,
  reason text not null check (reason in ('publication_denied_after_copy')),
  status text not null default 'pending' check (status in ('pending','deleted')),
  attempts integer not null default 0 check (attempts >= 0),
  last_error_code text check (last_error_code is null or last_error_code ~ '^[A-Z0-9_]{1,80}
  created_by text not null,
  deleted_by text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz,
  unique(document_id,document_version_id,object_key),
  check (object_key = 'documents/' || document_id::text || '/' || document_version_id::text),
  check ((status='pending' and deleted_at is null and deleted_by is null) or (status='deleted' and deleted_at is not null and deleted_by is not null))
);
create index if not exists document_storage_cleanup_pending_idx
  on document_storage_cleanup_queue(created_at)
  where status='pending';

create or replace function protect_document_storage_cleanup_queue()
returns trigger language plpgsql as $cleanup_queue$
begin
  if tg_op='DELETE' then raise exception 'DOCUMENT_CLEANUP_QUEUE_APPEND_ONLY'; end if;
  if row(new.object_key,new.document_id,new.document_version_id,new.reason,new.created_by,new.created_at)
     is distinct from row(old.object_key,old.document_id,old.document_version_id,old.reason,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_CLEANUP_QUEUE_IDENTITY_IMMUTABLE';
  end if;
  if old.status='deleted' and
     row(new.status,new.deleted_at,new.deleted_by,new.attempts,new.last_error_code,new.updated_at)
       is distinct from row(old.status,old.deleted_at,old.deleted_by,old.attempts,old.last_error_code,old.updated_at) then
    raise exception 'DOCUMENT_CLEANUP_QUEUE_TERMINAL_STATE_IMMUTABLE';
  end if;
  if old.status='pending' and new.status='deleted' and new.deleted_at is null then
    raise exception 'DOCUMENT_CLEANUP_QUEUE_DELETION_TIME_REQUIRED';
  end if;
  if new.attempts < old.attempts then raise exception 'DOCUMENT_CLEANUP_QUEUE_ATTEMPTS_MONOTONIC'; end if;
  return new;
end;
$cleanup_queue$;
drop trigger if exists document_storage_cleanup_queue_guard on document_storage_cleanup_queue;
create trigger document_storage_cleanup_queue_guard
before update or delete on document_storage_cleanup_queue
for each row execute function protect_document_storage_cleanup_queue();

commit;
),
  created_by text not null,
  deleted_by text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz,
  unique(document_id,document_version_id,object_key),
  check (object_key = 'documents/' || document_id::text || '/' || document_version_id::text),
  check ((status='pending' and deleted_at is null and deleted_by is null) or (status='deleted' and deleted_at is not null and deleted_by is not null))
);
create index if not exists document_storage_cleanup_pending_idx
  on document_storage_cleanup_queue(created_at)
  where status='pending';

create or replace function protect_document_storage_cleanup_queue()
returns trigger language plpgsql as $cleanup_queue$
begin
  if tg_op='DELETE' then raise exception 'DOCUMENT_CLEANUP_QUEUE_APPEND_ONLY'; end if;
  if row(new.object_key,new.document_id,new.document_version_id,new.reason,new.created_by,new.created_at)
     is distinct from row(old.object_key,old.document_id,old.document_version_id,old.reason,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_CLEANUP_QUEUE_IDENTITY_IMMUTABLE';
  end if;
  if old.status='deleted' and row(new.status,new.deleted_at,new.deleted_by) is distinct from row(old.status,old.deleted_at,old.deleted_by) then
    raise exception 'DOCUMENT_CLEANUP_QUEUE_TERMINAL_STATE_IMMUTABLE';
  end if;
  if old.status='pending' and new.status='deleted' and new.deleted_at is null then
    raise exception 'DOCUMENT_CLEANUP_QUEUE_DELETION_TIME_REQUIRED';
  end if;
  if new.attempts < old.attempts then raise exception 'DOCUMENT_CLEANUP_QUEUE_ATTEMPTS_MONOTONIC'; end if;
  return new;
end;
$cleanup_queue$;
drop trigger if exists document_storage_cleanup_queue_guard on document_storage_cleanup_queue;
create trigger document_storage_cleanup_queue_guard
before update or delete on document_storage_cleanup_queue
for each row execute function protect_document_storage_cleanup_queue();

commit;
