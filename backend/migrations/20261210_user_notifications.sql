-- Apply once to the production PostgreSQL database before deploying the notifications API.
-- Notifications contain no client contact details and are scoped to authenticated user IDs.
create table if not exists user_notifications (
  notification_id uuid primary key default gen_random_uuid(),
  recipient_user_id uuid not null references users(user_id) on delete cascade,
  recipient_role text not null check (recipient_role in ('admin','partner','company')),
  event_type text not null check (length(event_type) between 1 and 80),
  title text not null check (length(title) between 1 and 120),
  body text not null check (length(body) between 1 and 500),
  entity_type text not null check (entity_type in ('lead','report','commission','company','application')),
  entity_id uuid,
  action_path text not null check (action_path like '/%'),
  dedupe_key text unique,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists user_notifications_recipient_created_idx
  on user_notifications(recipient_user_id, created_at desc);
create index if not exists user_notifications_unread_idx
  on user_notifications(recipient_user_id, created_at desc) where read_at is null;
