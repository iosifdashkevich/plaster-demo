-- OBEKTIKA persistent API rate limiting.
-- The runtime uses this shared table on every API request. Install it before
-- deploying the PostgreSQL rate limiter; no raw IP addresses are stored.
begin;

create table if not exists public.api_rate_limits (
  bucket_key text not null,
  bucket_start timestamptz not null,
  hits integer not null check (hits > 0),
  primary key (bucket_key, bucket_start)
);

create index if not exists api_rate_limits_retention_idx
  on public.api_rate_limits(bucket_start);

commit;
