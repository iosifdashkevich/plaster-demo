-- Store the verified public privacy-policy URL of each construction company.
-- Additive only; do not apply to production until the approved deployment plan is signed off.
alter table companies
  add column if not exists privacy_policy_url text;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid='public.companies'::regclass
      and conname='companies_privacy_policy_url_https_check'
  ) then
    alter table companies
      add constraint companies_privacy_policy_url_https_check
      check (privacy_policy_url is null or (
        length(privacy_policy_url) between 12 and 500
        and privacy_policy_url ~ '^https://[^[:space:]]+$'
      ));
  end if;
end $$;

