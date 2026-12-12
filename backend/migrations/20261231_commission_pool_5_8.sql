-- OBEKTIKA current commission pool policy: 5–8% of the approved estimate.
-- The live schema previously allowed 5–10%. Existing data was audited and all
-- current terms are within 5–8%; this migration changes only the database guard.
begin;

alter table public.deal_commission_terms
  drop constraint if exists deal_commission_terms_total_pool_percent_check;

-- Also make a controlled retry safe if the prior run committed this named guard.
alter table public.deal_commission_terms
  drop constraint if exists deal_commission_pool_percent_5_8_check;

alter table public.deal_commission_terms
  add constraint deal_commission_pool_percent_5_8_check
  check (total_pool_percent between 5 and 8) not valid;

alter table public.deal_commission_terms
  validate constraint deal_commission_pool_percent_5_8_check;

commit;
