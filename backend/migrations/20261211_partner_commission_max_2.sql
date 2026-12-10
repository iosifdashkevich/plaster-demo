-- OBEKTIKA: restore the agreed partner commission range of 1–2%.
-- Do not rewrite existing financial terms or payment history. If any deal currently
-- exceeds 2%, stop and reconcile it explicitly before applying this policy.
begin;

do $partner_range_precheck$
declare over_limit bigint;
begin
  select count(*) into over_limit
  from public.deal_commission_terms
  where partner_percent > 2;
  if over_limit > 0 then
    raise exception 'PARTNER_COMMISSION_ABOVE_AGREED_MAXIMUM: % existing deal terms exceed 2 percent; reconcile before applying this migration', over_limit;
  end if;
end;
$partner_range_precheck$;

alter table public.deal_commission_terms
  drop constraint if exists deal_commission_partner_range_check,
  drop constraint if exists deal_commission_terms_partner_percent_check;

alter table public.deal_commission_terms
  add constraint deal_commission_partner_range_check
  check (partner_percent between 1 and 2) not valid;

alter table public.deal_commission_terms
  validate constraint deal_commission_partner_range_check;

commit;
