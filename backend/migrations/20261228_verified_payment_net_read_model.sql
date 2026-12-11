-- OBEKTIKA: read-only net customer receipt projections.
-- Additive only: does not alter source ledgers or switch API consumers.
begin;

-- Read-only canonical net receipt projections. These views are intentionally not
-- wired into API eligibility or cabinet responses until every consumer is migrated.
create or replace view verified_payment_net_by_payment as
select p.payment_id,p.report_id,p.lead_id,p.company_id,p.partner_id,
       p.amount::numeric(14,2) as gross_amount,
       coalesce(a.refund_amount,0)::numeric(14,2) as refunded_amount,
       coalesce(a.reversal_amount,0)::numeric(14,2) as reversed_amount,
       coalesce(a.adjusted_amount,0)::numeric(14,2) as adjusted_amount,
       greatest(0::numeric,p.amount-coalesce(a.adjusted_amount,0))::numeric(14,2) as net_amount,
       coalesce(a.adjustment_count,0)::int as adjustment_count,
       a.last_adjustment_date
  from verified_payments p
  left join (
    select payment_id,
           sum(amount) filter (where adjustment_kind='refund')::numeric(14,2) as refund_amount,
           sum(amount) filter (where adjustment_kind='reversal')::numeric(14,2) as reversal_amount,
           sum(amount)::numeric(14,2) as adjusted_amount,
           count(*)::int as adjustment_count,
           max(adjustment_date) as last_adjustment_date
      from verified_payment_adjustments
     group by payment_id
  ) a on a.payment_id=p.payment_id;

create or replace view verified_payment_net_by_lead as
select lead_id,company_id,partner_id,
       sum(gross_amount)::numeric(14,2) as gross_amount,
       sum(refunded_amount)::numeric(14,2) as refunded_amount,
       sum(reversed_amount)::numeric(14,2) as reversed_amount,
       sum(adjusted_amount)::numeric(14,2) as adjusted_amount,
       sum(net_amount)::numeric(14,2) as net_amount,
       sum(adjustment_count)::int as adjustment_count,
       count(*)::int as receipt_count
  from verified_payment_net_by_payment
 group by lead_id,company_id,partner_id;

commit;
