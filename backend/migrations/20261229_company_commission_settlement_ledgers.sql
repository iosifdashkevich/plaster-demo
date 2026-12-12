-- OBEKTIKA: company-to-platform commission receipts and partner distributions.
-- Additive only. Existing verified customer receipts and legacy commission_payments remain untouched.
-- The company pays the full agreed commission pool to OBEKTIKA; OBEKTIKA separately records partner distributions.

create table if not exists company_commission_receipts (
  receipt_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  company_id uuid not null references companies(company_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null check (length(btrim(reference_cipher)) > 0),
  reference_hash text not null unique check (length(btrim(reference_hash)) > 0),
  recorded_by text not null check (length(btrim(recorded_by)) > 0),
  recorded_at timestamptz not null default now()
);
create index if not exists company_commission_receipts_lead_idx
  on company_commission_receipts(lead_id,payment_date desc);

create table if not exists partner_commission_distributions (
  distribution_id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references leads(lead_id) on delete restrict,
  partner_id uuid not null references partners(partner_id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  payment_date date not null,
  reference_cipher text not null check (length(btrim(reference_cipher)) > 0),
  reference_hash text not null unique check (length(btrim(reference_hash)) > 0),
  recorded_by text not null check (length(btrim(recorded_by)) > 0),
  recorded_at timestamptz not null default now()
);
create index if not exists partner_commission_distributions_lead_idx
  on partner_commission_distributions(lead_id,payment_date desc);
create index if not exists partner_commission_distributions_partner_idx
  on partner_commission_distributions(partner_id,payment_date desc);

create or replace function guard_company_commission_receipt_insert()
returns trigger language plpgsql as $receipt_guard$
declare
  actual_company uuid;
  terms_company uuid;
  pool_due numeric(14,2);
  already_received numeric(14,2);
begin
  -- Lock order is always lead, then commission terms, then ledger rows.
  select company_id into actual_company
    from leads where lead_id=new.lead_id for update;
  if not found or actual_company is null or actual_company<>new.company_id then
    raise exception 'COMMISSION_RECEIPT_COMPANY_MISMATCH';
  end if;

  select company_id,round(estimate_amount*total_pool_percent/100,2)
    into terms_company,pool_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or pool_due is null or pool_due<=0 then
    raise exception 'COMMISSION_TERMS_NOT_FOUND';
  end if;
  if terms_company is distinct from new.company_id then
    raise exception 'COMMISSION_TERMS_COMPANY_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into already_received
    from company_commission_receipts where lead_id=new.lead_id;
  if round(already_received+new.amount,2)>pool_due then
    raise exception 'COMMISSION_RECEIPTS_EXCEED_POOL';
  end if;
  return new;
end;
$receipt_guard$;

drop trigger if exists company_commission_receipt_insert_guard on company_commission_receipts;
create trigger company_commission_receipt_insert_guard
before insert on company_commission_receipts
for each row execute function guard_company_commission_receipt_insert();

create or replace function guard_partner_commission_distribution_insert()
returns trigger language plpgsql as $distribution_guard$
declare
  expected_partner uuid;
  partner_due numeric(14,2);
  company_received numeric(14,2);
  already_distributed numeric(14,2);
begin
  -- Match receipt guard lock order to serialize incoming and outgoing ledger writes.
  perform 1 from leads where lead_id=new.lead_id for update;
  if not found then
    raise exception 'COMMISSION_LEAD_NOT_FOUND';
  end if;

  select partner_id,partner_amount
    into expected_partner,partner_due
    from deal_commission_terms where lead_id=new.lead_id for update;
  if not found or expected_partner is distinct from new.partner_id then
    raise exception 'COMMISSION_PARTNER_MISMATCH';
  end if;
  if exists(select 1 from commission_payments where lead_id=new.lead_id) then
    raise exception 'LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION';
  end if;

  select coalesce(sum(amount),0)::numeric(14,2)
    into company_received
    from company_commission_receipts where lead_id=new.lead_id;
  select coalesce(sum(amount),0)::numeric(14,2)
    into already_distributed
    from partner_commission_distributions where lead_id=new.lead_id;

  if round(already_distributed+new.amount,2)>partner_due then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT';
  end if;
  if round(already_distributed+new.amount,2)>company_received then
    raise exception 'PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION';
  end if;
  return new;
end;
$distribution_guard$;

drop trigger if exists partner_commission_distribution_insert_guard on partner_commission_distributions;
create trigger partner_commission_distribution_insert_guard
before insert on partner_commission_distributions
for each row execute function guard_partner_commission_distribution_insert();

create or replace function prevent_company_commission_ledger_mutation()
returns trigger language plpgsql as $immutable_guard$
begin
  raise exception 'COMMISSION_LEDGER_IMMUTABLE';
end;
$immutable_guard$;

drop trigger if exists company_commission_receipt_immutable on company_commission_receipts;
create trigger company_commission_receipt_immutable
before update or delete on company_commission_receipts
for each row execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_immutable on partner_commission_distributions;
create trigger partner_commission_distribution_immutable
before update or delete on partner_commission_distributions
for each row execute function prevent_company_commission_ledger_mutation();

-- Row-level UPDATE/DELETE guards do not fire for TRUNCATE. Add statement-level
-- guards as a second boundary so an application role with accidental TRUNCATE
-- privilege still cannot erase either financial ledger through that command.
drop trigger if exists company_commission_receipt_no_truncate on company_commission_receipts;
create trigger company_commission_receipt_no_truncate
before truncate on company_commission_receipts
for each statement execute function prevent_company_commission_ledger_mutation();

drop trigger if exists partner_commission_distribution_no_truncate on partner_commission_distributions;
create trigger partner_commission_distribution_no_truncate
before truncate on partner_commission_distributions
for each statement execute function prevent_company_commission_ledger_mutation();

create or replace view company_commission_balance_by_lead as
select
  t.lead_id,
  t.company_id,
  t.partner_id,
  t.estimate_amount,
  t.total_pool_percent,
  t.partner_amount,
  round(t.estimate_amount*t.total_pool_percent/100,2)::numeric(14,2) as pool_due,
  coalesce(r.received,0)::numeric(14,2) as pool_received,
  greatest(round(t.estimate_amount*t.total_pool_percent/100,2)-coalesce(r.received,0),0)::numeric(14,2) as pool_outstanding,
  coalesce(d.distributed,0)::numeric(14,2) as partner_distributed,
  greatest(t.partner_amount-coalesce(d.distributed,0),0)::numeric(14,2) as partner_remaining,
  (coalesce(r.received,0)-coalesce(d.distributed,0))::numeric(14,2) as platform_retained_from_received,
  exists(select 1 from commission_payments cp where cp.lead_id=t.lead_id) as legacy_history
from deal_commission_terms t
left join (
  select lead_id,sum(amount) received
  from company_commission_receipts group by lead_id
) r on r.lead_id=t.lead_id
left join (
  select lead_id,sum(amount) distributed
  from partner_commission_distributions group by lead_id
) d on d.lead_id=t.lead_id;

comment on table company_commission_receipts is
  'Immutable records of the full commission pool received by OBEKTIKA from the assigned construction company; never customer payments.';
comment on table partner_commission_distributions is
  'Immutable records of partner commission actually distributed by OBEKTIKA from commission funds received from the construction company.';
