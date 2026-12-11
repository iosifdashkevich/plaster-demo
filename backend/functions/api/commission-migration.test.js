import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration = await readFile(new URL("../../migrations/2026-12-08-commission-split.sql", import.meta.url), "utf8");
const payoutDateMigration = await readFile(new URL("../../migrations/20261223_commission_payout_actual_date_guard.sql", import.meta.url), "utf8");
const schema = await readFile(new URL("../../schema.sql", import.meta.url), "utf8");
const repository = await readFile(new URL("./postgres-repository.js", import.meta.url), "utf8");
const adminPage = await readFile(new URL("../../../admin.html", import.meta.url), "utf8");
const partnerPage = await readFile(new URL("../../../partner.html", import.meta.url), "utf8");
const contractMigration = await readFile(new URL("../../migrations/20261209_lead_contract_clearance.sql", import.meta.url), "utf8");
const residualMigration = await readFile(new URL("../../migrations/20261209_commission_partner_1_3_admin_residual.sql", import.meta.url), "utf8");
const termsLockMigration = await readFile(new URL("../../migrations/20261212_commission_terms_lock_after_customer_payment.sql", import.meta.url), "utf8");

test("contract and commission migration has valid PostgreSQL DO block termination", () => {
  assert.match(contractMigration, /END;\s*\$commission_constraint_update\$;/);
  assert.match(contractMigration, /lead_contract_clearances/i);
  assert.match(contractMigration, /total_pool_percent BETWEEN 5 AND 8/i);
  // NOT VALID preserves older signed terms while enforcing the new range on future writes.
  assert.match(contractMigration, /total_pool_percent BETWEEN 5 AND 8\) NOT VALID/i);
  assert.match(contractMigration, /partner_percent BETWEEN 1 AND 3\) NOT VALID/i);
});

test("new migration assigns the pool remainder to admin and expands partner range", () => {
  assert.match(residualMigration, /partner_percent between 1 and 3/i);
  assert.match(residualMigration, /total_pool_percent[\s\S]*partner_percent/i);
  assert.ok(residualMigration.includes("set admin_amount = round(t.estimate_amount*t.total_pool_percent/100,2) - round(t.estimate_amount*t.partner_percent/100,2),"));
  assert.match(residualMigration, /not exists\s*\(\s*select 1 from commission_payments/i);
});

test("admin payout calendar permits historical transfer dates but blocks future dates", () => {
  const start=adminPage.indexOf("async function recordCommission(");
  const end=adminPage.indexOf("async function loadCommission(",start);
  const payoutUi=adminPage.slice(start,end);
  assert.match(payoutUi,/фактическую дату перевода/i);
  assert.match(payoutUi,/\{max:today,value:today\}/);
  assert.doesNotMatch(payoutUi,/\{min:today,value:today\}/);
});

test("partner commission policy consistently allows the agreed 1–3 percent range", () => {
  assert.ok(adminPage.includes("Ставка партнёра, 1–3%:"));
  assert.ok(adminPage.includes("partner>3"));
  assert.match(residualMigration, /partner_percent between 1 and 3/i);
  assert.doesNotMatch(adminPage, /1–2%|partner>2/);
});

test("commission terms enforce total pool split and money calculations", () => {
  assert.match(migration, /total_pool_percent between 5 and 8/i);
  assert.match(migration, /partner_percent between 1 and 3/i);
  assert.match(migration, /round\(estimate_amount\*total_pool_percent\/100,2\)-round\(estimate_amount\*partner_percent\/100,2\)/i);
  assert.match(migration, /round\(admin_percent \+ partner_percent,2\)<=round\(total_pool_percent,2\)/i);
  assert.match(migration, /round\(admin_amount\+partner_amount,2\)=round\(estimate_amount\*total_pool_percent\/100,2\)/i);
});

test("commission payout ledger separates admin and two partner installments", () => {
  for (const kind of ["admin_single", "partner_first", "partner_second"]) assert.match(migration, new RegExp("'" + kind + "'"));
  assert.match(migration, /unique\(lead_id,payment_kind\)/i);
  assert.match(migration, /commission_payment_immutable/i);
});

test("terms retain locked financial amounts while milestones remain editable", () => {
  assert.match(migration, /COMMISSION_TERMS_LOCKED_AFTER_PAYMENT/);
  assert.match(migration, /object_accepted_at/i);
  assert.match(migration, /contract_signed_at/i);
});

test("first commission payouts require a signed contract and verified customer payments of at least the enforced 8% advance", () => {
  assert.match(repository, /const advanceReady\s*=\s*milestoneReached\(terms\.contract_signed_at\)&&toKopeks\(customerPaid\)>0&&toKopeks\(customerPaid\)>=toKopeks\(terms\.customer_advance_required\|\|0\)/);
  assert.match(repository, /const milestoneReached\s*=\s*value\s*=>/);
  assert.match(repository, /day <= businessDate\(clock\(\)\)/);
  assert.match(repository, /const customerAdvanceRequired\s*=\s*percentOfMoney\(terms\.estimateAmount,8\)/);
  assert.match(repository, /customer_advance_required/);
});

test("database guard locks commission terms after customer payments or milestones", () => {
  for (const source of [schema, termsLockMigration]) {
    assert.match(source, /exists\s*\(select 1 from verified_payments where lead_id=old\.lead_id\)/i);
    assert.match(source, /COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT/);
    assert.match(source, /COMMISSION_MILESTONE_IMMUTABLE/);
  }
  assert.match(termsLockMigration, /new\.company_id[\s\S]*new\.customer_advance_required/i);
});

test("contract and acceptance dates prevent backdating while actual commission payouts allow historical dates", () => {
  assert.ok(adminPage.includes("function chooseDate(title,description"), "commission dates use the accessible calendar picker");
  assert.ok(adminPage.includes("сегодня или будущая дата. Прошедшие даты запрещены"), "contract and acceptance dates cannot be backdated");
  assert.ok(adminPage.includes('chooseDate("Дата подписания договора","Укажите дату подписания: сегодня или будущая дата. Прошедшие даты запрещены. Если договор ещё не подписан, пропустите этот шаг.",{min:today,optional:true})'), "contract signing date cannot be backdated and may be deferred");
  assert.ok(adminPage.includes('if(signed){accepted=await chooseDate("Дата приёмки объекта"'), "initial setup must offer acceptance only after a signing date");
  assert.ok(adminPage.includes('if(!t.objectAcceptedAt&&(t.contractSignedAt||signed))'), "later acceptance must remain unavailable until contract signing is recorded");
  assert.ok(adminPage.includes('chooseDate("Фактическая дата приёмки объекта","Доступна только после фиксации подписания договора.'), "acceptance date picker explains the signing prerequisite");
  const payoutStart=adminPage.indexOf("async function recordCommission(");
  const payoutEnd=adminPage.indexOf("async function loadCommission(",payoutStart);
  const payoutUi=adminPage.slice(payoutStart,payoutEnd);
  assert.match(payoutUi,/\{max:today,value:today\}/, "actual payout date permits historical dates and defaults to today");
  assert.match(payoutUi,/прошедшую дату[\s\S]*будущую дату выбрать нельзя/i, "actual payout date explains the allowed date range");
  assert.doesNotMatch(adminPage, /Сумма аванса клиента, которую компания должна получить до выплат/);
  assert.match(adminPage, /customerAdvanceRequired:\(percentMoney\(estimate,8\)\)\.toFixed\(2\)/, "admin save request must carry the derived 8% threshold using integer kopeks");
  assert.doesNotMatch(adminPage, /<input[^>]*customerAdvanceRequired/i, "admin must not manually edit the customer advance threshold");
  assert.match(repository, /const customerAdvanceRequired\s*=\s*percentOfMoney\(terms\.estimateAmount,8\)/, "repository independently enforces the 8% threshold using integer kopeks");
  assert.ok(adminPage.includes("Минимальный аванс клиента · 8% от сметы"), "admin must see the automatically calculated minimum advance");
  assert.ok(adminPage.includes("Осталось до минимального аванса"), "admin must see the remaining amount to the advance threshold");
});


test("approved estimate contract-base migration synchronizes contract amount without changing payments", async () => {
  const migration = await readFile(new URL("../../migrations/2026-12-08-approved-estimate-contract-base.sql", import.meta.url), "utf8");
  assert.match(migration, /set contract_amount\s*=\s*t\.estimate_amount/i);
  assert.match(migration, /l\.contract_amount is distinct from t\.estimate_amount/i);
  assert.doesNotMatch(migration, /delete from|update commission_payments|insert into commission_payments/i);
});


test("8 percent customer advance migration raises lower existing thresholds and adds a database constraint", async () => {
  const migration = await readFile(new URL("../../migrations/20261210_customer_advance_minimum_8_percent.sql", import.meta.url), "utf8");
  assert.match(migration, /greatest\s*\([\s\S]*round\s*\(estimate_amount\s*\*\s*0\.08\s*,\s*2\)/i);
  assert.match(migration, /deal_commission_terms_min_advance_8pct/i);
  assert.match(migration, /check\s*\(customer_advance_required\s*>=\s*round\(estimate_amount\s*\*\s*0\.08\s*,\s*2\)\)/i);
  assert.match(migration, /begin;[\s\S]*commit;/i);
});


test("verified payment integrity guard enforces report ownership and both amount caps", async () => {
  const migration = await readFile(new URL("../../migrations/20261213_verified_payment_integrity_guard.sql", import.meta.url), "utf8");
  for (const source of [schema, migration]) {
    assert.match(source, /enforce_verified_payment_integrity/i);
    assert.match(source, /VERIFIED_PAYMENT_REPORT_SCOPE_MISMATCH/);
    assert.match(source, /VERIFIED_PAYMENT_REPORT_NOT_CONFIRMED/);
    assert.match(source, /VERIFIED_PAYMENT_EXCEEDS_REPORT_AMOUNT/);
    assert.match(source, /VERIFIED_PAYMENT_EXCEEDS_APPROVED_CONTRACT/);
    assert.match(source, /for update of r,l/i);
    assert.match(source, /before insert on verified_payments/i);
  }
  assert.match(migration, /existing payment history is not rewritten or deleted/i);
});

 
test("canonical lead contract amount remains equal to the approved commission estimate", async () => {
  const guard = await readFile(new URL("../../migrations/20261215_lead_contract_amount_guard.sql", import.meta.url), "utf8");
  for (const source of [schema, guard]) {
    assert.match(source, /enforce_lead_commission_contract_amount/i);
    assert.match(source, /LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE/);
    assert.match(source, /before update of contract_amount on leads/i);
    assert.match(source, /from deal_commission_terms/i);
  }
  assert.match(guard, /new\.contract_amount is distinct from approved_estimate/i);
});

 
test("company report review is a one-way decision and immutable after confirmation", async () => {
  const guard = await readFile(new URL("../../migrations/20261216_company_report_review_guard.sql", import.meta.url), "utf8");
  for (const source of [schema, guard]) {
    assert.match(source, /COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE/);
    assert.match(source, /COMPANY_DEAL_REPORT_REVIEWER_REQUIRED/);
    assert.match(source, /COMPANY_DEAL_REPORT_REVIEW_TRANSITION_INVALID/);
    assert.match(source, /old\.review_status <> 'pending_review'/);
    assert.match(source, /before update or delete on company_deal_reports/i);
  }
  assert.match(guard, /new\.review_status in \('confirmed','disputed'\)/);
});

test("partner second-tranche notifications require the first recorded payout across every notification path", () => {
  const reconcileStart=repository.indexOf("async function reconcilePartnerCommissionNotifications");
  const reconcileEnd=repository.indexOf("async function getPartnerCommission",reconcileStart);
  assert.ok(reconcileStart>=0&&reconcileEnd>reconcileStart,"partner notification reconciliation must exist");
  const reconcile=repository.slice(reconcileStart,reconcileEnd);
  assert.match(reconcile,/d\.contract_amount>0 and d\.customer_paid>=d\.contract_amount[\s\S]*exists\(select 1 from commission_payments cp[\s\S]*cp\.payment_kind='partner_first'/i);
  const companyCloseout=repository.slice(repository.indexOf("if(status===\"paid\")"),repository.indexOf("async function insertCompanyDealReport"));
  assert.match(companyCloseout,/commission\.partner_second_payable[\s\S]*exists\(select 1 from commission_payments cp[\s\S]*cp\.payment_kind='partner_first'/i);
  const milestoneStart=repository.indexOf("async function recordCommissionMilestones");
  const payoutStart=repository.indexOf("async function recordCommissionPayment",milestoneStart);
  assert.match(repository.slice(milestoneStart,payoutStart),/if\(firstInstallment\.rowCount\)[\s\S]*commission\.partner_second_payable/i);
});

test("commission payout integrity migration independently enforces payout eligibility and exact amounts", async () => {
  const migration = await readFile(new URL("../../migrations/20261219_commission_payout_integrity_guard.sql", import.meta.url), "utf8");
  for (const source of [migration]) {
    assert.match(source, /enforce_commission_payout_integrity/i);
    assert.match(source, /COMMISSION_PAYMENT_REFERENCE_REQUIRED/);
    assert.match(source, /COMMISSION_PAYMENT_PARTNER_MISMATCH/);
    assert.match(source, /COMMISSION_PAYMENT_TRIGGER_NOT_MET/);
    assert.match(source, /COMMISSION_PAYMENT_AMOUNT_MISMATCH/);
    assert.match(source, /PARTNER_FIRST_INSTALLMENT_REQUIRED/);
    assert.match(source, /COMMISSION_PAYMENT_DATE_BACKDATED/);
    assert.match(source, /before insert on commission_payments/i);
    assert.match(source, /for update/i);
  }
  assert.match(migration, /new\.amount is distinct from v_expected/i);
  assert.match(migration, /existing payout history is not modified/i);
});

test("partner commission second installment is guarded in schema and rollout migration", async () => {
  const migration = await readFile(new URL("../../migrations/20261217_partner_installment_sequence_guard.sql", import.meta.url), "utf8");
  for (const source of [schema, migration]) {
    assert.match(source, /enforce_partner_installment_sequence/i);
    assert.match(source, /PARTNER_FIRST_INSTALLMENT_REQUIRED/);
    assert.match(source, /COMMISSION_PAYMENT_PARTNER_MISMATCH/);
    assert.match(source, /before insert on commission_payments/i);
    assert.match(source, /payment_kind\s*=\s*'partner_first'/i);
    assert.match(source, /for update/i);
  }
});



test("commission payout date guard rejects future dates but allows actual historical transfer dates", () => {
  assert.match(payoutDateMigration,/COMMISSION_PAYMENT_DATE_IN_FUTURE/);
  assert.match(payoutDateMigration,/new\.payment_date > v_today_moscow/);
  assert.doesNotMatch(payoutDateMigration,/COMMISSION_PAYMENT_DATE_BACKDATED/);
  assert.match(payoutDateMigration,/create or replace function enforce_commission_payout_integrity/i);
  assert.match(payoutDateMigration,/return new;/i);
});


test("admin and partner finance summaries aggregate currency in integer kopeks", () => {
  assert.match(repository,/const toKopeks\s*=\s*value\s*=>/);
  assert.match(repository,/const sumMoney\s*=\s*values\s*=>/);
  assert.match(repository,/verifiedPaymentAmount:sumMoney/);
  assert.match(repository,/paidAmount:sumMoney/);
  assert.match(adminPage,/function moneyCents\(/);
  assert.match(adminPage,/function addMoney\(/);
  assert.match(adminPage,/totals\.adminAccrued=addMoney/);
  assert.match(partnerPage,/function sumMoney\(/);
  assert.match(partnerPage,/const totalPaid=sumMoney/);
});
