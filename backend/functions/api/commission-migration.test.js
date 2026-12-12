import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration = await readFile(new URL("../../migrations/20261229_company_commission_settlement_ledgers.sql", import.meta.url), "utf8");
const advanceGateMigration = await readFile(new URL("../../migrations/20261230_remove_customer_advance_commission_gate.sql", import.meta.url), "utf8");
const migrationInventory = await readFile(new URL("../../migrations/inspect-current-state.sql", import.meta.url), "utf8");
const schema = await readFile(new URL("../../schema.sql", import.meta.url), "utf8");
const repository = await readFile(new URL("./postgres-repository.js", import.meta.url), "utf8");
const handler = await readFile(new URL("./handler.js", import.meta.url), "utf8");
const adminPage = await readFile(new URL("../../../admin.html", import.meta.url), "utf8");
const partnerPage = await readFile(new URL("../../../partner.html", import.meta.url), "utf8");
const companyPage = await readFile(new URL("../../../company.html", import.meta.url), "utf8");

test("production migration inspection rejects disabled, miswired, or incorrectly scoped commission guards", () => {
  for (const [trigger, fn, event] of [
    ["company_commission_receipt_insert_guard", "guard_company_commission_receipt_insert", "BEFORE INSERT"],
    ["partner_commission_distribution_insert_guard", "guard_partner_commission_distribution_insert", "BEFORE INSERT"],
    ["company_commission_receipt_immutable", "prevent_company_commission_ledger_mutation", "BEFORE UPDATE OR DELETE"],
    ["partner_commission_distribution_immutable", "prevent_company_commission_ledger_mutation", "BEFORE UPDATE OR DELETE"],
    ["company_commission_receipt_no_truncate", "prevent_company_commission_ledger_mutation", "BEFORE TRUNCATE"],
    ["partner_commission_distribution_no_truncate", "prevent_company_commission_ledger_mutation", "BEFORE TRUNCATE"],
    ["commission_terms_after_payment_guard", "protect_commission_terms_after_payment", "BEFORE UPDATE"]
  ]) {
    assert.ok(migrationInventory.includes(trigger), "inspection must include " + trigger);
    assert.ok(migrationInventory.includes(fn), "inspection must verify " + fn);
    assert.ok(migrationInventory.includes(event), "inspection must verify event " + event);
  }
  for (const marker of ["COMMISSION_RECEIPT_COMPANY_MISMATCH","COMMISSION_RECEIPTS_EXCEED_POOL",
    "PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT","PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION",
    "COMMISSION_LEDGER_IMMUTABLE","COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT"])
    assert.ok(migrationInventory.includes(marker), "inspection must verify guard body marker " + marker);
  // Seven entries are checked above; the exact count protects against accidentally omitting a guard.
  assert.equal(migrationInventory.split("t.tgenabled in ('O','A')").length - 1, 7,
    "all seven financial guards must be enabled for normal or always execution");
});



test("company commission receipts and partner distributions are separate immutable ledgers", () => {
  assert.match(migration,/create table if not exists company_commission_receipts/i);
  assert.match(migration,/create table if not exists partner_commission_distributions/i);
  assert.match(migration,/company_commission_balance_by_lead/i);
  assert.match(migration,/COMMISSION_RECEIPTS_EXCEED_POOL/);
  assert.match(migration,/PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT/);
  assert.match(migration,/PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION/);
  assert.match(migration,/COMMISSION_LEDGER_IMMUTABLE/);
  assert.match(migration,/for update/);
});

test("customer advance minimum is removed without deleting historical financial data", () => {
  assert.match(advanceGateMigration,/drop constraint if exists deal_commission_terms_min_advance_8pct/i);
  assert.match(advanceGateMigration,/drop constraint if exists deal_commission_terms_customer_advance_required_check/i);
  assert.match(advanceGateMigration,/customer_advance_required set default 0/i);
  assert.match(advanceGateMigration,/customer_advance_nonnegative/i);
  assert.match(advanceGateMigration,/company_commission_receipts/);
  assert.match(advanceGateMigration,/partner_commission_distributions/);
  assert.doesNotMatch(advanceGateMigration,/delete from|truncate|drop table/i);
  assert.match(schema,/customer_advance_required numeric\(14,2\) not null default 0 check \(customer_advance_required >= 0\)/i);
});

test("commission terms are based on estimate and agreed rates, not customer payments or milestones", () => {
  const start=repository.indexOf("async function saveCommissionTerms");
  const end=repository.indexOf("async function ",start+20);
  const fn=repository.slice(start,end);
  assert.match(fn,/commissionSettlementSchemaReady/);
  assert.match(fn,/totalPoolPercent/);
  assert.match(fn,/partnerPercent/);
  assert.match(fn,/company_commission_receipts/);
  assert.match(fn,/partner_commission_distributions/);
  assert.doesNotMatch(fn,/percentOfMoney\(terms\.estimateAmount,8\)/);
  assert.doesNotMatch(fn,/terms\.contractSignedAt|terms\.objectAcceptedAt/);
  assert.doesNotMatch(fn,/customerPaid|percentOfMoney\\(terms\\.estimateAmount,8\\)/);
});

test("admin setup and settlement UI use full company pool and separate partner distributions", () => {
  assert.match(adminPage,/Комиссия партнёра, 1–3%/);
  assert.match(adminPage,/async function recordCommissionSettlement/);
  assert.match(adminPage,/commission-receipts/);
  assert.match(adminPage,/partner-distributions/);
  assert.match(adminPage,/Получено OBEKTIKA/);
  assert.match(adminPage,/Выплачено партнёрам/);
  assert.doesNotMatch(adminPage,/customerAdvanceRequired|Минимальный аванс клиента/);
  assert.match(adminPage,/Компания перечисляет весь комиссионный пул OBEKTIKA/);
});

test("partner cabinet displays actual platform distributions and does not expose platform share", () => {
  assert.match(partnerPage,/Строительная компания перечисляет полный комиссионный пул OBEKTIKA/);
  assert.match(partnerPage,/Фактически выплачено OBEKTIKA/);
  assert.match(partnerPage,/Остаток вашей комиссии/);
  assert.doesNotMatch(partnerPage,/8% от утверждённой сметы|первый транш|второй транш|partner_first|partner_second/);
  const start=partnerPage.indexOf("async function loadPartnerCommission");
  const end=partnerPage.indexOf("function partnerDocumentLabel",start);
  const fn=partnerPage.slice(start,end);
  assert.match(fn,/partnerCommission/);
  assert.doesNotMatch(fn,/totalPoolPercent|platformPercent|adminAmount/);
});

test("company cabinet reports one contract estimate and closes on work completion only", () => {
  assert.match(companyPage,/Утверждённая смета = сумма основного договора/);
  assert.match(companyPage,/Сведения о предоплатах и платежах клиента не требуются/);
  assert.match(companyPage,/workCompleted:true/);
  assert.doesNotMatch(companyPage,/paymentAmount|paymentDate|finalPaymentReceived|value="customer_payment_confirmation"/);
});

test("legacy customer payment and tranche write APIs are retired while history remains stored", () => {
  assert.match(handler,/LEGACY_CUSTOMER_PAYMENT_FLOW_DISABLED/);
  assert.match(handler,/LEGACY_COMMISSION_MILESTONES_DISABLED/);
  assert.match(handler,/LEGACY_COMMISSION_PAYOUT_FLOW_DISABLED/);
  assert.match(repository,/verified_payments/);
  assert.match(repository,/commission_payments/);
  assert.match(advanceGateMigration,/Legacy customer receipts and old payouts protect historical terms only/);
});

test("partner commission projection reads actual platform distributions and hides platform amounts", () => {
  const start=repository.indexOf("async function getPartnerCommission");
  const end=repository.indexOf("async function ",start+20);
  const fn=repository.slice(start,end);
  assert.match(fn,/partner_commission_distributions/);
  assert.match(fn,/commission_payments/);
  assert.match(fn,/settlementAvailable/);
  assert.match(fn,/legacyHistory/);
  assert.doesNotMatch(fn,/customer_advance_required|verified_payments|total_pool_percent|admin_amount/);
});

test("admin settlement projection reads only the new commission receipt and distribution ledger", () => {
  const start=repository.indexOf("async function listAdminCommissionSettlements");
  const end=repository.indexOf("async function ",start+20);
  const fn=repository.slice(start,end);
  assert.match(fn,/company_commission_balance_by_lead/);
  assert.match(fn,/poolReceived/);
  assert.match(fn,/partnerDistributed/);
  assert.match(fn,/platformRetainedFromReceived/);
});
