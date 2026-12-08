import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration = await readFile(new URL("../../migrations/2026-12-08-commission-split.sql", import.meta.url), "utf8");
const repository = await readFile(new URL("./postgres-repository.js", import.meta.url), "utf8");
const adminPage = await readFile(new URL("../../../admin.html", import.meta.url), "utf8");

test("commission terms enforce total pool split and money calculations", () => {
  assert.match(migration, /total_pool_percent between 5 and 10/i);
  assert.match(migration, /round\(admin_percent \+ partner_percent,2\)=round\(total_pool_percent,2\)/i);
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

test("first commission payouts ignore the advance amount but require a verified payment and signed contract", () => {
  assert.match(repository, /Boolean\\(terms\\.contract_signed_at\\)\\s*&&\\s*customerPaid\\s*>\\s*0/);
  assert.match(repository, /Boolean\\(t\\.contract_signed_at\\)\\s*&&\\s*Number\\(t\\.customer_paid\\)\\s*>\\s*0/);
  assert.doesNotMatch(repository, /customerPaid\\s*>=\\s*Number\\(terms\\.customer_advance_required\\)/);
});

test("commission form accepts ISO and Russian dates and does not ask for advance amount", () => {
  assert.match(adminPage, /ДД\\.ММ\\.ГГГГ/);
  assert.match(adminPage, /const parseDate=v=>/);
  assert.doesNotMatch(adminPage, /Сумма аванса клиента, которую компания должна получить до выплат/);
  assert.match(adminPage, /customerAdvanceRequired:0/);
});
