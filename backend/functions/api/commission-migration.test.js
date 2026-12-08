import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration = await readFile(new URL("../../migrations/2026-12-08-commission-split.sql", import.meta.url), "utf8");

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
