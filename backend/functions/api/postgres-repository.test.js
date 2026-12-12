import crypto from "node:crypto";
test("verified payment synchronizes lead paid total from immutable ledger, not cached counter", async () => {
  const pool = fakePool(sql => {
    if (["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return { rowCount:0,rows:[] };
    if (sql.startsWith("select report_id,lead_id,company_id,partner_id,payment_amount,contract_amount,review_status"))
      return { rowCount:1,rows:[{report_id:"report-1",lead_id:"lead-1",company_id:"company-1",partner_id:"partner-1",
        payment_amount:"1000",contract_amount:"10000",review_status:"confirmed"}] };
    if (sql.startsWith("select 1 from verified_payments where company_id")) return {rowCount:0,rows:[]};
    if (sql.startsWith("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where report_id"))
      return {rowCount:1,rows:[{total:"0"}]};
    if (sql.startsWith("select status,contract_amount,paid_amount from leads"))
      return {rowCount:1,rows:[{status:"contract",contract_amount:"10000",paid_amount:"123"}]};
    if (sql.startsWith("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where lead_id"))
      return {rowCount:1,rows:[{total:"9500"}]};
    if (sql.startsWith("insert into verified_payments"))
      return {rowCount:1,rows:[{payment_id:"payment-1"}]};
    if (sql.startsWith("select partner_id,contract_signed_at,customer_advance_required from deal_commission_terms"))
      return {rowCount:0,rows:[]};
    return {rowCount:1,rows:[]};
  });
  const repo=createPostgresRepository({pool,security});
  const result=await repo.registerVerifiedPayment({reportId:"report-1",amount:500,paymentDate:"2026-12-10",
    referenceCipher:"enc:ref",referenceHash:"ref-hash",actorSubject:"admin-1",createdAt:"2026-12-10T10:00:00.000Z"});
  assert.equal(result.totalPaid,10000);
  const update=pool.calls.find(call=>call.sql.startsWith("update leads set paid_amount"));
  assert.equal(Number(update.params[0]),10000);
});

test("verified payment cannot exceed the immutable approved estimate even when company reports a larger amount", async () => {
  const pool = fakePool(sql => {
    if (["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select report_id,lead_id,company_id,partner_id,payment_amount,contract_amount,review_status"))
      return { rowCount: 1, rows: [{ report_id:"report-1",lead_id:"lead-1",company_id:"company-1",partner_id:"partner-1",
        payment_amount:"2000",contract_amount:"10000",review_status:"confirmed" }] };
    if (sql.startsWith("select 1 from verified_payments where company_id"))
      return { rowCount: 0, rows: [] };
    if (sql.startsWith("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where report_id"))
      return { rowCount: 1, rows: [{ total:"0" }] };
    if (sql.startsWith("select status,contract_amount,paid_amount from leads"))
      return { rowCount: 1, rows: [{ status:"contract",contract_amount:"10000",paid_amount:"9500" }] };
    if (sql.startsWith("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where lead_id"))
      return { rowCount: 1, rows: [{ total:"9500" }] };
    return { rowCount: 0, rows: [] };
  });
  const repo = createPostgresRepository({ pool, security });
  const result = await repo.registerVerifiedPayment({ reportId:"report-1",amount:600,paymentDate:"2026-12-10",
    referenceCipher:"enc:ref",referenceHash:"ref-hash",actorSubject:"admin-1",createdAt:"2026-12-10T10:00:00.000Z" });
  assert.deepEqual(result,{conflict:true,reason:"VERIFIED_AMOUNT_EXCEEDS_APPROVED_CONTRACT"});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into verified_payments")),false);
});

test("verified payment rejects a company report whose contract amount differs from the approved estimate", async () => {
  const pool = fakePool(sql => {
    if (["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select report_id,lead_id,company_id,partner_id,payment_amount,contract_amount,review_status"))
      return { rowCount: 1, rows: [{ report_id:"report-1",lead_id:"lead-1",company_id:"company-1",partner_id:"partner-1",
        payment_amount:"1000",contract_amount:"12000",review_status:"confirmed" }] };
    if (sql.startsWith("select 1 from verified_payments where company_id"))
      return { rowCount: 0, rows: [] };
    if (sql.startsWith("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where report_id"))
      return { rowCount: 1, rows: [{ total:"0" }] };
    if (sql.startsWith("select status,contract_amount,paid_amount from leads"))
      return { rowCount: 1, rows: [{ status:"contract",contract_amount:"10000",paid_amount:"0" }] };
    return { rowCount: 0, rows: [] };
  });
  const repo = createPostgresRepository({ pool, security });
  const result = await repo.registerVerifiedPayment({ reportId:"report-1",amount:500,paymentDate:"2026-12-10",
    referenceCipher:"enc:ref",referenceHash:"ref-hash",actorSubject:"admin-1",createdAt:"2026-12-10T10:00:00.000Z" });
  assert.deepEqual(result,{conflict:true,reason:"REPORT_CONTRACT_AMOUNT_MISMATCH"});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into verified_payments")),false);
});

test("listPartnerLeads never selects or decrypts client personal data", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("select l.lead_id,l.city,l.object_type")) return { rowCount: 1, rows: [{
      lead_id: "lead-1", city: "Москва", object_type: "Квартира", requested_service: "Ремонт",
      budget_amount: "1500000", status: "submitted", created_at: "2026-12-10T00:00:00.000Z",
      updated_at: "2026-12-10T00:00:00.000Z"
    }] };
    if (sql.startsWith("select count(*)")) return { rowCount: 1, rows: [{ total: 1 }] };
    return { rowCount: 0, rows: [] };
  });
  const decryptCalls = [];
  const repository = createPostgresRepository({ pool, security: {
    ...security, decrypt: value => { decryptCalls.push(value); return "plain:" + value; }
  }});
  const result = await repository.listPartnerLeads("partner-1", { limit: 25, offset: 0 });
  assert.equal(result.items[0].leadId, "lead-1");
  assert.equal(result.items[0].budgetAmount, 1500000);
  assert.equal("clientName" in result.items[0], false);
  assert.equal("clientPhone" in result.items[0], false);
  assert.equal("clientEmail" in result.items[0], false);
  assert.deepEqual(decryptCalls, []);
  const select = pool.calls.find(call => call.sql.startsWith("select l.lead_id,l.city,l.object_type"));
  assert.equal(/client_(name|phone|email)_cipher/.test(select.sql), false);
  assert.deepEqual(select.params, ["partner-1", 25, 0]);
  assert.ok(select.sql.includes("c.purpose='client_processing' and c.status='active'"));
});

import test from "node:test";
import assert from "node:assert/strict";
import { createPostgresRepository } from "./postgres-repository.js";

function fakePool(script) {
  const calls=[];
  const run=async(sql,params=[])=>{
    const normalized=String(sql).trim();
    calls.push({sql:normalized,params});
    const result=await script(normalized,params,calls);
    if(normalized.includes("to_regclass('public.company_commission_receipts')")&&!result?.rows?.[0]?.receipts)
      return {rowCount:1,rows:[{receipts:"company_commission_receipts",distributions:"partner_commission_distributions",balance:"company_commission_balance_by_lead",advance_gate_removed:true,approved_pool_policy_ready:true,receipt_insert_guard_ready:true,distribution_insert_guard_ready:true,receipt_immutable_guard_ready:true,distribution_immutable_guard_ready:true,receipt_truncate_guard_ready:true,distribution_truncate_guard_ready:true,terms_lock_guard_ready:true}]};
    return result;
  };
  const client={query:run,release(){}};
  return {calls,async connect(){return client},query:run};
}
const security = { decrypt: value => "plain:" + value, encrypt: value => "enc:" + value };

test("partner commission settlement fails closed when any database ledger guard is missing", async () => {
  const pool=fakePool(sql=>{
    if(sql.includes("to_regclass('public.company_commission_receipts')"))return {rowCount:1,rows:[{
      receipts:"company_commission_receipts",distributions:"partner_commission_distributions",
      balance:"company_commission_balance_by_lead",advance_gate_removed:true,approved_pool_policy_ready:true,
      receipt_insert_guard_ready:true,distribution_insert_guard_ready:false,
      receipt_immutable_guard_ready:true,distribution_immutable_guard_ready:true,
      receipt_truncate_guard_ready:true,distribution_truncate_guard_ready:true,terms_lock_guard_ready:true
    }]};
    if(sql.startsWith("select t.lead_id,t.estimate_amount,t.partner_amount,l.city,l.object_type"))
      return {rowCount:1,rows:[{lead_id:"lead-guarded",estimate_amount:"100000",partner_amount:"2000",
        city:"Москва",object_type:"ремонт",legacy_history:false,platform_received:false}]};
    if(sql.startsWith("select lead_id,coalesce(sum(amount),0)::numeric(14,2) amount"))
      return {rowCount:0,rows:[]};
    return {rowCount:0,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const commissions=await repository.getPartnerCommission("partner-1");
  assert.equal(commissions.length,1);
  assert.equal(commissions[0].settlementAvailable,false);
  assert.equal(commissions[0].payoutStatus,"migration_pending");
  assert.equal(pool.calls.some(call=>call.sql.includes("from partner_commission_distributions where partner_id=$1")),false,
    "new ledger reads must remain disabled while the guard set is incomplete");
  const readiness=pool.calls.find(call=>call.sql.includes("to_regclass('public.company_commission_receipts')"));
  for(const guard of ["company_commission_receipt_insert_guard","partner_commission_distribution_insert_guard",
    "company_commission_receipt_immutable","partner_commission_distribution_immutable",
    "company_commission_receipt_no_truncate","partner_commission_distribution_no_truncate",
    "commission_terms_after_payment_guard","protect_commission_terms_after_payment"])
    assert.ok(readiness.sql.includes(guard), "readiness must verify "+guard);
  for(const guardFunction of ["guard_company_commission_receipt_insert","guard_partner_commission_distribution_insert",
    "prevent_company_commission_ledger_mutation","protect_commission_terms_after_payment"])
    assert.ok(readiness.sql.includes(guardFunction), "readiness must verify trigger function "+guardFunction);
  assert.ok(readiness.sql.includes("t.tgenabled in ('O','A')"), "only origin/always enabled database triggers may satisfy readiness");
  assert.ok(readiness.sql.includes("pg_get_triggerdef(t.oid)"), "trigger event definitions must be verified");
  for(const bodyMarker of ["COMMISSION_RECEIPT_COMPANY_MISMATCH","COMMISSION_RECEIPTS_EXCEED_POOL",
    "PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT","PARTNER_DISTRIBUTIONS_EXCEED_RECEIVED_COMMISSION",
    "COMMISSION_LEDGER_IMMUTABLE","COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT"])
    assert.ok(readiness.sql.includes(bodyMarker), "readiness must verify guard body marker "+bodyMarker);
});

test("document publication lock uses a session advisory lock and always releases it", async () => {
  const pool=fakePool(sql=>({rowCount:1,rows:sql.includes("pg_try_advisory_lock")?[{locked:true}]:sql.includes("pg_advisory_unlock")?[{unlocked:true}]:[]}));
  const repo=createPostgresRepository({pool,security});
  let ran=false;
  const result=await repo.withDocumentPublicationLock({
    documentId:"11111111-1111-4111-8111-111111111111",
    versionId:"22222222-2222-4222-8222-222222222222"
  },async()=>{ran=true;return "published";});
  assert.deepEqual(result,{locked:true,result:"published"});
  assert.equal(ran,true);
  assert.ok(pool.calls[0].sql.includes("pg_try_advisory_lock(hashtextextended"));
  assert.ok(pool.calls[1].sql.includes("pg_advisory_unlock(hashtextextended"));
  assert.deepEqual(pool.calls[0].params,pool.calls[1].params);
});
test("document publication lock releases its session lock when publication fails", async () => {
  const pool=fakePool(sql=>({rowCount:1,rows:sql.includes("pg_try_advisory_lock")?[{locked:true}]:sql.includes("pg_advisory_unlock")?[{unlocked:true}]:[]}));
  const repo=createPostgresRepository({pool,security});
  await assert.rejects(repo.withDocumentPublicationLock({
    documentId:"11111111-1111-4111-8111-111111111111",
    versionId:"22222222-2222-4222-8222-222222222222"
  },async()=>{throw new Error("storage failed");}),/storage failed/);
  assert.equal(pool.calls.length,2);
  assert.match(pool.calls[1].sql,/pg_advisory_unlock/);
});
test("document publication lock destroys its connection when PostgreSQL does not confirm unlock", async () => {
  let releasedWith=null;
  const pool={
    async connect(){return {
      async query(sql){return sql.includes("pg_try_advisory_lock")?{rows:[{locked:true}]}:{rows:[{unlocked:false}]};},
      release(error){releasedWith=error||null;}
    };}
  };
  const repo=createPostgresRepository({pool,security});
  await assert.rejects(repo.withDocumentPublicationLock({
    documentId:"11111111-1111-4111-8111-111111111111",
    versionId:"22222222-2222-4222-8222-222222222222"
  },async()=>"published"),/DOCUMENT_PUBLICATION_LOCK_RELEASE_FAILED/);
  assert.match(releasedWith?.message||"",/DOCUMENT_PUBLICATION_LOCK_RELEASE_FAILED/);
});

test("document publication lock returns immediately when another publisher owns the lock", async () => {
  const pool=fakePool(sql=>({rowCount:1,rows:sql.includes("pg_try_advisory_lock")?[{locked:false}]:[]}));
  const repo=createPostgresRepository({pool,security});
  let ran=false;
  const result=await repo.withDocumentPublicationLock({
    documentId:"11111111-1111-4111-8111-111111111111",
    versionId:"22222222-2222-4222-8222-222222222222"
  },async()=>{ran=true;});
  assert.deepEqual(result,{locked:false});
  assert.equal(ran,false);
  assert.equal(pool.calls.length,1);
});
test("repository refuses missing dependencies", () => {
  assert.throws(() => createPostgresRepository({}), /REPOSITORY_DEPENDENCIES_REQUIRED/);
});

test("reviewLead reads persisted prior status under lock and records matching event", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("BEGIN") || sql.startsWith("COMMIT") || sql.startsWith("ROLLBACK")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select status from leads")) return { rowCount: 1, rows: [{ status: "submitted" }] };
    if (sql.startsWith("update leads")) return { rowCount: 1, rows: [{ lead_id: "lead-1", status: "duplicate_check" }] };
    return { rowCount: 1, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.reviewLead("lead-1", {
    status: "duplicate_check", note: "Check duplicate", reviewerSubject: "admin-1",
    reviewedAt: "2026-12-08T00:00:00.000Z", allowedPreviousStatuses: ["submitted"]
  });
  assert.deepEqual(result, { leadId: "lead-1", previousStatus: "submitted", status: "duplicate_check" });
  const event = pool.calls.find(call => call.sql.startsWith("insert into lead_status_events"));
  assert.equal(event.params[1], "submitted");
  assert.equal(event.params[2], "duplicate_check");
  assert.ok(pool.calls.some(call => call.sql === "COMMIT"));
});

test("reviewLead blocks legacy reward_paid until all three commission transfers are recorded", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("BEGIN") || sql.startsWith("COMMIT") || sql.startsWith("ROLLBACK")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select status from leads")) return { rowCount: 1, rows: [{ status: "reward_due" }] };
    if (sql.startsWith("select count(distinct payment_kind)")) return { rowCount: 1, rows: [{ count: 2 }] };
    return { rowCount: 0, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.reviewLead("lead-1", {
    status: "reward_paid", note: "", reviewerSubject: "admin-1",
    reviewedAt: "2026-12-08T00:00:00.000Z", allowedPreviousStatuses: ["reward_due"]
  });
  assert.deepEqual(result, { conflict: true, currentStatus: "reward_due", reason: "COMMISSION_LEDGER_NOT_COMPLETE" });
  assert.equal(pool.calls.some(call => call.sql.startsWith("update leads")), false);
});

test("reviewLead returns conflict when persisted status is not allowed", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("BEGIN") || sql.startsWith("COMMIT") || sql.startsWith("ROLLBACK")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select status from leads")) return { rowCount: 1, rows: [{ status: "approved" }] };
    return { rowCount: 0, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.reviewLead("lead-1", {
    status: "duplicate_check", note: "", reviewerSubject: "admin-1",
    reviewedAt: "2026-12-08T00:00:00.000Z", allowedPreviousStatuses: ["submitted"]
  });
  assert.deepEqual(result, { conflict: true, currentStatus: "approved" });
  assert.equal(pool.calls.some(call => call.sql.startsWith("update leads")), false);
});

test("insertLead marks a duplicate candidate for review and records initial status event", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("BEGIN") || sql.startsWith("COMMIT") || sql.startsWith("ROLLBACK") || sql.startsWith("select pg_advisory_xact_lock")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select lead_id from leads")) return { rowCount: 1, rows: [{ lead_id: "prior-lead" }] };
    if (sql.startsWith("insert into leads")) return { rowCount: 1, rows: [{ lead_id: "new-lead", status: "duplicate_check" }] };
    return { rowCount: 1, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.insertLead({
    leadId: "new-lead", partnerId: "partner-1", clientNameCipher: "enc:name", clientPhoneCipher: "enc:phone",
    phoneHash: "keyed-hash", city: "Moscow", objectType: "apartment", requestedService: "acceptance",
    budgetAmount: 0, consentAt: "2026-12-08T00:00:00.000Z", consentVersion: "v1",
    referralTokenHash: null, status: "submitted", createdAt: "2026-12-08T00:00:00.000Z"
  });
  assert.equal(result.status, "duplicate_check");
  assert.equal(result.duplicateCandidate, true);
  const leadInsert = pool.calls.find(call => call.sql.startsWith("insert into leads"));
  assert.equal(leadInsert.params[13], "duplicate_check");
  assert.equal(leadInsert.params[14], "prior-lead");
  const event = pool.calls.find(call => call.sql.startsWith("insert into lead_status_events"));
  assert.equal(event.params[1], "duplicate_check");
  assert.equal(event.params[2], "partner-1");
  assert.ok(pool.calls.some(call => call.sql === "COMMIT"));
});

test("insertLead records submitted as initial event when no duplicate exists", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("BEGIN") || sql.startsWith("COMMIT") || sql.startsWith("ROLLBACK") || sql.startsWith("select pg_advisory_xact_lock")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select lead_id from leads")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("insert into leads")) return { rowCount: 1, rows: [{ lead_id: "new-lead", status: "submitted" }] };
    return { rowCount: 1, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.insertLead({
    leadId: "new-lead", partnerId: "partner-1", clientNameCipher: "enc:name", clientPhoneCipher: "enc:phone",
    phoneHash: "keyed-hash", city: "Moscow", objectType: "apartment", requestedService: "acceptance",
    budgetAmount: 0, consentAt: "2026-12-08T00:00:00.000Z", consentVersion: "v1",
    referralTokenHash: null, status: "submitted", createdAt: "2026-12-08T00:00:00.000Z"
  });
  assert.equal(result.status, "submitted");
  assert.equal(result.duplicateCandidate, false);
  const event = pool.calls.find(call => call.sql.startsWith("insert into lead_status_events"));
  assert.equal(event.params[1], "submitted");
});

test("getPartnerProfile returns the partner referral code without contact fields", async () => {
  const pool = fakePool(sql => {
    assert.match(sql, /from partners where partner_id=\$1/);
    return { rowCount: 1, rows: [{ partner_id: "partner-1", name_cipher: "encrypted-name", city: "Yekaterinburg",
      role: "agent", status: "active", referral_code: "PL-REF123", created_at: new Date("2026-12-08T00:00:00Z") }] };
  });
  const repository = createPostgresRepository({ pool, security });
  const profile = await repository.getPartnerProfile("partner-1");
  assert.equal(pool.calls[0].params[0], "partner-1");
  assert.deepEqual(profile, { partnerId: "partner-1", name: "plain:encrypted-name", city: "Yekaterinburg",
    role: "agent", status: "active", referralCode: "PL-REF123", createdAt: "2026-12-08T00:00:00.000Z" });
  assert.equal("contact" in profile, false);
});


test("getPartnerOverview aggregates all status counts only for the supplied partner", async () => {
  const pool = fakePool((sql, params) => {
    assert.match(sql, /select l\.status,count\(\*\)::int as count from leads l where l\.partner_id=\$1/);
    assert.match(sql, /exists\(select 1 from consent_records c where c\.lead_id=l\.lead_id/);
    assert.match(sql, /c\.purpose='client_processing' and c\.status='active'/);
    assert.deepEqual(params, ["partner-42"]);
    return { rowCount: 5, rows: [
      { status: "submitted", count: 2 }, { status: "duplicate_check", count: 1 },
      { status: "approved", count: 3 }, { status: "in_progress", count: 4 },
      { status: "paid", count: 2 }, { status: "rejected", count: 1 },
      { status: "closed", count: 1 }, { status: "reward_paid", count: 1 }
    ] };
  });
  const repository = createPostgresRepository({ pool, security });
  const overview = await repository.getPartnerOverview("partner-42");
  assert.equal(overview.total, 15);
  assert.equal(overview.awaitingReview, 3);
  assert.equal(overview.approved, 3);
  assert.equal(overview.inProgress, 4);
  assert.equal(overview.paid, 2, "lead paid status counts customer deal payments, not partner commission status");
  assert.equal(overview.closed, 2);
  assert.equal(overview.statuses.reward_paid, 1);
});


test("approved estimate becomes contract amount and commission base", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("BEGIN") || sql.startsWith("COMMIT") || sql.startsWith("ROLLBACK")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select partner_id,company_id,status from leads")) return { rowCount: 1, rows: [{ partner_id: "partner-1", company_id: "company-1", status: "approved" }] };
    if (sql.startsWith("select company_id from companies")) return {rowCount:1,rows:[{company_id:"company-1"}]};
    if (sql.startsWith("select 1 from commission_payments")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("insert into deal_commission_terms")) return { rowCount: 1, rows: [{ estimate_amount: "568933", total_pool_percent: "8", platform_percent: "7", partner_percent: "1", admin_amount: "39825.31", partner_amount: "5689.33", customer_advance_required: "0", contract_signed_at: null, object_accepted_at: null }] };
    return { rowCount: 1, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  await repository.saveCommissionTerms("lead-1", { estimateAmount: 568933, totalPoolPercent: 8, partnerPercent: 1, companyId: "company-1", customerAdvanceRequired: 0, contractSignedAt: null, objectAcceptedAt: null, actorSubject: "admin-1", confirmedAt: "2026-12-08T00:00:00.000Z" });
  const termsLock = pool.calls.find(call => call.sql.startsWith("select 1 from commission_payments"));
  assert.ok(termsLock, "legacy commission records and platform settlement events still lock terms");
  assert.doesNotMatch(termsLock.sql,/verified_payments/,
    "customer payments between customer and construction company must not lock OBEKTIKA commission terms");
  const termsInsert = pool.calls.find(call => call.sql.startsWith("insert into deal_commission_terms"));
  assert.equal(termsInsert.params[5], 1, "partner percentage is persisted independently");
  assert.equal(termsInsert.params[6], 39825.31, "platform receives the pool remainder after the partner share");
  assert.equal(termsInsert.params[7], 5689.33, "partner receives 1% of the approved estimate");
  assert.equal(termsInsert.params[8], "admin-1");
  assert.ok(termsInsert.sql.includes("values($1,$2,$3,$4,$5,$6,$7,$8,0,null,null,$9,$10,$10)"));
  const update = pool.calls.find(call => call.sql.startsWith("update leads set contract_amount"));
  assert.ok(update, "approved estimate must update contract_amount");
  assert.equal(update.params[0], 568933);
});

test("commission pool remainder absorbs kopek rounding so platform and partner exactly equal pool", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return {rowCount:0,rows:[]};
    if(sql.startsWith("select partner_id,company_id,status from leads"))
      return {rowCount:1,rows:[{partner_id:"partner-1",company_id:"company-1",status:"approved"}]};
    if(sql.startsWith("select company_id from companies")) return {rowCount:1,rows:[{company_id:"company-1"}]};
    if(sql.startsWith("select 1 from commission_payments")) return {rowCount:0,rows:[]};
    if(sql.startsWith("insert into deal_commission_terms"))
      return {rowCount:1,rows:[{estimate_amount:"100.10",total_pool_percent:"5",platform_percent:"3",
        partner_percent:"2",admin_amount:"3.01",partner_amount:"2.00",customer_advance_required:"0",
        contract_signed_at:null,object_accepted_at:null}]};
    return {rowCount:1,rows:[]};
  });
  const repo=createPostgresRepository({pool,security});
  await repo.saveCommissionTerms("lead-rounding",{estimateAmount:100.10,totalPoolPercent:5,partnerPercent:2,
    companyId:"company-1",contractSignedAt:null,objectAcceptedAt:null,actorSubject:"admin-1",
    confirmedAt:"2026-12-11T00:00:00.000Z"});
  const insert=pool.calls.find(call=>call.sql.startsWith("insert into deal_commission_terms"));
  assert.equal(insert.params[6],3.01);
  assert.equal(insert.params[7],2.00);
  assert.equal(Math.round((insert.params[6]+insert.params[7])*100),501);
  assert.equal(Math.round(100.10*5),501);
});

test("confirming a company report does not replace the approved contract amount", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("BEGIN") || sql.startsWith("COMMIT") || sql.startsWith("ROLLBACK")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select review_status,lead_id,contract_amount from company_deal_reports")) return { rowCount: 1, rows: [{ review_status: "pending_review", lead_id: "lead-1", contract_amount: "668933" }] };
    if (sql.startsWith("update company_deal_reports")) return { rowCount: 1, rows: [{ report_id: "report-1", review_status: "confirmed" }] };
    return { rowCount: 1, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  await repository.reviewCompanyDealReport("report-1", { status: "confirmed", note: "", reviewerSubject: "admin-1", reviewedAt: "2026-12-08T00:00:00.000Z" });
  assert.equal(pool.calls.some(call => call.sql.startsWith("update leads set contract_amount")), false, "company report must not redefine approved contract base");
});


test("company cannot receive a lead before representative verification", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return {rowCount:0,rows:[]};
    if(sql.startsWith("select company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,representative_verification_status from companies"))
      return {rowCount:1,rows:[{company_id:"company-1",name_cipher:null,full_name_cipher:null,inn:"7707083893",legal_address_cipher:null,representative_verification_status:"pending"}]};
    throw new Error("unexpected query: "+sql);
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.assignLeadToCompany("lead-1","company-1",{actorSubject:"admin-1",assignedAt:"2026-12-08T00:00:00.000Z"});
  assert.deepEqual(result,{representativeUnverified:true});
  assert.equal(pool.calls.filter(call=>call.sql.startsWith("select company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,representative_verification_status from companies")).length,1);
  assert.equal(pool.calls.some(call=>call.sql.startsWith("select status,company_id,partner_id from leads")),false);
});

function commissionPaymentPool({ customerPaid=0, contractSignedAt=null, objectAcceptedAt=null, leadStatus="contract", contractAmount=10000, partnerAmount=1000, existing=false, duplicateReference=false, firstPaid=false }={}) {
  const insertedKinds=new Set();
  const pool=fakePool((sql,params)=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return {rowCount:0,rows:[]};
    if(sql.startsWith("select * from deal_commission_terms")) return {rowCount:1,rows:[{
      partner_id:"partner-1",admin_amount:"700",partner_amount:String(partnerAmount),
      contract_signed_at:contractSignedAt,object_accepted_at:objectAcceptedAt,
      customer_advance_required:"800"
    }]};
    if(sql.startsWith("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments"))
      return {rowCount:1,rows:[{total:String(customerPaid)}]};
    if(sql.startsWith("select status,contract_amount from leads"))
      return {rowCount:1,rows:[{status:leadStatus,contract_amount:String(contractAmount)}]};
    if(sql.startsWith("select 1 from commission_payments where lead_id=")) {
      if(sql.includes("payment_kind='partner_first'"))
        return {rowCount:firstPaid||insertedKinds.has("partner_first")?1:0,rows:[]};
      return {rowCount:existing||insertedKinds.has(params[1])?1:0,rows:[]};
    }
    if(sql.startsWith("insert into commission_payments")){
      const kind=params[2];
      if(existing||duplicateReference||insertedKinds.has(kind))return {rowCount:0,rows:[]};
      insertedKinds.add(kind);return {rowCount:1,rows:[{commission_payment_id:"payment-"+kind}]};
    }
    return {rowCount:1,rows:[]};
  });
  return pool;
}

const paymentInput=(kind,amount=500)=>({leadId:"lead-1",kind,amount,paymentDate:"2026-12-10",
  referenceCipher:"enc:transfer",referenceHash:"reference-hash",actorSubject:"admin-1",recordedAt:"2026-12-10T10:00:00.000Z"});

test("partner first commission installment is blocked until signed contract and required customer advance",async()=>{
  const pool=commissionPaymentPool({customerPaid:799,contractSignedAt:"2026-12-10T12:00:00.000Z"});
  const repo=createPostgresRepository({pool,security});
  const result=await repo.recordCommissionPayment(paymentInput("partner_first"));
  assert.deepEqual(result,{conflict:true,reason:"COMMISSION_PAYMENT_TRIGGER_NOT_MET"});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into commission_payments")),false);
});

test("future contract and acceptance dates do not unlock commission payouts early",async()=>{
  const fixedClock=()=>new Date("2026-12-10T09:00:00.000Z");
  const futureContract=commissionPaymentPool({customerPaid:800,contractSignedAt:"2026-12-11T12:00:00.000Z"});
  const contractRepo=createPostgresRepository({pool:futureContract,security,clock:fixedClock});
  const first=await contractRepo.recordCommissionPayment(paymentInput("partner_first",500));
  assert.deepEqual(first,{conflict:true,reason:"COMMISSION_PAYMENT_TRIGGER_NOT_MET"});
  assert.equal(futureContract.calls.some(call=>call.sql.startsWith("insert into commission_payments")),false);

  const futureAcceptance=commissionPaymentPool({customerPaid:10000,contractSignedAt:"2026-12-09T12:00:00.000Z",
    objectAcceptedAt:"2026-12-11T12:00:00.000Z",leadStatus:"paid",contractAmount:10000,firstPaid:true});
  const acceptanceRepo=createPostgresRepository({pool:futureAcceptance,security,clock:fixedClock});
  const second=await acceptanceRepo.recordCommissionPayment(paymentInput("partner_second",500));
  assert.deepEqual(second,{conflict:true,reason:"COMMISSION_PAYMENT_TRIGGER_NOT_MET"});
  assert.equal(futureAcceptance.calls.some(call=>call.sql.startsWith("insert into commission_payments")),false);
});

test("partner first commission installment rejects an amount different from exactly 50 percent",async()=>{
  const pool=commissionPaymentPool({customerPaid:800,contractSignedAt:"2026-12-10T12:00:00.000Z"});
  const repo=createPostgresRepository({pool,security});
  const result=await repo.recordCommissionPayment(paymentInput("partner_first",499));
  assert.deepEqual(result,{conflict:true,reason:"COMMISSION_PAYMENT_AMOUNT_MISMATCH"});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into commission_payments")),false);
});

test("partner first installment records only after advance threshold and exact amount",async()=>{
  const pool=commissionPaymentPool({customerPaid:2000,contractSignedAt:"2026-12-10T12:00:00.000Z"});
  const repo=createPostgresRepository({pool,security});
  const result=await repo.recordCommissionPayment(paymentInput("partner_first",500));
  assert.equal(result.paymentKind,"partner_first");
  assert.equal(result.amount,500);
  assert.ok(pool.calls.some(call=>call.sql.startsWith("insert into commission_payments")));
});

test("partner second installment requires the first tranche, accepted object, paid status and full approved contract payment",async()=>{
  const outOfOrder=commissionPaymentPool({customerPaid:10000,contractSignedAt:"2026-12-10T12:00:00.000Z",objectAcceptedAt:"2026-12-10T12:00:00.000Z",leadStatus:"paid",contractAmount:10000});
  const outOfOrderRepo=createPostgresRepository({pool:outOfOrder,security});
  assert.deepEqual(await outOfOrderRepo.recordCommissionPayment(paymentInput("partner_second",500)),
    {conflict:true,reason:"PARTNER_FIRST_INSTALLMENT_REQUIRED"});
  assert.equal(outOfOrder.calls.some(call=>call.sql.startsWith("insert into commission_payments")),false);

  const blocked=commissionPaymentPool({customerPaid:9999,contractSignedAt:"2026-12-10T12:00:00.000Z",objectAcceptedAt:"2026-12-10T12:00:00.000Z",leadStatus:"paid",contractAmount:10000,firstPaid:true});
  const repoBlocked=createPostgresRepository({pool:blocked,security});
  assert.deepEqual(await repoBlocked.recordCommissionPayment(paymentInput("partner_second",500)),
    {conflict:true,reason:"COMMISSION_PAYMENT_TRIGGER_NOT_MET"});
  const ready=commissionPaymentPool({customerPaid:10000,contractSignedAt:"2026-12-10T12:00:00.000Z",objectAcceptedAt:"2026-12-10T12:00:00.000Z",leadStatus:"paid",contractAmount:10000,firstPaid:true});
  const repoReady=createPostgresRepository({pool:ready,security});
  const result=await repoReady.recordCommissionPayment(paymentInput("partner_second",500));
  assert.equal(result.paymentKind,"partner_second");
  assert.equal(result.amount,500);
});

test("odd-kopeck partner commission splits into two exact complementary installments",async()=>{
  const pool=commissionPaymentPool({customerPaid:10000,contractSignedAt:"2026-12-10T12:00:00.000Z",objectAcceptedAt:"2026-12-10T12:00:00.000Z",leadStatus:"paid",contractAmount:10000,partnerAmount:1001.01});
  const repo=createPostgresRepository({pool,security});
  const first=await repo.recordCommissionPayment(paymentInput("partner_first",500.51));
  assert.equal(first.paymentKind,"partner_first");
  assert.equal(first.amount,500.51);
  const second=await repo.recordCommissionPayment(paymentInput("partner_second",500.50));
  assert.equal(second.paymentKind,"partner_second");
  assert.equal(second.amount,500.50);
  assert.equal(Math.round((first.amount+second.amount)*100),100101);
});

test("commission payment rejects a bank reference already used by another installment",async()=>{
  const pool=commissionPaymentPool({customerPaid:10000,contractSignedAt:"2026-12-10T12:00:00.000Z",
    objectAcceptedAt:"2026-12-10T12:00:00.000Z",leadStatus:"paid",contractAmount:10000,duplicateReference:true,firstPaid:true});
  const repo=createPostgresRepository({pool,security});
  const result=await repo.recordCommissionPayment(paymentInput("partner_second",500));
  assert.deepEqual(result,{conflict:true,reason:"PAYMENT_REFERENCE_ALREADY_REGISTERED"});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into audit_log")),false);
});

test("commission payment ledger prevents duplicate installment records",async()=>{
  const pool=commissionPaymentPool({customerPaid:2000,contractSignedAt:"2026-12-10T12:00:00.000Z",existing:true});
  const repo=createPostgresRepository({pool,security});
  assert.deepEqual(await repo.recordCommissionPayment(paymentInput("partner_first",500)),
    {conflict:true,reason:"COMMISSION_PAYMENT_ALREADY_RECORDED"});
});

test("administrator commission payment requires signed contract and advance, then exact admin amount",async()=>{
  const blocked=commissionPaymentPool({customerPaid:799,contractSignedAt:"2026-12-10T12:00:00.000Z"});
  const repoBlocked=createPostgresRepository({pool:blocked,security});
  assert.deepEqual(await repoBlocked.recordCommissionPayment(paymentInput("admin_single",700)),
    {conflict:true,reason:"COMMISSION_PAYMENT_TRIGGER_NOT_MET"});
  const ready=commissionPaymentPool({customerPaid:800,contractSignedAt:"2026-12-10T12:00:00.000Z"});
  const repoReady=createPostgresRepository({pool:ready,security});
  const result=await repoReady.recordCommissionPayment(paymentInput("admin_single",700));
  assert.equal(result.paymentKind,"admin_single");
  assert.equal(result.amount,700);
});

test("notification repository reads and updates are always scoped to recipient user",async()=>{
  const pool=fakePool((sql,params)=>{
    if(sql.startsWith("select notification_id,event_type")) {
      assert.match(sql,/where recipient_user_id=\$1/);
      assert.deepEqual(params,["user-A",25,0]);
      return {rowCount:1,rows:[{notification_id:"notice-A",event_type:"lead",title:"A",body:"B",created_at:new Date("2026-12-10T00:00:00Z"),read_at:null}]};
    }
    if(sql.startsWith("select count(*)::int total")) {
      assert.match(sql,/where recipient_user_id=\$1/);
      assert.deepEqual(params,["user-A"]);
      return {rowCount:1,rows:[{total:1,unread:1}]};
    }
    if(sql.startsWith("update user_notifications set read_at=coalesce")) {
      assert.match(sql,/where recipient_user_id=\$1 and notification_id=\$2/);
      assert.deepEqual(params.slice(0,2),["user-A","notice-B"]);
      return {rowCount:0,rows:[]};
    }
    if(sql.startsWith("update user_notifications set read_at=")) {
      assert.match(sql,/where recipient_user_id=\$1 and read_at is null/);
      assert.equal(params[0],"user-A");
      return {rowCount:1,rows:[{notification_id:"notice-A"}]};
    }
    if(sql.startsWith("delete from user_notifications")) {
      assert.ok(sql.includes("where recipient_user_id=$1"));
      assert.deepEqual(params,["user-A"]);
      return {rowCount:3,rows:[]};
    }
    return {rowCount:0,rows:[]};
  });
  const repo=createPostgresRepository({pool,security});
  const page=await repo.listNotifications("user-A",{limit:25,offset:0});
  assert.equal(page.unreadCount,1);
  assert.equal(page.items[0].notificationId,"notice-A");
  assert.equal(await repo.markNotificationRead("user-A","notice-B"),null,
    "a notification owned by another user must not be updated");
  assert.deepEqual(await repo.markAllNotificationsRead("user-A"),{updated:1});
  assert.deepEqual(await repo.deleteAllNotifications("user-A"),{deleted:3});
});

test("commission allocation uses the confidential pool remainder across supported rate combinations", async () => {
  const cases = [
    { pool: 5, partner: 1, platform: 4 },
    { pool: 6, partner: 2, platform: 4 },
    { pool: 8, partner: 1, platform: 7 },
    { pool: 8, partner: 2, platform: 6 },
  ];
  for (const scenario of cases) {
    const pool = fakePool(sql => {
      if (["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return { rowCount: 0, rows: [] };
      if (sql.startsWith("select partner_id,company_id,status from leads"))
        return { rowCount: 1, rows: [{ partner_id: "partner-1", company_id: "company-1", status: "approved" }] };
      if (sql.startsWith("select company_id from companies"))
        return { rowCount: 1, rows: [{ company_id: "company-1" }] };
      if (sql.startsWith("select 1 from commission_payments"))
        return { rowCount: 0, rows: [] };
      if (sql.startsWith("insert into deal_commission_terms"))
        return { rowCount: 1, rows: [{ estimate_amount: "100000", total_pool_percent: String(scenario.pool),
          platform_percent: String(scenario.platform), partner_percent: String(scenario.partner),
          admin_amount: String(scenario.platform * 1000), partner_amount: String(scenario.partner * 1000),
          customer_advance_required: "8000", contract_signed_at: null, object_accepted_at: null }] };
      return { rowCount: 1, rows: [] };
    });
    const repository = createPostgresRepository({ pool, security });
    await repository.saveCommissionTerms("lead-1", {
      estimateAmount: 100000, totalPoolPercent: scenario.pool,
      partnerPercent: scenario.partner, companyId: "company-1", customerAdvanceRequired: 0,
      contractSignedAt: null, objectAcceptedAt: null, actorSubject: "admin-1",
      confirmedAt: "2026-12-10T00:00:00.000Z"
    });
    const insert = pool.calls.find(call => call.sql.startsWith("insert into deal_commission_terms"));
    assert.equal(insert.params[5], scenario.partner, "persist the partner rate");
    assert.equal(insert.params[6], scenario.platform * 1000, "platform receives pool remainder after partner share");
    assert.equal(insert.params[7], scenario.partner * 1000, "partner receives only the partner rate");
    assert.equal(insert.params[8], "admin-1");
    assert.ok(insert.sql.includes("values($1,$2,$3,$4,$5,$6,$7,$8,0,null,null,$9,$10,$10)"));
  }
});

test("commission terms and approved contract amount cannot be changed after any commission payout", async () => {
  const pool = fakePool(sql => {
    if (["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select partner_id,company_id,status from leads"))
      return { rowCount: 1, rows: [{ partner_id: "partner-1", company_id: "company-1", status: "approved" }] };
    if (sql.startsWith("select company_id from companies"))
      return { rowCount: 1, rows: [{ company_id: "company-1" }] };
    if (sql.startsWith("select 1 from commission_payments"))
      return { rowCount: 1, rows: [{ "?column?": 1 }] };
    return { rowCount: 0, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.saveCommissionTerms("lead-1", {
    estimateAmount: 120000, totalPoolPercent: 8, partnerPercent: 2,
    companyId: "company-1", customerAdvanceRequired: 0, contractSignedAt: null,
    objectAcceptedAt: null, actorSubject: "admin-1", confirmedAt: "2026-12-10T00:00:00.000Z"
  });
  assert.deepEqual(result, { conflict: true, reason: "COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT" });
  const lockQuery=pool.calls.find(call=>call.sql.startsWith("select 1 from commission_payments"));
  assert.ok(lockQuery.sql.includes("from company_deal_reports"),
    "repository lock check must include company-submitted financial declarations");
  assert.equal(pool.calls.some(call => call.sql.startsWith("insert into deal_commission_terms")), false);
  assert.equal(pool.calls.some(call => call.sql.startsWith("update leads set contract_amount")), false);
});



test("health check stays not-ready until the notifications migration is installed", async () => {
  let notificationsInstalled = false;
  const pool = fakePool(sql => {
    if (sql.includes("to_regclass('public.user_notifications')")) {
      return { rowCount: 1, rows: [{
        applications: "partner_applications", leads: "leads", users: "users",
        sessions: "auth_sessions", notifications: notificationsInstalled ? "user_notifications" : null,
        rate_limits: "api_rate_limits"
      }] };
    }
    return { rowCount: 0, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  assert.equal(await repository.healthCheck(), false);
  notificationsInstalled = true;
  assert.equal(await repository.healthCheck(), true);
  assert.equal(pool.calls.length, 2);
});


test("partner commission response is scoped to the authenticated partner and omits platform share", async () => {
  const pool=fakePool((sql,params)=>{
    if(sql.includes("from deal_commission_terms t join leads l")){
      assert.ok(sql.includes("where t.partner_id=$1"));
      assert.deepEqual(params,["partner-A"]);
      assert.doesNotMatch(sql,/platform_percent|admin_amount|total_pool_percent|partner_percent/);
      return {rowCount:1,rows:[{lead_id:"lead-A",estimate_amount:"100000",partner_amount:"2000",
        city:"Москва",object_type:"Квартира",legacy_history:false}]};
    }
    if(sql.includes("from commission_payments"))return {rowCount:0,rows:[]};
    if(sql.includes("from partner_commission_distributions"))return {rowCount:0,rows:[]};
    return {rowCount:0,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const items=await repository.getPartnerCommission("partner-A");
  assert.equal(items.length,1);
  assert.equal(items[0].partnerCommission,2000);
  assert.equal(items[0].paidAmount,0);
  assert.equal(items[0].remainingAmount,2000);
  assert.equal(items[0].settlementAvailable,true);
  assert.equal(items[0].payoutStatus,"awaiting_company_receipt");
  for(const key of ["partnerPercent","platformPercent","adminAmount","totalPoolPercent"])
    assert.equal(Object.hasOwn(items[0],key),false);
});


test("company prepayment reports must match the immutable approved contract amount", async () => {
  const makePool = () => fakePool(sql => {
    if (["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return {rowCount:0,rows:[]};
    if (sql.startsWith("select l.partner_id,l.status,l.contract_amount from leads"))
      return {rowCount:1,rows:[{partner_id:"partner-1",status:"contract",contract_amount:"10000"}]};
    if (sql.startsWith("select purpose from consent_records"))
      return {rowCount:2,rows:[{purpose:"client_processing"},{purpose:"company_transfer"}]};
    if (sql.startsWith("insert into company_deal_reports"))
      return {rowCount:1,rows:[{report_id:"report-1",review_status:"pending_review",created_at:"2026-12-10T12:00:00.000Z"}]};
    return {rowCount:1,rows:[]};
  });
  const invalidPool=makePool();
  const invalidRepo=createPostgresRepository({pool:invalidPool,security});
  const mismatch=await invalidRepo.insertCompanyDealReport("lead-1","company-1",{
    contactedAt:null,estimateAmount:10000,contractAmount:12000,paymentAmount:800,paymentDate:"2026-12-10",noteCipher:null
  },{actorSubject:"company-user",createdAt:"2026-12-10T12:00:00.000Z"});
  assert.deepEqual(mismatch,{conflict:true,reason:"REPORT_CONTRACT_AMOUNT_MISMATCH"});
  assert.equal(invalidPool.calls.some(call=>call.sql.startsWith("insert into company_deal_reports")),false);

  const validPool=makePool();
  const validRepo=createPostgresRepository({pool:validPool,security});
  const valid=await validRepo.insertCompanyDealReport("lead-1","company-1",{
    contactedAt:null,estimateAmount:10000,contractAmount:10000,paymentAmount:800,paymentDate:"2026-12-10",noteCipher:null
  },{actorSubject:"company-user",createdAt:"2026-12-10T12:00:00.000Z"});
  assert.equal(valid.reportId,"report-1");
});


test("company without an INN is also blocked from receiving a lead until its representative is verified", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return {rowCount:0,rows:[]};
    if(sql.startsWith("select company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,representative_verification_status from companies"))
      return {rowCount:1,rows:[{company_id:"company-no-inn",name_cipher:null,full_name_cipher:null,inn:null,legal_address_cipher:null,representative_verification_status:"unverified"}]};
    throw new Error("unexpected query: "+sql);
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.assignLeadToCompany("lead-1","company-no-inn",{actorSubject:"admin-1",assignedAt:"2026-12-08T00:00:00.000Z"});
  assert.deepEqual(result,{representativeUnverified:true});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("select status,company_id,partner_id from leads")),false);
});


test("email identity repository reserves pending addresses without replacing the current login", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("select email_hash from users where user_id=")) return { rowCount: 1, rows: [{ email_hash: null }] };
    if (sql.startsWith("select user_id from users where user_id<>")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select application_id from partner_applications where email_hash=")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("update users set pending_email_hash")) return { rowCount: 1, rows: [{ user_id: "user-1" }] };
    return { rowCount: 0, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.setPendingAccountEmail("user-1", "email-hash:new", "cipher:new");
  assert.deepEqual(result, { updated: true });
  assert.ok(pool.calls.some(call => call.sql.includes("pg_advisory_xact_lock")));
  const update = pool.calls.find(call => call.sql.startsWith("update users set pending_email_hash"));
  assert.deepEqual(update.params, ["user-1", "email-hash:new", "cipher:new"]);
});

test("email token creation invalidates older tokens and writes encrypted delivery outbox", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("select email_hash,pending_email_hash")) return { rowCount: 1, rows: [{ email_hash: null, pending_email_hash: "email-hash:new" }] };
    if (sql.startsWith("insert into auth_email_tokens")) return { rowCount: 1, rows: [{ token_id: "token-1" }] };
    if (sql.startsWith("insert into transactional_email_outbox")) return { rowCount: 1, rows: [{ outbox_id: "outbox-1" }] };
    return { rowCount: 1, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.createAuthEmailToken({
    userId: "user-1", emailHash: "email-hash:new", tokenHash: "opaque-token-hash", purpose: "verify_email",
    createdAt: "2026-12-11T09:00:00.000Z", expiresAt: "2026-12-12T09:00:00.000Z",
    recipientCipher: "cipher:recipient", subjectCipher: "cipher:subject", textCipher: "cipher:body", htmlCipher: null
  });
  assert.deepEqual(result, { tokenId: "token-1", outboxId: "outbox-1" });
  assert.ok(pool.calls.some(call => call.sql.startsWith("update auth_email_tokens set consumed_at")));
  const outbox = pool.calls.find(call => call.sql.startsWith("insert into transactional_email_outbox"));
  assert.deepEqual(outbox.params.slice(1, 6), ["cipher:recipient", "cipher:subject", "cipher:body", null, "verify_email"]);
});

test("email verification promotes the pending email to the sole login and consumes tokens", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("select email_hash from auth_email_tokens")) return { rowCount: 1, rows: [{ email_hash: "email-hash:new" }] };
    if (sql.startsWith("select t.token_id")) return { rowCount: 1, rows: [{
      token_id: "token-1", user_id: "user-1", email_hash: "email-hash:new", current_email_hash: null,
      email_cipher: null, pending_email_hash: "email-hash:new", pending_email_cipher: "cipher:new",
      email_verified_at: null, expires_at: "2026-12-12T09:00:00.000Z"
    }] };
    if (sql.startsWith("select user_id from users where user_id<>")) return { rowCount: 0, rows: [] };
    return { rowCount: 1, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.consumeAuthEmailToken("token-hash", "verify_email", "2026-12-11T10:00:00.000Z");
  assert.deepEqual(result, { verified: true, userId: "user-1" });
  const promote = pool.calls.find(call => call.sql.startsWith("update users set login_hash"));
  assert.deepEqual(promote.params, ["user-1", "email-hash:new", "cipher:new", "2026-12-11T10:00:00.000Z"]);
  assert.ok(pool.calls.some(call => call.sql.startsWith("update auth_email_tokens set consumed_at")));
  const candidateRead = pool.calls.findIndex(call => call.sql.startsWith("select email_hash from auth_email_tokens"));
  const advisoryLock = pool.calls.findIndex(call => call.sql.includes("pg_advisory_xact_lock(hashtextextended"));
  const rowLock = pool.calls.findIndex(call => call.sql.startsWith("select t.token_id"));
  assert.ok(candidateRead >= 0 && candidateRead < advisoryLock && advisoryLock < rowLock,
    "email advisory lock must be acquired before locking token and user rows");
});

test("password reset updates the password, increments token version and revokes every session", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("select email_hash from auth_email_tokens")) return { rowCount: 1, rows: [{ email_hash: "email-hash:current" }] };
    if (sql.startsWith("select t.token_id")) return { rowCount: 1, rows: [{
      token_id: "token-2", user_id: "user-1", email_hash: "email-hash:current",
      current_email_hash: "email-hash:current", email_cipher: "cipher:current",
      pending_email_hash: null, pending_email_cipher: null,
      email_verified_at: "2026-12-01T00:00:00.000Z", expires_at: "2026-12-11T10:30:00.000Z"
    }] };
    return { rowCount: 1, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.consumeAuthEmailToken("token-hash", "password_reset", "2026-12-11T10:00:00.000Z", "scrypt$hash");
  assert.deepEqual(result, { passwordReset: true, userId: "user-1" });
  assert.ok(pool.calls.some(call => call.sql.startsWith("update users set password_hash") && call.params[1] === "scrypt$hash"));
  assert.ok(pool.calls.some(call => call.sql.startsWith("update auth_sessions set revoked_at")));
  const candidateRead = pool.calls.findIndex(call => call.sql.startsWith("select email_hash from auth_email_tokens"));
  const advisoryLock = pool.calls.findIndex(call => call.sql.includes("pg_advisory_xact_lock(hashtextextended"));
  const rowLock = pool.calls.findIndex(call => call.sql.startsWith("select t.token_id"));
  assert.ok(candidateRead >= 0 && candidateRead < advisoryLock && advisoryLock < rowLock,
    "password-reset token consumption must follow the same email lock order");
});


test("pending partner application email cannot be reserved by an unrelated account", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("select email_hash from users where user_id=")) return { rowCount: 1, rows: [{ email_hash: null }] };
    if (sql.startsWith("select user_id from users where user_id<>")) return { rowCount: 0, rows: [] };
    if (sql.startsWith("select application_id from partner_applications where email_hash=")) return { rowCount: 1, rows: [{ application_id: "application-1" }] };
    return { rowCount: 0, rows: [] };
  });
  const repository = createPostgresRepository({ pool, security });
  const result = await repository.setPendingAccountEmail("legacy-user", "email-hash:reserved", "cipher:reserved");
  assert.deepEqual(result, { conflict: true });
  assert.equal(pool.calls.some(call => call.sql.startsWith("update users set pending_email_hash")), false);
});


test("admin deal timeline merges status, contract, report, customer payment and commission ledgers chronologically", async () => {
  const pool = fakePool(sql => {
    if (sql.startsWith("select old_status,new_status,actor_subject,note_cipher")) return { rowCount:1, rows:[
      {old_status:null,new_status:"submitted",actor_subject:"partner-1",note_cipher:null,created_at:"2026-12-01T10:00:00.000Z"}
    ]};
    if (sql.startsWith("select action,actor_subject,details,created_at from audit_log")) return { rowCount:1, rows:[
      {action:"lead.contracts_recorded",actor_subject:"admin-1",details:{platformContractNumber:"OB-1"},created_at:"2026-12-02T10:00:00.000Z"}
    ]};
    if (sql.startsWith("select r.report_id,r.review_status")) return { rowCount:1, rows:[
      {report_id:"report-1",review_status:"confirmed",reviewed_by:"admin-1",reviewed_at:"2026-12-04T10:00:00.000Z",
       review_note_cipher:"enc:checked",note_cipher:"enc:report-note",estimate_amount:"1000",contract_amount:"1000",payment_amount:"800",payment_date:"2026-12-03",created_at:"2026-12-03T10:00:00.000Z",submitted_by:"company-1"}
    ]};
    if (sql.startsWith("select payment_id,amount,payment_date,created_by")) return { rowCount:1, rows:[
      {payment_id:"customer-payment-1",amount:"800",payment_date:"2026-12-03",created_by:"admin-1",created_at:"2026-12-05T10:00:00.000Z"}
    ]};
    if (sql.startsWith("select commission_payment_id,payment_kind")) return { rowCount:1, rows:[
      {commission_payment_id:"commission-1",payment_kind:"partner_first",amount:"250",payment_date:"2026-12-06",recorded_by:"admin-1",recorded_at:"2026-12-06T10:00:00.000Z"}
    ]};
    return { rowCount:0, rows:[] };
  });
  const repository = createPostgresRepository({pool,security});
  const events = await repository.listAdminLeadEvents("lead-1");
  assert.deepEqual(events.map(event=>event.eventType),["status","audit","company_report","report_review","customer_payment","commission_payment"]);
  assert.equal(events[1].title,"Зафиксированы договоры");
  assert.equal(events[3].description,"plain:enc:checked");
  assert.equal(events[4].details.amount,800);
  assert.equal(events[5].title,"Зафиксирована первая выплата партнёру");
  for (const call of pool.calls) assert.deepEqual(call.params,["lead-1",100]);
});


test("partner deal timeline is scoped to the authenticated partner and exposes lifecycle only", async () => {
  const pool=fakePool(sql=>{
    if(sql.startsWith("select e.old_status"))return {rowCount:1,rows:[{old_status:"submitted",new_status:"approved",created_at:"2026-12-10T10:00:00.000Z"}]};
    if(sql.startsWith("select p.payment_kind"))return {rowCount:1,rows:[{payment_kind:"partner_first",amount:"250",payment_date:"2026-12-11",recorded_at:"2026-12-11T10:00:00.000Z"}]};
    return {rowCount:0,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const events=await repository.listPartnerLeadEvents("partner-own","lead-own");
  assert.deepEqual(events.map(event=>event.eventType),["status","partner_payout"]);
  assert.equal(events[0].newStatus,"approved");
  assert.equal(events[1].description,"250 ₽ · 2026-12-11");
  assert.equal("actorSubject" in events[1],false);
  const statusQuery=pool.calls.find(call=>call.sql.startsWith("select e.old_status"));
  const payoutQuery=pool.calls.find(call=>call.sql.startsWith("select p.payment_kind"));
  assert.match(statusQuery.sql,/l\.partner_id=\$1 and e\.lead_id=\$2/);
  assert.match(payoutQuery.sql,/l\.partner_id=\$1 and p\.lead_id=\$2/);
  assert.deepEqual(statusQuery.params,["partner-own","lead-own",100]);
  assert.deepEqual(payoutQuery.params,["partner-own","lead-own",100]);
});

test("company deal timeline includes only its report and verified payment history, never commission payouts", async () => {
  const pool=fakePool(sql=>{
    if(sql.startsWith("select e.old_status"))return {rowCount:1,rows:[{old_status:"transferred",new_status:"in_progress",created_at:"2026-12-10T10:00:00.000Z"}]};
    if(sql.startsWith("select report_id,review_status"))return {rowCount:1,rows:[{
      report_id:"report-own",review_status:"confirmed",reviewed_at:"2026-12-11T10:00:00.000Z",
      review_note_cipher:"enc:accepted",estimate_amount:"100000",contract_amount:"100000",
      payment_amount:"8000",payment_date:"2026-12-10",note_cipher:"enc:advance",created_at:"2026-12-10T11:00:00.000Z"
    }]};
    if(sql.startsWith("select payment_id,amount,payment_date"))return {rowCount:1,rows:[{
      payment_id:"payment-own",amount:"8000",payment_date:"2026-12-10",created_at:"2026-12-11T11:00:00.000Z"
    }]};
    return {rowCount:0,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const events=await repository.listCompanyLeadEvents("company-own","lead-own");
  assert.deepEqual(events.map(event=>event.eventType),["status","company_report","report_review","customer_payment"]);
  assert.equal(events[1].description.includes("advance"),true);
  assert.equal(events[2].description,"plain:enc:accepted");
  assert.equal(events[3].details.amount,8000);
  assert.equal(events.some(event=>event.eventType==="commission_payment"),false);
  for(const call of pool.calls)assert.deepEqual(call.params,["company-own","lead-own",100]);
  assert.ok(pool.calls[0].sql.includes("l.company_id=$1 and e.lead_id=$2"));
  assert.ok(pool.calls[1].sql.includes("where r.company_id=$1 and r.lead_id=$2"));
  assert.ok(pool.calls[2].sql.includes("where p.company_id=$1 and p.lead_id=$2"));
});

test("upload completion lookup is scoped to tenant and exact uploader session", async () => {
  const pool=fakePool((sql,params)=>{
    if(sql.startsWith("select d.document_id"))return {rowCount:1,rows:[{
      document_id:"doc-1",document_version_id:"version-1",lead_id:"lead-1",partner_id:"partner-1",
      company_id:null,category:"partner_source_material",storage_key:"quarantine/doc/version",
      original_filename:"scope.pdf",detected_mime_type:"application/pdf",byte_size:"1024",upload_status:"pending_upload"
    }]};
    return {rowCount:0,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.getDocumentUploadIntent({
    documentId:"doc-1",versionId:"version-1",actorRole:"partner",tenantId:"partner-1",userId:"user-1"
  });
  assert.equal(result.objectKey,"quarantine/doc/version");
  assert.deepEqual(pool.calls[0].params,["doc-1","version-1","partner-1","user-1"]);
  assert.match(pool.calls[0].sql,/d\.partner_id=\$3/);
  assert.match(pool.calls[0].sql,/v\.uploaded_by=\$4/);
});

test("upload completion atomically records digest, quarantine status, scan result and audit events", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
    if(sql.startsWith("select d.document_id,d.lead_id,d.company_id,d.category,v.document_version_id"))return {rowCount:1,rows:[{
      document_id:"doc-1",document_version_id:"version-1",upload_status:"pending_upload"
    }]};
    if(sql.startsWith("update document_versions"))return {rowCount:1,rows:[{document_version_id:"version-1"}]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.completeDocumentUpload({
    documentId:"doc-1",versionId:"version-1",actorSubject:"user-1",sha256Hex:"a".repeat(64),
    scanStatus:"clean",detectedContentType:"application/pdf",completedAt:"2026-12-11T12:00:00.000Z"
  });
  assert.deepEqual(result,{completed:true,scanStatus:"clean"});
  const update=pool.calls.find(call=>call.sql.startsWith("update document_versions"));
  assert.match(update.sql,/upload_status='quarantined'/);
  assert.match(update.sql,/sha256_hex=\$3/);
  assert.match(update.sql,/reviewed_by=case when \$4 in/);
  const audit=pool.calls.find(call=>call.sql.startsWith("insert into document_audit_events"));
  assert.deepEqual(audit.params.slice(5),["upload.completed","scan.completed"]);
  assert.doesNotMatch(audit.sql,/document\.auto_released/);
  assert.ok(pool.calls.some(call=>call.sql==="COMMIT"));
});

test("upload without an available scanner is automatically approved for immediate private publication", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
    if(sql.startsWith("select d.document_id,d.lead_id,d.company_id,d.category,v.document_version_id"))return {rowCount:1,rows:[{
      document_id:"doc-1",document_version_id:"version-1",upload_status:"pending_upload"
    }]};
    if(sql.startsWith("update document_versions"))return {rowCount:1,rows:[{document_version_id:"version-1"}]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.completeDocumentUpload({
    documentId:"doc-1",versionId:"version-1",actorSubject:"user-1",sha256Hex:"b".repeat(64),
    scanStatus:"not_scanned",detectedContentType:"application/pdf",completedAt:"2026-12-11T12:00:00.000Z"
  });
  assert.deepEqual(result,{completed:true,scanStatus:"not_scanned"});
  const update=pool.calls.find(call=>call.sql.startsWith("update document_versions"));
  assert.match(update.sql,/review_status=case when \$4 in \('clean','not_scanned'\) then 'approved'/);
  assert.match(update.sql,/reviewed_by=case when \$4 in \('clean','not_scanned'\) then 'system:auto_upload'/);
  const audit=pool.calls.find(call=>call.sql.startsWith("insert into document_audit_events"));
  assert.deepEqual(audit.params.slice(5),["upload.completed","scan.skipped"]);
});

test("upload completion is idempotent after quarantine and returns the existing scan state", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
    if(sql.startsWith("select d.document_id,d.lead_id,d.company_id,d.category,v.document_version_id"))return {rowCount:1,rows:[{
      document_id:"doc-1",document_version_id:"version-1",upload_status:"quarantined",scan_status:"not_scanned"
    }]};
    return {rowCount:0,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.completeDocumentUpload({
    documentId:"doc-1",versionId:"version-1",actorSubject:"user-1",sha256Hex:"a".repeat(64),
    scanStatus:"clean",detectedContentType:"application/pdf",completedAt:"2026-12-11T12:00:00.000Z"
  });
  assert.deepEqual(result,{completed:true,alreadyCompleted:true,scanStatus:"not_scanned"});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("update document_versions")),false);
});

test("upload completion rejects malformed scan evidence before opening a transaction", async () => {
  const pool=fakePool(()=>({rowCount:0,rows:[]}));
  const repository=createPostgresRepository({pool,security});
  await assert.rejects(repository.completeDocumentUpload({
    documentId:"doc-1",versionId:"version-1",actorSubject:"user-1",sha256Hex:"bad",
    scanStatus:"clean",detectedContentType:"application/pdf",completedAt:"2026-12-11T12:00:00.000Z"
  }),/DOCUMENT_SCAN_EVIDENCE_INVALID/);
  assert.equal(pool.calls.length,0);
});

test("admin document review locks the exact quarantined clean version and appends an immutable audit event", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
    if(sql.startsWith("select d.document_id,d.lead_id,v.document_version_id,v.upload_status"))
      return {rowCount:1,rows:[{document_id:"doc-1",document_version_id:"version-1",
        upload_status:"quarantined",scan_status:"clean",review_status:"pending_review"}]};
    if(sql.startsWith("update document_versions"))return {rowCount:1,rows:[{review_status:"approved"}]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.reviewDocumentVersion({
    documentId:"doc-1",versionId:"version-1",decision:"approved",
    note:"  Проверено  ",actorSubject:"admin-1",reviewedAt:"2026-12-11T12:00:00.000Z"
  });
  assert.deepEqual(result,{reviewed:true,decision:"approved",reviewedAt:"2026-12-11T12:00:00.000Z"});
  const lock=pool.calls.find(call=>call.sql.startsWith("select d.document_id,d.lead_id,v.document_version_id,v.upload_status"));
  assert.match(lock.sql,/for update of d,v/);
  const update=pool.calls.find(call=>call.sql.startsWith("update document_versions"));
  assert.deepEqual(update.params,["doc-1","version-1","approved","admin-1","2026-12-11T12:00:00.000Z","enc:Проверено"]);
  const audit=pool.calls.find(call=>call.sql.startsWith("insert into document_audit_events"));
  assert.equal(audit.params[3],"review.approved");
  assert.deepEqual(JSON.parse(audit.params[4]),{decision:"approved",hasNote:true});
  assert.ok(pool.calls.some(call=>call.sql==="COMMIT"));
});

test("document review refuses pending uploads and infected documents without writing a decision", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
    if(sql.startsWith("select d.document_id,d.lead_id,v.document_version_id,v.upload_status"))
      return {rowCount:1,rows:[{document_id:"doc-1",document_version_id:"version-1",
        upload_status:"quarantined",scan_status:"rejected",review_status:"pending_review"}]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.reviewDocumentVersion({
    documentId:"doc-1",versionId:"version-1",decision:"rejected",
    note:"Файл заражён",actorSubject:"admin-1",reviewedAt:"2026-12-11T12:00:00.000Z"
  });
  assert.deepEqual(result,{notReviewable:true,uploadStatus:"quarantined",scanStatus:"rejected"});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("update document_versions")),false);
  assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into document_audit_events")),false);
});

test("document review validates decision and mandatory audit note before opening a transaction", async () => {
  const pool=fakePool(()=>({rowCount:0,rows:[]}));
  const repository=createPostgresRepository({pool,security});
  await assert.rejects(repository.reviewDocumentVersion({
    documentId:"doc-1",versionId:"version-1",decision:"available",note:"Причина",
    actorSubject:"admin-1",reviewedAt:"2026-12-11T12:00:00.000Z"
  }),/DOCUMENT_REVIEW_INPUT_INVALID/);
  await assert.rejects(repository.reviewDocumentVersion({
    documentId:"doc-1",versionId:"version-1",decision:"rejected",note:"  ",
    actorSubject:"admin-1",reviewedAt:"2026-12-11T12:00:00.000Z"
  }),/DOCUMENT_REVIEW_NOTE_REQUIRED/);
  await assert.rejects(repository.reviewDocumentVersion({
    documentId:"doc-1",versionId:"version-1",decision:"rejected",note:"ок",
    actorSubject:"admin-1",reviewedAt:"2026-12-11T12:00:00.000Z"
  }),/DOCUMENT_REVIEW_NOTE_REQUIRED/);
  assert.equal(pool.calls.length,0);
});
test("document publication commits exact private destination and append-only audit atomically", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
    if(sql.startsWith("select d.lead_id,d.company_id,d.category,v.upload_status,v.scan_status,v.review_status,v.published_storage_key"))
      return {rowCount:1,rows:[{upload_status:"quarantined",scan_status:"clean",review_status:"approved",published_storage_key:null}]};
    if(sql.startsWith("update document_versions set upload_status='available'"))
      return {rowCount:1,rows:[{document_version_id:"version-1"}]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.markDocumentVersionAvailable({
    documentId:"11111111-1111-4111-8111-111111111111",
    versionId:"22222222-2222-4222-8222-222222222222",
    publishedStorageKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
    actorSubject:"admin-1",publishedAt:"2026-12-18T12:00:00.000Z"
  });
  assert.deepEqual(result,{published:true,alreadyPublished:false,publishedAt:"2026-12-18T12:00:00.000Z"});
  const update=pool.calls.find(call=>call.sql.startsWith("update document_versions set upload_status='available'"));
  assert.deepEqual(update.params,["11111111-1111-4111-8111-111111111111","22222222-2222-4222-8222-222222222222",
    "documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222"]);
  const audit=pool.calls.find(call=>call.sql.startsWith("insert into document_audit_events"));
  assert.equal(audit.params[2],"admin-1");
  assert.deepEqual(JSON.parse(audit.params[3]),{uploadStatus:"available"});
  assert.equal(audit.params[4],"2026-12-18T12:00:00.000Z");
  assert.ok(pool.calls.some(call=>call.sql==="COMMIT"));
});

test("automatic publication of an unscanned file records both publication and automatic release", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
    if(sql.startsWith("select d.lead_id,d.company_id,d.category,v.upload_status,v.scan_status,v.review_status,v.published_storage_key"))
      return {rowCount:1,rows:[{upload_status:"quarantined",scan_status:"not_scanned",review_status:"approved",reviewed_by:"system:auto_upload",published_storage_key:null}]};
    if(sql.startsWith("update document_versions set upload_status='available'"))
      return {rowCount:1,rows:[{document_version_id:"version-1"}]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.markDocumentVersionAvailable({
    documentId:"11111111-1111-4111-8111-111111111111",
    versionId:"22222222-2222-4222-8222-222222222222",
    publishedStorageKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
    actorSubject:"admin-1",publishedAt:"2026-12-18T12:00:00.000Z"
  });
  assert.equal(result.published,true);
  const auditCalls=pool.calls.filter(call=>call.sql.startsWith("insert into document_audit_events"));
  assert.equal(auditCalls.length,2);
  assert.match(auditCalls[0].sql,/document\.published/);
  assert.match(auditCalls[1].sql,/document\.auto_released/);
  assert.deepEqual(JSON.parse(auditCalls[1].params[3]),{reason:"scanner_unavailable",releaseMode:"automatic"});
  assert.ok(pool.calls.some(call=>call.sql==="COMMIT"));
});

test("document publication refuses unapproved versions and duplicate publication is idempotent", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
    if(sql.startsWith("select d.lead_id,d.company_id,d.category,v.upload_status,v.scan_status,v.review_status,v.published_storage_key"))
      return {rowCount:1,rows:[{upload_status:"available",scan_status:"clean",review_status:"approved",
        published_storage_key:"documents/doc-1/version-1"}]};
    return {rowCount:0,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.markDocumentVersionAvailable({
    documentId:"doc-1",versionId:"version-1",publishedStorageKey:"documents/doc-1/version-1",
    actorSubject:"admin-1",publishedAt:"2026-12-18T12:00:00.000Z"
  });
  assert.deepEqual(result,{published:true,alreadyPublished:true,publishedAt:"2026-12-18T12:00:00.000Z"});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into document_audit_events")),false);
  assert.equal(pool.calls.some(call=>call.sql.startsWith("update document_versions")),false);
});

test("document publication rejects a destination key not bound to the exact document version", async () => {
  const pool=fakePool(()=>({rowCount:0,rows:[]}));
  const repository=createPostgresRepository({pool,security});
  await assert.rejects(repository.markDocumentVersionAvailable({
    documentId:"doc-1",versionId:"version-1",publishedStorageKey:"documents/other/version",
    actorSubject:"admin-1",publishedAt:"2026-12-18T12:00:00.000Z"
  }),/DOCUMENT_PUBLICATION_INPUT_INVALID/);
  assert.equal(pool.calls.length,0);
});
test("document download lookup scopes tenant and returns only a released exact version",async()=>{
 const pool=fakePool(sql=>{
  if(sql.includes("from documents d join document_versions v"))return {rowCount:1,rows:[{
   document_id:"doc-1",document_version_id:"version-1",lead_id:"lead-1",partner_id:"partner-1",company_id:"company-1",
   category:"company_estimate",audience:"assigned_parties_and_admin",title:"Смета",deleted_at:null,
   original_filename:"estimate.pdf",detected_mime_type:"application/pdf",byte_size:1234,
   upload_status:"available",scan_status:"clean",review_status:"approved",published_storage_key:"documents/doc-1/version-1"
  }]};
  return {rowCount:0,rows:[]};
 });
 const repository=createPostgresRepository({pool,security});
 const result=await repository.getDocumentDownloadIntent({documentId:"doc-1",versionId:"version-1",actorRole:"partner",partnerId:"partner-1"});
 assert.equal(result.objectKey,"documents/doc-1/version-1");
 assert.equal(result.document.currentVersion.uploadStatus,"available");
 assert.equal(result.filename,"estimate.pdf");
 assert.match(pool.calls[0].sql,/d\.partner_id=\$4/);
 assert.match(pool.calls[0].sql,/\$3='admin' or d\.access_blocked_at is null/);
 assert.deepEqual(pool.calls[0].params,["doc-1","version-1","partner","partner-1",null]);
});

test("admin can block document access with append-only audit events",async()=>{
 const pool=fakePool(sql=>{
  if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
  if(sql.startsWith("select access_blocked_at from documents"))return {rowCount:1,rows:[{access_blocked_at:null}]};
  if(sql.startsWith("update documents set access_blocked_at"))return {rowCount:1,rows:[{document_id:"doc-1"}]};
  return {rowCount:1,rows:[]};
 });
 const repository=createPostgresRepository({pool,security});
 const result=await repository.setDocumentAccessBlocked({documentId:"doc-1",blocked:true,
  actorSubject:"admin-1",note:"жалоба клиента",changedAt:"2026-12-11T12:00:00.000Z"});
 assert.deepEqual(result,{changed:true,blocked:true,changedAt:"2026-12-11T12:00:00.000Z"});
 const update=pool.calls.find(call=>call.sql.startsWith("update documents set access_blocked_at"));
 assert.deepEqual(update.params,["doc-1","2026-12-11T12:00:00.000Z","admin-1","enc:жалоба клиента"]);
 const audit=pool.calls.find(call=>call.sql.startsWith("insert into document_audit_events"));
 assert.equal(audit.params[2],"document.access_blocked");
 assert.deepEqual(JSON.parse(audit.params[3]),{hasNote:true});
 assert.ok(pool.calls.some(call=>call.sql==="COMMIT"));
});

test("document access grant rechecks published tenant scope and writes immutable audit in one transaction",async()=>{
 const pool=fakePool(sql=>{
  if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
  if(sql.startsWith("select d.document_id,d.lead_id,v.document_version_id"))return {rowCount:1,rows:[{document_id:"doc-1",lead_id:"lead-1",document_version_id:"version-1"}]};
  if(sql.startsWith("select purpose from consent_records"))return {rowCount:1,rows:[{purpose:"client_processing"}]};
  return {rowCount:1,rows:[]};
 });
 const repository=createPostgresRepository({pool,security});
 const result=await repository.recordDocumentAccessGrant({documentId:"doc-1",versionId:"version-1",
  actorSubject:"partner-user",actorRole:"partner",partnerId:"partner-1",grantedAt:"2026-12-18T12:00:00.000Z"});
 assert.deepEqual(result,{granted:true});
 const guard=pool.calls.find(call=>call.sql.startsWith("select d.document_id,d.lead_id,v.document_version_id"));
 assert.match(guard.sql,/v.upload_status='available'/);
 assert.match(guard.sql,/d.partner_id=\$4/);
 assert.match(guard.sql,/\$3='admin' or d.access_blocked_at is null/);
 assert.deepEqual(guard.params,["doc-1","version-1","partner","partner-1",null]);
 const audit=pool.calls.find(call=>call.sql.startsWith("insert into document_audit_events"));
 assert.equal(audit.params[2],"partner-user");
 assert.equal(audit.params[3],JSON.stringify({role:"partner"}));
 assert.equal(audit.params[4],"2026-12-18T12:00:00.000Z");
 assert.ok(pool.calls.some(call=>call.sql.includes("select purpose from consent_records where lead_id=$1 and purpose='client_processing' and status='active' for share")));
 assert.ok(pool.calls.some(call=>call.sql==="COMMIT"));
});

test("expired document upload candidates are bounded and selected by database expiry plus grace", async () => {
  const pool=fakePool((sql,params)=>sql.startsWith("select d.document_id,v.document_version_id,v.storage_key,v.upload_expires_at")
    ? {rowCount:1,rows:[{document_id:"doc-1",document_version_id:"ver-1",storage_key:"quarantine/doc-1/ver-1",upload_expires_at:"2026-12-10T00:00:00.000Z"}]}
    : {rowCount:0,rows:[]});
  const repo=createPostgresRepository({pool,security});
  const result=await repo.listExpiredDocumentUploadIntents({limit:900,graceMinutes:30});
  assert.equal(result.length,1);
  assert.deepEqual(result[0],{documentId:"doc-1",versionId:"ver-1",objectKey:"quarantine/doc-1/ver-1",uploadExpiresAt:"2026-12-10T00:00:00.000Z"});
  const query=pool.calls[0];
  assert.ok(query.sql.includes("upload_status='pending_upload'"));
  assert.ok(query.sql.includes("upload_expires_at <= now()"));
  assert.equal(query.params[0],500);
  assert.equal(query.params[1],30);
});

test("expired document upload finalization uses database grace, fails pending version and appends audit", async () => {
  const pool=fakePool(sql=>{
    if(["BEGIN","COMMIT","ROLLBACK"].includes(sql)) return {rowCount:0,rows:[]};
    if(sql.startsWith("select v.upload_status,v.upload_expires_at"))
      return {rowCount:1,rows:[{upload_status:"pending_upload",upload_expires_at:"2026-12-10T00:00:00.000Z",grace_elapsed:true}]};
    if(sql.startsWith("update document_versions set upload_status='failed'")) return {rowCount:1,rows:[{document_version_id:"ver-1"}]};
    if(sql.startsWith("insert into document_audit_events")) return {rowCount:1,rows:[]};
    return {rowCount:0,rows:[]};
  });
  const repo=createPostgresRepository({pool,security});
  const result=await repo.markDocumentUploadExpired({documentId:"doc-1",versionId:"ver-1",graceMinutes:25,
    actorSubject:"system:cleanup",expiredAt:"2026-12-11T12:00:00.000Z"});
  assert.deepEqual(result,{expired:true});
  const update=pool.calls.find(call=>call.sql.startsWith("update document_versions"));
  assert.ok(update);
  const audit=pool.calls.find(call=>call.sql.startsWith("insert into document_audit_events"));
  assert.ok(audit);
  assert.equal(audit.params[3],JSON.stringify({reason:"signed_upload_expired",uploadExpiresAt:"2026-12-10T00:00:00.000Z"}));
  assert.equal(pool.calls[1].params[2],25);
});


test("link-possession company consent cannot authorize client disclosure",async()=>{
 const pool=fakePool(sql=>{
  if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
  if(sql.startsWith("select company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,representative_verification_status from companies"))
   return {rowCount:1,rows:[{company_id:"company-1",name_cipher:"enc:Build Co",full_name_cipher:"enc:Build Co LLC",inn:"7707083893",legal_address_cipher:"enc:Registered address",representative_verification_status:"verified"}]};
  if(sql.startsWith("select status,company_id,partner_id from leads"))
   return {rowCount:1,rows:[{status:"approved",company_id:null,partner_id:"partner-1"}]};
  if(sql.startsWith("select consent_id from consent_records where lead_id=$1 and purpose='client_processing'"))
   return {rowCount:1,rows:[{consent_id:"processing-consent"}]};
  if(sql.startsWith("select consent_id,text_version,granted_at,company_snapshot,verification_method from consent_records"))
   return {rowCount:1,rows:[{consent_id:"transfer-consent",text_version:"company-transfer-v1",granted_at:"2026-12-12T00:00:00.000Z",
    company_snapshot:{companyId:"company-1",name:"Build Co LLC",inn:"7707083893",address:"Registered address",privacyPolicyUrl:"https://build.example/privacy"},
    verification_method:"link_possession"}]};
  throw new Error("unexpected assignment query: "+sql);
 });
 const repository=createPostgresRepository({pool,security});
 const result=await repository.assignLeadToCompany("lead-1","company-1",{actorSubject:"admin-1",assignedAt:"2026-12-12T10:00:00.000Z"});
 assert.deepEqual(result,{companyConsentIdentityUnverified:true,currentStatus:"approved"});
 const processingLock=pool.calls.find(call=>call.sql.startsWith("select consent_id from consent_records where lead_id=$1 and purpose='client_processing'"));
 const transferLock=pool.calls.find(call=>call.sql.startsWith("select consent_id,text_version,granted_at,company_snapshot,verification_method from consent_records"));
 assert.match(processingLock.sql,/for share$/i);
 assert.match(transferLock.sql,/for share$/i);
 assert.equal(pool.calls.some(call=>call.sql.startsWith("update leads set company_id")),false);
 assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into user_notifications")),false);
});

test("assignment is blocked after client processing consent is revoked",async()=>{
 const pool=fakePool(sql=>{
  if(["BEGIN","COMMIT","ROLLBACK"].includes(sql))return {rowCount:0,rows:[]};
  if(sql.startsWith("select company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,representative_verification_status from companies"))
   return {rowCount:1,rows:[{company_id:"company-1",name_cipher:"enc:Build Co",full_name_cipher:"enc:Build Co LLC",inn:"7707083893",legal_address_cipher:"enc:Registered address",representative_verification_status:"verified"}]};
  if(sql.startsWith("select status,company_id,partner_id from leads"))
   return {rowCount:1,rows:[{status:"approved",company_id:null,partner_id:"partner-1"}]};
  if(sql.startsWith("select consent_id from consent_records where lead_id=$1 and purpose='client_processing'"))
   return {rowCount:0,rows:[]};
  throw new Error("transfer must stop when the platform consent is inactive: "+sql);
 });
 const repository=createPostgresRepository({pool,security});
 const result=await repository.assignLeadToCompany("lead-1","company-1",{actorSubject:"admin-1",assignedAt:"2026-12-12T10:00:00.000Z"});
 assert.deepEqual(result,{consentInvalid:true,currentStatus:"approved"});
 assert.equal(pool.calls.some(call=>call.sql.startsWith("update leads set company_id")),false);
});

test("admin overview excludes legacy customer-payment totals from current operational metrics", async () => {
  const pool=fakePool(sql=>{
    if(sql.includes("from partner_applications"))return {rowCount:1,rows:[{status:"approved",count:2}]};
    if(sql.includes("from leads"))return {rowCount:1,rows:[{status:"contract",count:3}]};
    if(sql.includes("from companies"))return {rowCount:1,rows:[{status:"active",count:1}]};
    if(sql.includes("from company_deal_reports"))return {rowCount:1,rows:[{review_status:"pending_review",count:1}]};
    throw new Error("Unexpected admin overview query: "+sql);
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.getAdminOverview();
  assert.deepEqual(result,{
    applications:{total:2,pending:0,approved:2},
    leads:{total:3,review:0,approved:0,transferred:0,active:3,paid:0,closed:0},
    companies:{total:1,active:1},
    reports:{pending:1,confirmed:0,disputed:0}
  });
  assert.equal(pool.calls.some(call=>/verified_payments|customer_paid/i.test(call.sql)),false,
    "current admin overview must not query legacy customer payment ledger");
});

test("health check requires the persistent API rate-limit table", async () => {
  let sqlSeen = "";
  const pool = {
    connect: async () => ({ query: async () => ({ rows: [] }), release() {} }),
    query: async sql => {
      sqlSeen = sql;
      return { rows: [{
        applications: "partner_applications", leads: "leads", users: "users",
        sessions: "auth_sessions", notifications: "user_notifications", rate_limits: null
      }] };
    }
  };
  const repository = createPostgresRepository({ pool, security });
  assert.equal(await repository.healthCheck(), false);
  assert.match(sqlSeen, /to_regclass\('public\.api_rate_limits'\) as rate_limits/);
});

test("consent evidence reads verify the decrypted snapshot against its stored SHA-256", async () => {
  const snapshot = "Synthetic consent evidence";
  const digest = crypto.createHash("sha256").update(snapshot, "utf8").digest("hex");
  let tampered = false;
  const pool = fakePool(sql => {
    if (sql.includes("from consent_revocation_credentials"))
      return { rowCount:1, rows:[{
        consent_id:"consent-1",lead_id:"lead-1",purpose:"client_processing",company_id:null,company_snapshot:null,
        text_version:"client-processing-v1",template_sha256:"a".repeat(64),text_sha256:digest,
        text_snapshot_cipher:tampered ? "enc:Tampered evidence" : "enc:"+snapshot,
        granted_at:"2026-12-12T10:00:00.000Z",capture_method:"client_one_time_link",
        verification_method:"link_possession",status:"active",revoked_at:null
      }] };
    if (sql.includes("from consent_records where lead_id=$1"))
      return { rowCount:1, rows:[{
        consent_id:"consent-1",lead_id:"lead-1",purpose:"client_processing",company_id:null,company_snapshot:null,
        text_version:"client-processing-v1",template_sha256:"a".repeat(64),text_sha256:digest,
        text_snapshot_cipher:tampered ? "enc:Tampered evidence" : "enc:"+snapshot,
        granted_at:"2026-12-12T10:00:00.000Z",capture_method:"client_one_time_link",
        verification_method:"link_possession",status:"active",revoked_at:null
      }] };
    return { rowCount:0, rows:[] };
  });
  const checkedSecurity = { encrypt:value=>"enc:"+value, decrypt:value=>value?.replace(/^enc:/,"") ?? null };
  const repository = createPostgresRepository({ pool, security:checkedSecurity });
  const valid = await repository.getConsentByRevocationToken("token-hash");
  assert.equal(valid.integrityError,false);
  assert.equal(valid.textSnapshot,snapshot);
  tampered = true;
  const invalid = await repository.getConsentByRevocationToken("token-hash");
  assert.equal(invalid.integrityError,true);
  assert.equal(invalid.textSnapshot,null);
  const adminRecords = await repository.listLeadConsents("lead-1");
  assert.equal(adminRecords[0].integrityError,true);
  assert.equal(adminRecords[0].textSnapshot,null);
});


test("company and partner tenant queries stop exposing lead data and files after required consent is revoked", async () => {
  const pool=fakePool(sql=>/select count\(\*\)::int\s+(?:as\s+)?total/i.test(sql)?({rowCount:1,rows:[{total:0}]}):({rowCount:0,rows:[]}));
  const repository=createPostgresRepository({pool,security});
  await repository.listCompanyLeads("company-1",{limit:25,offset:0});
  await repository.listCompanyDocuments("company-1",{includeLeadDocuments:true,limit:25,offset:0});
  await repository.listCompanyDealReports("company-1",{limit:25,offset:0});
  await repository.listCompanyLeadEvents("company-1","lead-1",{limit:25});
  await repository.listPartnerDocuments("partner-1",{limit:25,offset:0});
  await repository.getDocumentUploadIntent({documentId:"doc-1",versionId:"version-1",actorRole:"company",tenantId:"company-1",userId:"company-user"});
  await repository.getDocumentUploadIntent({documentId:"doc-2",versionId:"version-2",actorRole:"partner",tenantId:"partner-1",userId:"partner-user"});
  await repository.getDocumentDownloadIntent({documentId:"doc-1",versionId:"version-1",actorRole:"company",companyId:"company-1"});
  await repository.getDocumentDownloadIntent({documentId:"doc-2",versionId:"version-2",actorRole:"partner",partnerId:"partner-1"});
  const leadList=pool.calls.find(call=>call.sql.includes("from leads l where l.company_id=$1"));
  assert.ok(leadList.sql.includes("cp.purpose='client_processing' and cp.status='active'"));
  assert.ok(leadList.sql.includes("ct.purpose='company_transfer'"));
  assert.ok(leadList.sql.includes("ct.verification_method='email_otp'"));
  const companyDocs=pool.calls.find(call=>call.sql.includes("from documents d")&&call.sql.includes("d.company_id=$1"));
  assert.ok(companyDocs.sql.includes("cp.purpose='client_processing' and cp.status='active'"));
  assert.ok(companyDocs.sql.includes("ct.purpose='company_transfer'"));
  const companyReports=pool.calls.find(call=>call.sql.includes("from company_deal_reports r join leads l"));
  assert.ok(companyReports.sql.includes("cp.purpose='client_processing' and cp.status='active'"));
  assert.ok(companyReports.sql.includes("ct.purpose='company_transfer'"));
  const companyHistory=pool.calls.filter(call=>call.sql.startsWith("select e.old_status")||call.sql.startsWith("select report_id,review_status")||call.sql.startsWith("select payment_id,amount"));
  assert.equal(companyHistory.length,3);
  assert.ok(companyHistory.every(call=>call.sql.includes("ct.verification_method='email_otp'")));
  const partnerDocs=pool.calls.find(call=>call.sql.includes("from documents d")&&call.sql.includes("d.partner_id=$1"));
  assert.ok(partnerDocs.sql.includes("cp.purpose='client_processing' and cp.status='active'"));
  const uploadCompany=pool.calls.find(call=>call.sql.includes("d.company_id=$3"));
  assert.ok(uploadCompany.sql.includes("ct.purpose='company_transfer'"));
  const uploadPartner=pool.calls.find(call=>call.sql.includes("d.partner_id=$3"));
  assert.ok(uploadPartner.sql.includes("cp.purpose='client_processing'"));
  const companyDownload=pool.calls.find(call=>call.sql.includes("d.company_id=$5"));
  assert.ok(companyDownload.sql.includes("ct.purpose='company_transfer'"));
  const partnerDownload=pool.calls.find(call=>call.sql.includes("d.partner_id=$4"));
  assert.ok(partnerDownload.sql.includes("cp.purpose='client_processing'"));
});

test("company document access grant rechecks both active client consents", async () => {
  const pool=fakePool(()=>({rowCount:0,rows:[]}));
  const repository=createPostgresRepository({pool,security});
  const result=await repository.recordDocumentAccessGrant({documentId:"doc-1",versionId:"version-1",
    actorSubject:"company-user",actorRole:"company",companyId:"company-1",grantedAt:"2026-12-12T10:00:00.000Z"});
  assert.deepEqual(result,{notFound:true});
  const guard=pool.calls.find(call=>call.sql.includes("select d.document_id,d.lead_id,v.document_version_id"));
  assert.ok(guard.sql.includes("cp.purpose='client_processing' and cp.status='active'"));
  assert.ok(guard.sql.includes("ct.purpose='company_transfer'"));
  assert.ok(guard.sql.includes("ct.verification_method='email_otp'"));
});

test("client consent revocation notifies active assigned company accounts in the same transaction", async () => {
  const pool=fakePool(sql=>{
    if(sql.startsWith("select r.consent_id,r.consumed_at,c.lead_id"))
      return {rowCount:1,rows:[{consent_id:"consent-1",consumed_at:null,lead_id:"lead-1",
        purpose:"client_processing",company_id:null,status:"active",assigned_company_id:"company-1"}]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.revokeConsent("token-hash","2026-12-12T10:00:00.000Z");
  assert.equal(result.revoked,true);
  const notification=pool.calls.find(call=>call.sql.includes("insert into user_notifications"));
  assert.ok(notification);
  assert.ok(notification.sql.includes("u.role='company' and u.company_id=$2 and u.active=true"));
  assert.ok(notification.sql.includes("on conflict (dedupe_key) do nothing"));
  assert.deepEqual(notification.params,["lead-1","company-1","2026-12-12T10:00:00.000Z"]);
  assert.ok(pool.calls.findIndex(call=>call.sql.includes("update consent_records set status='revoked'"))<
    pool.calls.findIndex(call=>call.sql.includes("insert into user_notifications")));
  assert.ok(pool.calls.some(call=>call.sql==="COMMIT"));
});


test("document upload intent is rejected when client processing consent is no longer active", async () => {
  const pool=fakePool(sql=>{
    if(sql.startsWith("select company_id,status,representative_verification_status"))
      return {rowCount:1,rows:[{company_id:"company-1",status:"active",representative_verification_status:"verified"}]};
    if(sql.startsWith("select lead_id,partner_id,company_id from leads"))
      return {rowCount:1,rows:[{lead_id:"lead-1",partner_id:"partner-1",company_id:"company-1"}]};
    if(sql.startsWith("select consent_id from consent_records"))
      return {rowCount:0,rows:[]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.createDocumentUploadIntent({
    documentId:"doc-1",versionId:"version-1",storageKey:"quarantine/doc-1/version-1",
    filename:"estimate.pdf",contentType:"application/pdf",contentLength:1024,
    actorRole:"company",actorUserId:"company-user",companyId:"company-1",leadId:"lead-1",
    category:"company_estimate",audience:"company_and_admin",
    createdAt:"2026-12-12T10:00:00.000Z",uploadExpiresAt:"2026-12-12T11:00:00.000Z"
  });
  assert.deepEqual(result,{consentRevoked:true});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into documents(")),false);
  assert.ok(pool.calls.some(call=>call.sql.includes("purpose='client_processing' and status='active'")));
});

test("partner document upload intent is rejected after client processing consent is revoked", async () => {
  const pool=fakePool(sql=>{
    if(sql.startsWith("select lead_id,partner_id,company_id from leads"))
      return {rowCount:1,rows:[{lead_id:"lead-1",partner_id:"partner-1",company_id:null}]};
    if(sql.startsWith("select consent_id from consent_records"))
      return {rowCount:0,rows:[]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.createDocumentUploadIntent({
    documentId:"doc-2",versionId:"version-2",storageKey:"quarantine/doc-2/version-2",
    filename:"source.pdf",contentType:"application/pdf",contentLength:1024,
    actorRole:"partner",actorUserId:"partner-user",partnerId:"partner-1",leadId:"lead-1",
    category:"partner_source_material",audience:"assigned_parties_and_admin",
    createdAt:"2026-12-12T10:00:00.000Z",uploadExpiresAt:"2026-12-12T11:00:00.000Z"
  });
  assert.deepEqual(result,{consentRevoked:true});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("insert into documents(")),false);
});


test("document completion refuses to finalize a lead upload after consent revocation", async () => {
  const pool=fakePool(sql=>{
    if(sql.startsWith("select d.document_id,d.lead_id,d.company_id,d.category,v.document_version_id"))
      return {rowCount:1,rows:[{document_id:"doc-1",lead_id:"lead-1",company_id:"company-1",category:"company_estimate",
        document_version_id:"version-1",upload_status:"pending_upload",scan_status:"pending"}]};
    if(sql.startsWith("select purpose from consent_records"))return {rowCount:0,rows:[]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.completeDocumentUpload({documentId:"doc-1",versionId:"version-1",
    actorSubject:"company-user",sha256Hex:"a".repeat(64),scanStatus:"clean",
    detectedContentType:"application/pdf",completedAt:"2026-12-12T10:00:00.000Z"});
  assert.deepEqual(result,{consentRevoked:true});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("update document_versions")),false);
});

test("document publication is blocked if consent is revoked after review", async () => {
  const pool=fakePool(sql=>{
    if(sql.startsWith("select d.lead_id,d.company_id,d.category,v.upload_status"))
      return {rowCount:1,rows:[{lead_id:"lead-1",company_id:"company-1",category:"company_estimate",
        upload_status:"quarantined",scan_status:"clean",review_status:"approved",published_storage_key:null}]};
    if(sql.startsWith("select purpose from consent_records"))return {rowCount:0,rows:[]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.markDocumentVersionAvailable({documentId:"doc-1",versionId:"version-1",
    publishedStorageKey:"documents/doc-1/version-1",actorSubject:"system:publisher",publishedAt:"2026-12-12T10:00:00.000Z"});
  assert.deepEqual(result,{consentRevoked:true});
  assert.equal(pool.calls.some(call=>call.sql.startsWith("update document_versions set upload_status='available'")),false);
});

test("publication intent query excludes lead documents without active consent", async () => {
  const pool=fakePool(()=>({rowCount:0,rows:[]}));
  const repository=createPostgresRepository({pool,security});
  const result=await repository.getDocumentPublicationIntent({documentId:"doc-1",versionId:"version-1"});
  assert.deepEqual(result,{notFound:true});
  assert.ok(pool.calls[0].sql.includes("cp.purpose='client_processing' and cp.status='active'"));
  assert.ok(pool.calls[0].sql.includes("ct.purpose='company_transfer'"));
});


test("orphaned publication cleanup queue accepts only canonical private object keys",async()=>{
  const pool=fakePool(sql=>({rowCount:1,rows:[{object_key:"documents/doc-1/version-1",status:"pending"}]}));
  const repository=createPostgresRepository({pool,security});
  await assert.rejects(()=>repository.enqueueOrphanedPublishedObject({
    documentId:"../bad",versionId:"version-1",objectKey:"documents/../bad/version-1",actorSubject:"system"
  }),/DOCUMENT_ORPHAN_CLEANUP_INPUT_INVALID/);
  const queued=await repository.enqueueOrphanedPublishedObject({
    documentId:"11111111-1111-4111-8111-111111111111",
    versionId:"22222222-2222-4222-8222-222222222222",
    objectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
    actorSubject:"system:auto_upload"
  });
  assert.equal(queued.queued,true);
  const insert=pool.calls.find(call=>call.sql.startsWith("insert into document_storage_cleanup_queue"));
  assert.ok(insert.sql.includes("publication_denied_after_copy"));
  assert.ok(insert.sql.includes("on conflict(object_key)"));
});

test("orphaned publication cleanup completion records actor and terminal timestamp",async()=>{
  const pool=fakePool(sql=>{
    if(sql.startsWith("update document_storage_cleanup_queue"))
      return {rowCount:1,rows:[{document_id:"doc-1",document_version_id:"version-1"}]};
    return {rowCount:1,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.markOrphanedPublishedObjectCleaned({
    objectKey:"documents/doc-1/version-1",actorSubject:"system:cleanup",cleanedAt:"2026-12-12T10:00:00.000Z"
  });
  assert.deepEqual(result,{cleaned:true,alreadyCleaned:false});
  const update=pool.calls.find(call=>call.sql.startsWith("update document_storage_cleanup_queue"));
  assert.ok(update.sql.includes("deleted_by=$2"));
  assert.deepEqual(update.params,["documents/doc-1/version-1","system:cleanup","2026-12-12T10:00:00.000Z"]);
});


test("partner overview excludes leads whose client processing consent has been revoked",async()=>{
  const pool=fakePool(sql=>({rowCount:1,rows:[{status:"submitted",count:2}]}));
  const repository=createPostgresRepository({pool,security});
  const result=await repository.getPartnerOverview("partner-1");
  assert.equal(result.total,2);
  assert.ok(pool.calls[0].sql.includes("c.purpose='client_processing' and c.status='active'"));
});

test("partner lifecycle events require active client processing consent while payout history remains available",async()=>{
  const pool=fakePool(sql=>{
    if(sql.includes("from lead_status_events"))return {rowCount:0,rows:[]};
    if(sql.includes("from commission_payments"))return {rowCount:1,rows:[{
      payment_kind:"partner_first",amount:"1500",payment_date:"2026-12-10",recorded_at:"2026-12-10T10:00:00.000Z"
    }]};
    return {rowCount:0,rows:[]};
  });
  const repository=createPostgresRepository({pool,security});
  const result=await repository.listPartnerLeadEvents("partner-1","lead-1",{limit:20});
  assert.equal(result.length,1);
  assert.equal(result[0].eventType,"partner_payout");
  const lifecycle=pool.calls.find(call=>call.sql.includes("from lead_status_events"));
  const payout=pool.calls.find(call=>call.sql.includes("from commission_payments"));
  assert.ok(lifecycle.sql.includes("c.purpose='client_processing' and c.status='active'"));
  assert.equal(payout.sql.includes("client_processing"),false);
});


test("orphan cleanup selection rechecks that a queued private copy has not become the published object",async()=>{
  const pool=fakePool(()=>({rowCount:0,rows:[]}));
  const repository=createPostgresRepository({pool,security});
  assert.deepEqual(await repository.listPendingOrphanedPublishedObjects({limit:10}),[]);
  assert.equal(await repository.getPendingOrphanedPublishedObject({
    documentId:"11111111-1111-4111-8111-111111111111",
    versionId:"22222222-2222-4222-8222-222222222222",
    objectKey:"documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222"
  }),null);
  for(const call of pool.calls) {
    assert.ok(call.sql.includes("join document_versions v"));
    assert.ok(call.sql.includes("not (v.upload_status='available' and v.published_storage_key=q.object_key)"));
  }
});


test("consent OTP challenge creation serializes on the consent request and stores only keyed hashes", async () => {
  const calls=[];
  const client={query:async(sql,params=[])=>{
    const q=String(sql).trim();calls.push({q,params});
    if(q==="BEGIN"||q==="COMMIT"||q==="ROLLBACK")return {rowCount:0,rows:[]};
    if(q.startsWith("select request_id,purpose,lead_id,company_id,expires_at,consumed_at"))
      return {rowCount:1,rows:[{request_id:"request-1",purpose:"client_processing",lead_id:null,company_id:null,
        expires_at:"2026-12-12T12:00:00.000Z",consumed_at:null}]};
    if(q.startsWith("select count(*)::int as total"))return {rowCount:1,rows:[{total:1}]};
    return {rowCount:1,rows:[]};
  },release:()=>{}};
  const pool={connect:async()=>client,query:client.query};
  const repository=createPostgresRepository({pool,security:{...security,contactHash:value=>"email-hash:"+value}});
  const result=await repository.createConsentOtpChallenge({
    challengeId:"423e4567-e89b-42d3-a456-426614174000",requestId:"123e4567-e89b-42d3-a456-426614174000",
    purpose:"client_processing",emailHash:"a".repeat(64),codeHash:"b".repeat(64),
    createdAt:"2026-12-12T10:00:00.000Z",expiresAt:"2026-12-12T10:10:00.000Z"
  });
  assert.deepEqual(result,{created:true});
  assert.ok(calls.findIndex(x=>x.q==="BEGIN")<calls.findIndex(x=>x.q.startsWith("select request_id,purpose")));
  assert.ok(calls.findIndex(x=>x.q.startsWith("select request_id,purpose"))<calls.findIndex(x=>x.q.startsWith("update consent_email_otp_challenges")));
  assert.ok(calls.some(x=>x.q.startsWith("insert into consent_email_otp_challenges")));
  const insert=calls.find(x=>x.q.startsWith("insert into consent_email_otp_challenges"));
  assert.equal(insert.params[5],"a".repeat(64));
  assert.equal(insert.params[6],"b".repeat(64));
  assert.equal(JSON.stringify(insert.params).includes("012345"),false);
});

test("consent OTP challenge rejects mismatched purpose and request without writing", async () => {
  let inserts=0;
  const client={query:async(sql)=> {
    const q=String(sql).trim();
    if(q==="BEGIN"||q==="COMMIT"||q==="ROLLBACK")return {rowCount:0,rows:[]};
    if(q.startsWith("select request_id,purpose,lead_id,company_id,expires_at,consumed_at"))
      return {rowCount:1,rows:[{request_id:"request-1",purpose:"company_transfer",lead_id:"lead-1",company_id:"company-1",
        expires_at:"2026-12-12T12:00:00.000Z",consumed_at:null}]};
    if(q.startsWith("insert into consent_email_otp_challenges"))inserts++;
    return {rowCount:1,rows:[]};
  },release:()=>{}};
  const repository=createPostgresRepository({pool:{connect:async()=>client},security:{...security,contactHash:()=>"a".repeat(64)}});
  const result=await repository.createConsentOtpChallenge({
    challengeId:"423e4567-e89b-42d3-a456-426614174000",requestId:"123e4567-e89b-42d3-a456-426614174000",
    purpose:"client_processing",emailHash:"a".repeat(64),codeHash:"b".repeat(64),
    createdAt:"2026-12-12T10:00:00.000Z",expiresAt:"2026-12-12T10:10:00.000Z"
  });
  assert.deepEqual(result,{created:false});
  assert.equal(inserts,0);
});


test("consent OTP issuance enforces a shared hourly limit per keyed email across requests", async () => {
  let inserted=0, emailLimitChecked=false;
  const calls=[];
  const client={query:async(sql,params=[])=>{
    const q=String(sql).trim();calls.push({q,params});
    if(q==="BEGIN"||q==="COMMIT"||q==="ROLLBACK")return {rowCount:0,rows:[]};
    if(q.startsWith("select request_id,purpose,lead_id,company_id,expires_at,consumed_at"))
      return {rowCount:1,rows:[{request_id:"request-1",purpose:"client_processing",lead_id:null,company_id:null,
        expires_at:"2026-12-12T12:00:00.000Z",consumed_at:null}]};
    if(q.includes("where request_id=$1 and purpose=$2 and created_at"))
      return {rowCount:1,rows:[{total:0}]};
    if(q.includes("where email_hash=$1 and created_at")) {
      emailLimitChecked=true;
      assert.equal(params[0],"a".repeat(64));
      return {rowCount:1,rows:[{total:5}]};
    }
    if(q.startsWith("insert into consent_email_otp_challenges"))inserted++;
    return {rowCount:1,rows:[]};
  },release:()=>{}};
  const repository=createPostgresRepository({pool:{connect:async()=>client},security:{...security,contactHash:()=> "a".repeat(64)}});
  const result=await repository.createConsentOtpChallenge({
    challengeId:"423e4567-e89b-42d3-a456-426614174000",requestId:"123e4567-e89b-42d3-a456-426614174000",
    purpose:"client_processing",emailHash:"a".repeat(64),codeHash:"b".repeat(64),
    createdAt:"2026-12-12T10:00:00.000Z",expiresAt:"2026-12-12T10:10:00.000Z"
  });
  assert.equal(emailLimitChecked,true);
  const emailLockIndex=calls.findIndex(call=>call.q.includes("pg_advisory_xact_lock")&&call.params[0]==="consent-otp-email:"+"a".repeat(64));
  const emailCountIndex=calls.findIndex(call=>call.q.includes("where email_hash=$1 and created_at"));
  assert.ok(emailLockIndex>=0&&emailLockIndex<emailCountIndex,"email advisory lock must serialize cross-request rate checks");
  assert.deepEqual(result,{created:false,emailRateLimited:true});
  assert.equal(inserted,0);
});


test("partner application consent receipt nonce is consumed once under a transaction lock",async()=>{
 const templateSource="Согласие {{SUBJECT_NAME}} · {{SUBJECT_EMAIL}}.";
 const templateText=templateSource.replaceAll("{{SUBJECT_NAME}}","Test User").replaceAll("{{SUBJECT_EMAIL}}","partner@example.com");
 const templateSha=crypto.createHash("sha256").update(templateSource,"utf8").digest("hex");
 const receiptNonce="c".repeat(64);
 let used=false,applicationWrites=0,consentWrites=0;
 const pool=fakePool(async(sql,params)=>{
  if(sql.startsWith("select version,sha256_hex,text_content from partner_application_consent_text_versions"))
   return {rowCount:1,rows:[{version:"partner-v1",sha256_hex:templateSha,text_content:"Согласие {{SUBJECT_NAME}} · {{SUBJECT_EMAIL}}."}]};
  if(sql.startsWith("select 1 from partner_application_consent_records where receipt_nonce"))
   return {rowCount:used?1:0,rows:used?[{exists:1}]:[]};
  if(sql.startsWith("select user_id from users where login_hash"))return {rowCount:0,rows:[]};
  if(sql.startsWith("select application_id from partner_applications where email_hash"))return {rowCount:0,rows:[]};
  if(sql.startsWith("insert into partner_applications")){applicationWrites++;return {rowCount:1,rows:[{application_id:"11111111-1111-4111-8111-111111111111"}]};}
  if(sql.startsWith("insert into partner_application_consent_records")){consentWrites++;used=true;return {rowCount:1,rows:[]};}
  return {rowCount:0,rows:[]};
 });
 const repo=createPostgresRepository({pool,security});
 const record={
  applicationId:"11111111-1111-4111-8111-111111111111",
  name:"Test User",nameCipher:"enc:name",contactCipher:"enc:phone",contactHash:"d".repeat(64),
  email:"partner@example.com",emailCipher:"enc:email",emailHash:"e".repeat(64),
  city:"Москва",role:"designer",companyCipher:null,commentCipher:null,
  consentAt:"2026-12-12T10:00:00.000Z",consentVersion:"partner-v1",
  consentTemplateSha256:templateSha,consentTextSnapshot:templateText,
  consentTextSha256:crypto.createHash("sha256").update(templateText,"utf8").digest("hex"),
  consentTextSnapshotCipher:"enc:snapshot",consentCaptureMethod:"server_signed_receipt",
  consentReceiptNonce:receiptNonce,status:"pending_review",createdAt:"2026-12-12T10:00:00.000Z"
 };
 const first=await repo.insertApplication(record);
 assert.deepEqual(first,{applicationId:"11111111-1111-4111-8111-111111111111"});
 assert.equal(applicationWrites,1);
 assert.equal(consentWrites,1);
 const receiptLock=pool.calls.findIndex(call=>call.sql.includes("pg_advisory_xact_lock")&&call.params[0]==="partner-application-consent-receipt:"+receiptNonce);
 const receiptRead=pool.calls.findIndex(call=>call.sql.startsWith("select 1 from partner_application_consent_records where receipt_nonce"));
 assert.ok(receiptLock>=0&&receiptLock<receiptRead);
 const insert=pool.calls.find(call=>call.sql.startsWith("insert into partner_application_consent_records"));
 assert.match(insert.sql,/receipt_nonce/);
 assert.equal(insert.params[7],receiptNonce);
 const replay=await repo.insertApplication({...record,applicationId:"22222222-2222-4222-8222-222222222222"});
 assert.deepEqual(replay,{consentReceiptConsumed:true});
 assert.equal(applicationWrites,1,"a consumed receipt must not create another application");
});
