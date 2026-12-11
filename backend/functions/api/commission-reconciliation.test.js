import test from "node:test";
import assert from "node:assert/strict";
import { createPostgresRepository } from "./postgres-repository.js";
import { readFile } from "node:fs/promises";

function repositoryWithQueries(responses) {
  let index = 0;
  const pool = {
    connect: async () => ({ query: async () => ({ rows: [] }), release() {} }),
    query: async () => responses[index++] || { rows: [] }
  };
  const security = { encrypt: value => "enc:" + value, decrypt: value => String(value).replace(/^enc:/, "") };
  return createPostgresRepository({ pool, security });
}

test("admin commission reconciliation separates verified customer payments from commission payouts", async () => {
  const repo = repositoryWithQueries([
    { rows: [{
      lead_id:"lead-1",partner_id:"partner-1",partner_name_cipher:"enc:Partner",company_id:"company-1",company_name:"Company",
      city:"Екатеринбург",object_type:"Квартира",lead_status:"contract",estimate_amount:"1000000",total_pool_percent:"6",
      admin_percent:"4",partner_percent:"2",admin_amount:"40000",partner_amount:"20000",customer_advance_required:"0",
      customer_paid:"150000",contract_amount:"1000000",contract_signed_at:"2026-12-09T00:00:00.000Z",object_accepted_at:null
    }] },
    { rows: [{lead_id:"lead-1",payment_kind:"admin_single",amount:"40000",payment_date:"2026-12-09",reference_cipher:"enc:COMMISSION-REF",recorded_by:"admin",recorded_at:"2026-12-09T10:00:00.000Z"}] },
    { rows: [{payment_id:"pay-1",report_id:"report-1",lead_id:"lead-1",company_id:"company-1",amount:"150000",payment_date:"2026-12-09",reference_cipher:"enc:CUSTOMER-REF",created_by:"admin",created_at:"2026-12-09T09:00:00.000Z"}] }
  ]);
  const result = await repo.listAdminCommission();
  const item = result.items[0];
  assert.equal(item.customerPaid,150000);
  assert.equal(item.customerPayments.length,1);
  assert.equal(item.customerPayments[0].reference,"CUSTOMER-REF");
  assert.equal(item.payments.length,1);
  assert.equal(item.payments[0].reference,"COMMISSION-REF");
  assert.notEqual(item.customerPayments[0].paymentId,item.payments[0].paymentId);
});

test("company report history shows only verified payments attached to that report", async () => {
  const repo = repositoryWithQueries([
    { rows: [{report_id:"report-1",lead_id:"lead-1",contacted_at:null,estimate_amount:"1000000",contract_amount:"1000000",
      payment_amount:"200000",payment_date:"2026-12-09",note_cipher:null,review_status:"confirmed",reviewed_at:null,
      review_note_cipher:null,created_at:"2026-12-09T10:00:00.000Z",city:"Екатеринбург",object_type:"Квартира"}] },
    { rows: [{total:1}] },
    { rows: [{payment_id:"verified-1",report_id:"report-1",amount:"120000",payment_date:"2026-12-09",reference_cipher:"enc:PAY-REF",created_by:"admin",created_at:"2026-12-09T11:00:00.000Z"}] }
  ]);
  const result = await repo.listCompanyDealReports("company-1",{limit:25,offset:0});
  const report = result.items[0];
  assert.equal(report.paymentAmount,200000);
  assert.equal(report.verifiedPaymentAmount,120000);
  assert.equal(report.verifiedPaymentCount,1);
  assert.equal(report.verifiedPayments[0].amount,120000);
  assert.equal(report.verifiedPayments[0].paymentDate,"2026-12-09");
  assert.equal(Object.hasOwn(report.verifiedPayments[0],"reference"),false);
  assert.equal(Object.hasOwn(report.verifiedPayments[0],"recordedBy"),false);
  assert.equal(Object.hasOwn(report.verifiedPayments[0],"recordedAt"),false);
});

test("admin report review shows verified payments for each report, not reported claims", async () => {
  const repo = repositoryWithQueries([
    { rows: [{report_id:"report-2",lead_id:"lead-2",company_id:"company-2",partner_id:"partner-2",contacted_at:null,
      estimate_amount:"900000",contract_amount:"900000",payment_amount:"300000",payment_date:"2026-12-09",
      note_cipher:null,review_status:"confirmed",reviewed_by:"admin",reviewed_at:"2026-12-09T12:00:00.000Z",
      review_note_cipher:null,created_at:"2026-12-09T10:00:00.000Z",company_name_cipher:"enc:Builder",
      city:"Екатеринбург",object_type:"Квартира"}] },
    { rows: [{total:1}] },
    { rows: [{payment_id:"verified-2",report_id:"report-2",amount:"250000",payment_date:"2026-12-09",
      reference_cipher:"enc:ADMIN-VERIFY-REF",created_by:"admin",created_at:"2026-12-09T12:30:00.000Z"}] }
  ]);
  const result = await repo.listAdminCompanyDealReports({limit:25,offset:0});
  const report = result.items[0];
  assert.equal(report.paymentAmount,300000);
  assert.equal(report.verifiedPaymentAmount,250000);
  assert.equal(report.verifiedPaymentCount,1);
  assert.equal(report.verifiedPayments[0].reference,"ADMIN-VERIFY-REF");
});


test("commission eligibility and accrual honor the configured customer advance threshold", async () => {
  const repositorySource = await (await import("node:fs/promises")).readFile(new URL("./postgres-repository.js", import.meta.url), "utf8");
  assert.match(repositorySource, /toKopeks\(customerPaid\)>0&&toKopeks\(customerPaid\)>=toKopeks\(terms\.customer_advance_required\|\|0\)/);
  assert.match(repositorySource, /const advanceReady=milestoneReached\(t\.contract_signed_at\)&&toKopeks\(customerPaid\)>0&&toKopeks\(customerPaid\)>=toKopeks\(t\.customer_advance_required\|\|0\)/);
});


test("verified customer receipts cannot exceed the approved contract across multiple reports", async () => {
  const calls = [];
  const pool = {
    connect: async () => ({
      query: async (sql, params = []) => {
        sql = String(sql).trim(); calls.push({sql,params});
        if (/^(BEGIN|COMMIT|ROLLBACK)$/.test(sql)) return {rows:[],rowCount:0};
        if (sql.startsWith("select report_id,lead_id,company_id,partner_id,payment_amount,contract_amount,review_status"))
          return {rows:[{report_id:"report-1",lead_id:"lead-1",company_id:"company-1",partner_id:"partner-1",payment_amount:"500",contract_amount:"1000",review_status:"confirmed"}],rowCount:1};
        if (sql.startsWith("select 1 from verified_payments where company_id")) return {rows:[],rowCount:0};
        if (sql.startsWith("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where report_id"))
          return {rows:[{total:"0"}],rowCount:1};
        if (sql.startsWith("select status,contract_amount,paid_amount from leads"))
          return {rows:[{status:"in_progress",contract_amount:"1000",paid_amount:"900"}],rowCount:1};
        if (sql.startsWith("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where lead_id"))
          return {rows:[{total:"900"}],rowCount:1};
        return {rows:[],rowCount:0};
      },
      release() {}
    }),
    query: async () => ({rows:[],rowCount:0})
  };
  const security = {encrypt:value=>"enc:"+value,decrypt:value=>String(value).replace(/^enc:/,"")};
  const repo = createPostgresRepository({pool,security});
  const result = await repo.registerVerifiedPayment({reportId:"report-1",amount:200,paymentDate:"2026-12-09",
    referenceCipher:"enc:receipt",referenceHash:"hash",actorSubject:"admin",createdAt:"2026-12-09T12:00:00.000Z"});
  assert.deepEqual(result,{conflict:true,reason:"VERIFIED_AMOUNT_EXCEEDS_APPROVED_CONTRACT"});
  assert.equal(calls.some(call=>call.sql.startsWith("insert into verified_payments")),false);
});

test("partner commission projection is tenant-scoped and excludes platform and bank internals", async () => {
  const calls=[];
  const pool={
    connect:async()=>({query:async()=>({rows:[]}),release(){}}),
    query:async(sql,params=[])=>{
      calls.push({sql:String(sql),params});
      if(String(sql).includes("from deal_commission_terms")) return {rows:[{
        lead_id:"lead-own",estimate_amount:"100000",partner_percent:"2",partner_amount:"2000",
        customer_advance_required:"8000",contract_signed_at:"2026-12-09T00:00:00.000Z",
        object_accepted_at:"2026-12-10T00:00:00.000Z",city:"Москва",object_type:"Квартира",
        contract_amount:"100000",lead_status:"paid",customer_paid:"100000",
        total_pool_percent:"7",admin_amount:"5000",admin_percent:"5",platform_percent:"5"
      }]};
      return {rows:[{lead_id:"lead-own",payment_kind:"partner_first",amount:"1000",
        payment_date:"2026-12-09",reference_cipher:"enc:PRIVATE",recorded_by:"admin",recorded_at:"2026-12-09"}]};
    }
  };
  const security={encrypt:value=>"enc:"+value,decrypt:value=>String(value).replace(/^enc:/,"")};
  const repo=createPostgresRepository({pool,security});
  const result=await repo.getPartnerCommission("partner-own");
  assert.equal(calls.length,2);
  assert.match(calls[0].sql,/where t\.partner_id=\$1/);
  assert.match(calls[1].sql,/where partner_id=\$1/);
  assert.deepEqual(calls.map(call=>call.params[0]),["partner-own","partner-own"]);
  assert.equal(result.length,1);
  assert.equal(result[0].partnerCommission,2000);
  assert.equal(result[0].paidAmount,1000);
  assert.equal(result[0].installments[0].status,"paid");
  assert.equal(result[0].installments[1].status,"payable");
  for(const key of ["totalPoolPercent","adminPercent","adminAmount","platformPercent","reference","recordedBy","recordedAt"])
    assert.equal(Object.hasOwn(result[0],key),false);
  assert.equal(Object.hasOwn(result[0].installments[0],"reference"),false);
});


test("administrator ledger does not accrue or expose second partner tranche before first payout", async () => {
  const pool={
    connect:async()=>({query:async()=>({rows:[]}),release(){}}),
    query:async(sql)=>{
      if(String(sql).includes("from deal_commission_terms t join leads l")) return {rows:[{
        lead_id:"lead-sequence",partner_id:"partner-sequence",partner_name_cipher:"enc:Partner",
        company_id:"company-sequence",company_name_cipher:"enc:Company",city:"Москва",object_type:"Квартира",
        lead_status:"paid",contract_amount:"100000",estimate_amount:"100000",total_pool_percent:"6",
        platform_percent:"4",partner_percent:"2",admin_amount:"4000",partner_amount:"2000",
        customer_advance_required:"8000",customer_paid:"100000",reported_customer_payment:"100000",
        customer_report_count:1,pending_reported_total:"0",pending_report_count:0,
        confirmed_reported_total:"100000",confirmed_report_count:1,
        disputed_reported_total:"0",disputed_report_count:0,
        contract_signed_at:"2026-12-09T12:00:00.000Z",
        object_accepted_at:"2026-12-10T12:00:00.000Z"
      }]};
      if(String(sql).startsWith("select lead_id,payment_kind")) return {rows:[]};
      if(String(sql).startsWith("select payment_id,report_id")) return {rows:[{
        payment_id:"customer-sequence",report_id:"report-sequence",lead_id:"lead-sequence",
        company_id:"company-sequence",amount:"100000",payment_date:"2026-12-10",
        reference_cipher:"enc:customer-ref",created_by:"admin",created_at:"2026-12-10T12:00:00.000Z"
      }]};
      return {rows:[]};
    }
  };
  const security={encrypt:value=>"enc:"+value,decrypt:value=>String(value).replace(/^enc:/,"")};
  const repo=createPostgresRepository({pool,security,clock:()=>new Date("2026-12-11T09:00:00.000Z")});
  const item=(await repo.listAdminCommission()).items[0];
  assert.deepEqual(item.accruedAmounts,{admin:4000,partner:1000});
  assert.equal(item.eligibility.partner_second,false);
  assert.deepEqual(item.remainingPayableAmounts,{admin:4000,partner:1000});
  assert.deepEqual(item.notYetAccruedAmounts,{admin:0,partner:1000});
});

test("administrator commission ledger reconciles accrued, paid, remaining and unverified customer amounts", async () => {
  const calls=[];
  const pool={
    connect:async()=>({query:async()=>({rows:[]}),release(){}}),
    query:async(sql,params=[])=>{
      calls.push({sql:String(sql),params});
      if(String(sql).includes("from deal_commission_terms t join leads l")) return {rows:[{
        lead_id:"lead-ledger",partner_id:"partner-ledger",partner_name_cipher:"enc:Partner",
        company_id:"company-ledger",company_name_cipher:"enc:Company",city:"Москва",object_type:"Квартира",
        lead_status:"paid",contract_amount:"100000",estimate_amount:"100000",total_pool_percent:"6",
        platform_percent:"4",partner_percent:"2",admin_amount:"4000",partner_amount:"2000",
        customer_advance_required:"8000",customer_paid:"50000",reported_customer_payment:"60000",
        customer_report_count:3,pending_reported_total:"20000",pending_report_count:1,
        confirmed_reported_total:"40000",confirmed_report_count:1,
        disputed_reported_total:"0",disputed_report_count:1,
        contract_signed_at:"2026-12-09T12:00:00.000Z",
        object_accepted_at:"2026-12-11T12:00:00.000Z"
      }]};
      if(String(sql).startsWith("select lead_id,payment_kind")) return {rows:[
        {lead_id:"lead-ledger",payment_kind:"admin_single",amount:"4500",payment_date:"2026-12-10",reference_cipher:"enc:admin-ref",recorded_by:"admin",recorded_at:"2026-12-10T12:00:00.000Z"},
        {lead_id:"lead-ledger",payment_kind:"partner_first",amount:"1100",payment_date:"2026-12-10",reference_cipher:"enc:partner-ref",recorded_by:"admin",recorded_at:"2026-12-10T12:00:00.000Z"}
      ]};
      if(String(sql).startsWith("select payment_id,report_id")) return {rows:[
        {payment_id:"customer-payment",report_id:"report-ledger",lead_id:"lead-ledger",company_id:"company-ledger",
          amount:"50000",payment_date:"2026-12-10",reference_cipher:"enc:customer-ref",created_by:"admin",created_at:"2026-12-10T12:00:00.000Z"}
      ]};
      return {rows:[]};
    }
  };
  const security={encrypt:value=>"enc:"+value,decrypt:value=>String(value).replace(/^enc:/,"")};
  const repo=createPostgresRepository({pool,security,clock:()=>new Date("2026-12-10T09:00:00.000Z")});
  const result=await repo.listAdminCommission();
  assert.equal(result.items.length,1);
  const item=result.items[0];
  assert.deepEqual(item.accruedAmounts,{admin:4000,partner:1000});
  assert.deepEqual(item.paidAmounts,{admin:4500,partner:1100});
  assert.deepEqual(item.remainingPayableAmounts,{admin:0,partner:0});
  assert.deepEqual(item.notYetAccruedAmounts,{admin:0,partner:1000});
  assert.equal(item.reportedCustomerPaymentAmount,60000);
  assert.equal(item.customerPaid,50000);
  assert.equal(item.unverifiedReportedCustomerPaymentAmount,20000);
  assert.equal(item.customerVerifiedAboveConfirmedReportsAmount,10000);
  assert.equal(item.reportedByStatus.pendingReview.amount+item.reportedByStatus.confirmed.amount+item.reportedByStatus.disputed.amount,item.reportedCustomerPaymentAmount);
  assert.equal(item.reportedByStatus.pendingReview.count+item.reportedByStatus.confirmed.count+item.reportedByStatus.disputed.count,item.customerReportCount);
  assert.equal(item.confirmedReportedNotVerifiedAmount,0);
  assert.equal(item.customerReportCount,3);
  assert.deepEqual(item.reportedByStatus,{
    pendingReview:{amount:20000,count:1},
    confirmed:{amount:40000,count:1},
    disputed:{amount:0,count:1}
  });
  assert.equal(item.reconciliation.customerVerifiedAboveReported,false);
  assert.equal(item.reconciliation.customerVerifiedAboveConfirmedReports,true);
  assert.equal(item.reconciliation.adminPayoutAboveAccrued,true);
  assert.match(calls[0].sql,/review_status='pending_review'/);
  assert.match(calls[0].sql,/review_status='confirmed'/);
  assert.match(calls[0].sql,/review_status='disputed'/);
  assert.equal(item.reconciliation.adminPayoutAboveTerms,true);
  assert.equal(item.reconciliation.partnerPayoutAboveAccrued,true);
  assert.equal(item.reconciliation.customerVerifiedAboveReported,false);
  assert.equal(item.reconciliation.hasDiscrepancy,true);
  assert.equal(calls.length,3);
});


test("partner commission refresh reconciles notifications when future milestones become effective", async () => {
  const calls=[];
  const pool={
    connect:async()=>({query:async()=>({rows:[]}),release(){}}),
    query:async(sql,params=[])=>{calls.push({sql:String(sql),params});return {rows:[{notification_id:'notification-1'}],rowCount:1};}
  };
  const security={encrypt:value=>'enc:'+value,decrypt:value=>String(value).replace(/^enc:/,'')};
  const repo=createPostgresRepository({pool,security,clock:()=>new Date('2026-12-12T08:00:00.000Z')});
  const result=await repo.reconcilePartnerCommissionNotifications('partner-1','2026-12-12T08:00:00.000Z');
  assert.deepEqual(result,{created:1});
  assert.equal(calls.length,1);
  assert.ok(calls[0].sql.includes("contract_signed_at at time zone 'Europe/Moscow'"));
  assert.ok(calls[0].sql.includes("object_accepted_at at time zone 'Europe/Moscow'"));
  assert.ok(calls[0].sql.toLowerCase().includes("on conflict (dedupe_key) do nothing"));
  assert.deepEqual(calls[0].params,['partner-1','2026-12-12T08:00:00.000Z']);
});

 
test("company closeout only announces second partner tranche after Moscow acceptance date", async () => {
  const repositorySource = await (await import("node:fs/promises")).readFile(new URL("./postgres-repository.js", import.meta.url), "utf8");
  assert.match(repositorySource, /if\(terms\.rowCount&&milestoneReached\(terms\.rows\[0\]\.object_accepted_at\)\)/);
  assert.doesNotMatch(repositorySource, /if\(terms\.rowCount&&terms\.rows\[0\]\.object_accepted_at\)/);
});


test("financial projections aggregate payment amounts in integer kopeks", async () => {
  const reportRepo=repositoryWithQueries([
    {rows:[{report_id:"report-cents",lead_id:"lead-cents",contacted_at:null,estimate_amount:"100.00",
      contract_amount:"100.00",payment_amount:"1.00",payment_date:"2026-12-10",note_cipher:null,
      review_status:"confirmed",reviewed_at:null,review_note_cipher:null,created_at:"2026-12-10T10:00:00.000Z",
      city:"Москва",object_type:"Квартира"}]},
    {rows:[{total:1}]},
    {rows:[
      {payment_id:"receipt-a",report_id:"report-cents",amount:"0.10",payment_date:"2026-12-10"},
      {payment_id:"receipt-b",report_id:"report-cents",amount:"0.20",payment_date:"2026-12-10"}
    ]}
  ]);
  const companyReport=(await reportRepo.listCompanyDealReports("company-cents",{limit:25,offset:0})).items[0];
  assert.equal(companyReport.verifiedPaymentAmount,0.30);

  const partnerRepo=repositoryWithQueries([
    {rows:[{lead_id:"lead-cents",estimate_amount:"100.00",partner_amount:"1.00",
      customer_advance_required:"8.00",contract_signed_at:null,object_accepted_at:null,
      city:"Москва",object_type:"Квартира",contract_amount:"100.00",lead_status:"contract",customer_paid:"0"}]},
    {rows:[
      {lead_id:"lead-cents",payment_kind:"partner_first",amount:"0.10",payment_date:"2026-12-10"},
      {lead_id:"lead-cents",payment_kind:"partner_second",amount:"0.20",payment_date:"2026-12-10"}
    ]}
  ]);
  const partner=(await partnerRepo.getPartnerCommission("partner-cents"))[0];
  assert.equal(partner.paidAmount,0.30);
  assert.equal(partner.remainingAmount,0.70);

  const adminRepo=repositoryWithQueries([
    {rows:[{lead_id:"lead-cents",partner_id:"partner-cents",partner_name_cipher:"enc:Partner",
      company_id:"company-cents",company_name_cipher:"enc:Company",city:"Москва",object_type:"Квартира",
      lead_status:"contract",contract_amount:"100.00",estimate_amount:"100.00",total_pool_percent:"6",
      platform_percent:"4",partner_percent:"2",admin_amount:"4.00",partner_amount:"2.00",
      customer_advance_required:"0.08",customer_paid:"0.30",reported_customer_payment:"0.30",
      customer_report_count:2,pending_reported_total:"0.01",pending_report_count:1,
      confirmed_reported_total:"0.29",confirmed_report_count:1,disputed_reported_total:"0",disputed_report_count:0,
      contract_signed_at:"2026-12-10T10:00:00.000Z",object_accepted_at:null}]},
    {rows:[
      {lead_id:"lead-cents",payment_kind:"admin_single",amount:"0.10",payment_date:"2026-12-10"},
      {lead_id:"lead-cents",payment_kind:"admin_single",amount:"0.20",payment_date:"2026-12-10"}
    ]},
    {rows:[]}
  ]);
  const admin=(await adminRepo.listAdminCommission()).items[0];
  assert.equal(admin.paidAmounts.admin,0.30);
  assert.equal(admin.customerVerifiedAboveConfirmedReportsAmount,0.01);
  assert.equal(admin.unverifiedReportedCustomerPaymentAmount,0.01);
  assert.equal(admin.reconciliation.customerVerifiedAboveConfirmedReports,true);
});

test("odd-kopek partner commission is split without losing or creating a kopek", async () => {
  const repo = repositoryWithQueries([
    { rows: [{
      lead_id:"lead-odd-cents",estimate_amount:"5.00",partner_amount:"0.05",
      customer_advance_required:"0.40",contract_signed_at:"2026-12-10T12:00:00.000Z",
      object_accepted_at:null,city:"Москва",object_type:"Квартира",contract_amount:"5.00",
      lead_status:"contract",customer_paid:"0.40"
    }] },
    { rows: [] }
  ]);
  const [commission] = await repo.getPartnerCommission("partner-odd-cents");
  assert.equal(commission.partnerCommission,0.05);
  assert.deepEqual(commission.installments.map(item=>item.amount),[0.03,0.02]);
  assert.equal(Math.round(commission.installments.reduce((sum,item)=>sum+Math.round(item.amount*100),0)),5);
  assert.equal(commission.remainingAmount,0.05);
});

test("recorded odd-kopek partner installments reconcile to the exact commission", async () => {
  const repo = repositoryWithQueries([
    { rows: [{
      lead_id:"lead-odd-paid",estimate_amount:"5.00",partner_amount:"0.05",
      customer_advance_required:"0.40",contract_signed_at:"2026-12-10T12:00:00.000Z",
      object_accepted_at:null,city:"Москва",object_type:"Квартира",contract_amount:"5.00",
      lead_status:"contract",customer_paid:"0.40"
    }] },
    { rows: [
      {lead_id:"lead-odd-paid",payment_kind:"partner_first",amount:"0.03",payment_date:"2026-12-10"},
      {lead_id:"lead-odd-paid",payment_kind:"partner_second",amount:"0.02",payment_date:"2026-12-10"}
    ] }
  ]);
  const [commission] = await repo.getPartnerCommission("partner-odd-paid");
  assert.equal(commission.paidAmount,0.05);
  assert.equal(commission.remainingAmount,0);
  assert.deepEqual(commission.installments.map(item=>item.status),["paid","paid"]);
});

test("partner and admin portals describe odd-kopeck commissions as exact complementary tranches", async () => {
  const page = await readFile(new URL("../../../partner.html", import.meta.url), "utf8");
  const admin = await readFile(new URL("../../../admin.html", import.meta.url), "utf8");
  assert.match(page, /i\\.kind==="partner_first"\\?"Первый транш":"Второй транш"/);
  assert.match(page, /первый транш округляется до копейки, а второй получает остаток/);
  assert.doesNotMatch(page, /равных частей \\(50% \\+ 50%\\)/);
  assert.doesNotMatch(admin, /1-й транш \\(50%\\)|2-й транш \\(50%\\)/);
});
