import test from "node:test";
import assert from "node:assert/strict";
import { createPostgresRepository } from "./postgres-repository.js";
import { readFile } from "node:fs/promises";

function makeRepository(queryHandler) {
  const calls=[];
  const run=async(sql,params=[])=>{calls.push({sql:String(sql),params});return queryHandler(String(sql),params,calls)};
  const pool={
    connect:async()=>({query:run,release(){}}),
    query:run
  };
  const security={encrypt:value=>"enc:"+value,decrypt:value=>value==null?null:String(value).replace(/^enc:/,"")};
  return {repo:createPostgresRepository({pool,security}),calls};
}

test("partner commission projection reads platform distributions and exposes only partner entitlement",async()=>{
 const {repo,calls}=makeRepository((sql,params)=>{
  if(sql.includes("to_regclass('public.company_commission_receipts')"))
   return {rows:[{receipts:"company_commission_receipts",distributions:"partner_commission_distributions",balance:"company_commission_balance_by_lead",advance_gate_removed:true,approved_pool_policy_ready:true,receipt_insert_guard_ready:true,distribution_insert_guard_ready:true,receipt_immutable_guard_ready:true,distribution_immutable_guard_ready:true,receipt_truncate_guard_ready:true,distribution_truncate_guard_ready:true,terms_lock_guard_ready:true}]};
  if(sql.includes("from deal_commission_terms t join leads l"))
   return {rows:[{lead_id:"lead-1",estimate_amount:"100000",partner_amount:"2000",city:"Москва",object_type:"Квартира",legacy_history:false,platform_received:true}]};
  if(sql.includes("from commission_payments"))
   return {rows:[]};
  if(sql.includes("from partner_commission_distributions"))
   return {rows:[{lead_id:"lead-1",amount:"750",last_payment_date:"2026-12-11"}]};
  throw new Error("Unexpected query: "+sql);
 });
 const [item]=await repo.getPartnerCommission("partner-1");
 assert.equal(item.partnerCommission,2000);
 assert.equal(item.paidAmount,750);
 assert.equal(item.remainingAmount,1250);
 assert.equal(item.settlementAvailable,true);
 assert.equal(item.payoutStatus,"partially_paid");
 assert.equal(item.platformReceived,true);
 assert.equal(item.lastPaymentDate,"2026-12-11");
 for(const key of ["totalPoolPercent","platformPercent","adminPercent","adminAmount","platformRetainedFromReceived","reference","recordedBy"])
  assert.equal(Object.hasOwn(item,key),false);
 assert.deepEqual(calls.map(x=>x.params[0]),[undefined,"partner-1","partner-1","partner-1"]);
});

test("partner projection falls back to historical payout rows without activating old customer payment gates",async()=>{
 const {repo}=makeRepository((sql)=>{
  if(sql.includes("to_regclass('public.company_commission_receipts')"))
   return {rows:[{receipts:null,distributions:null,balance:null,advance_gate_removed:false}]};
  if(sql.includes("from deal_commission_terms t join leads l"))
   return {rows:[{lead_id:"legacy-lead",estimate_amount:"100000",partner_amount:"2000",city:"Москва",object_type:"Квартира",legacy_history:true}]};
  if(sql.includes("from commission_payments"))
   return {rows:[{lead_id:"legacy-lead",amount:"1000",last_payment_date:"2026-12-10"}]};
  throw new Error("Unexpected query: "+sql);
 });
 const [item]=await repo.getPartnerCommission("partner-1");
 assert.equal(item.legacyHistory,true);
 assert.equal(item.paidAmount,1000);
 assert.equal(item.remainingAmount,1000);
 assert.equal(item.payoutStatus,"historical");
 assert.equal(item.settlementAvailable,false);
});

test("admin settlement projection reads due, received and distributed commission balances",async()=>{
 const {repo}=makeRepository(sql=>{
  if(sql.includes("to_regclass('public.company_commission_receipts')"))
   return {rows:[{receipts:"company_commission_receipts",distributions:"partner_commission_distributions",balance:"company_commission_balance_by_lead",advance_gate_removed:true,approved_pool_policy_ready:true,receipt_insert_guard_ready:true,distribution_insert_guard_ready:true,receipt_immutable_guard_ready:true,distribution_immutable_guard_ready:true,receipt_truncate_guard_ready:true,distribution_truncate_guard_ready:true,terms_lock_guard_ready:true}]};
  if(sql.includes("from company_commission_balance_by_lead"))
   return {rows:[{lead_id:"lead-1",company_id:"company-1",partner_id:"partner-1",estimate_amount:"100000",
    total_pool_percent:"6",partner_amount:"2000",pool_due:"6000",pool_received:"6000",pool_outstanding:"0",
    partner_distributed:"750",partner_remaining:"1250",platform_retained_from_received:"5250",
    legacy_history:false,city:"Москва",object_type:"Квартира",lead_status:"contract",
    partner_name_cipher:"enc:Партнёр",company_name_cipher:"enc:Компания"}]};
  throw new Error("Unexpected query: "+sql);
 });
 const result=await repo.listAdminCommissionSettlements();
 assert.equal(result.available,true);
 const [item]=result.settlements;
 assert.equal(item.poolDue,6000);
 assert.equal(item.poolReceived,6000);
 assert.equal(item.poolOutstanding,0);
 assert.equal(item.partnerEntitlement,2000);
 assert.equal(item.partnerDistributed,750);
 assert.equal(item.partnerRemaining,1250);
 assert.equal(item.platformRetainedFromReceived,5250);
 assert.equal(item.partnerName,"Партнёр");
 assert.equal(item.companyName,"Компания");
});

test("company report projections contain contract base and omit customer payment reconciliation",async()=>{
 const {repo}=makeRepository((sql)=>{
  if(sql.includes("from company_deal_reports r join leads l"))
   return {rows:[{report_id:"report-1",lead_id:"lead-1",contacted_at:null,estimate_amount:"100000",
    contract_amount:"100000",payment_amount:"80000",payment_date:"2026-12-10",note_cipher:"enc:Договор подписан",
    review_status:"confirmed",reviewed_at:null,review_note_cipher:null,created_at:"2026-12-10T10:00:00Z",
    city:"Москва",object_type:"Квартира"}]};
  if(sql.includes("select count(*)::int as total from company_deal_reports"))
   return {rows:[{total:1}]};
  throw new Error("Unexpected query: "+sql);
 });
 const result=await repo.listCompanyDealReports("company-1",{limit:25,offset:0});
 const [report]=result.items;
 assert.equal(report.estimateAmount,100000);
 assert.equal(report.contractAmount,100000);
 assert.equal(report.note,"Договор подписан");
 for(const key of ["paymentAmount","paymentDate","verifiedPaymentAmount","verifiedPaymentCount","verifiedPayments"])
  assert.equal(Object.hasOwn(report,key),false);
});

test("admin company report projection omits customer payments and verification details",async()=>{
 const {repo}=makeRepository(sql=>{
  if(sql.includes("from company_deal_reports r join companies"))
   return {rows:[{report_id:"report-1",lead_id:"lead-1",company_id:"company-1",partner_id:"partner-1",
    contacted_at:null,estimate_amount:"100000",contract_amount:"100000",payment_amount:"80000",payment_date:"2026-12-10",
    note_cipher:"enc:Работы начаты",review_status:"pending_review",reviewed_by:null,reviewed_at:null,
    review_note_cipher:null,created_at:"2026-12-10T10:00:00Z",company_name_cipher:"enc:Компания",city:"Москва",object_type:"Квартира"}]};
  if(sql.includes("select count(*)::int as total from company_deal_reports"))
   return {rows:[{total:1}]};
  throw new Error("Unexpected query: "+sql);
 });
 const result=await repo.listAdminCompanyDealReports({limit:25,offset:0});
 const [report]=result.items;
 assert.equal(report.contractAmount,100000);
 assert.equal(report.companyName,"Компания");
 for(const key of ["paymentAmount","paymentDate","verifiedPaymentAmount","verifiedPaymentCount","verifiedPayments"])
  assert.equal(Object.hasOwn(report,key),false);
});

test("company work closeout is gated only by explicit completion, not customer payments",async()=>{
 const source=await readFile(new URL("./postgres-repository.js",import.meta.url),"utf8");
 const start=source.indexOf("async function updateCompanyLead");
 const end=source.indexOf("async function ",start+20);
 const fn=source.slice(start,end);
 assert.match(fn,/status === "paid" && workCompleted !== true/);
 assert.doesNotMatch(fn,/paid_amount|verified_payments|customer_paid|finalPaymentReceived/);
});

test("legacy customer receipt and tranche paths are not used by current partner or company projections",async()=>{
 const source=await readFile(new URL("./postgres-repository.js",import.meta.url),"utf8");
 const partnerStart=source.indexOf("async function getPartnerCommission");
 const partnerEnd=source.indexOf("async function ",partnerStart+20);
 const partnerFn=source.slice(partnerStart,partnerEnd);
 assert.doesNotMatch(partnerFn,/verified_payments|customer_advance_required|advanceReady|milestoneReached/);
 const companyStart=source.indexOf("async function listCompanyDealReports");
 const companyEnd=source.indexOf("async function ",companyStart+20);
 const companyFn=source.slice(companyStart,companyEnd);
 assert.doesNotMatch(companyFn,/verified_payments|payment_amount|payment_date/);
});
