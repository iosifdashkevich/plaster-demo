import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createHandler } from "./handler.js";

const origin="https://iosifdashkevich.github.io";
const event=(method,path,body={})=>({httpMethod:method,path,headers:{origin},body:JSON.stringify(body)});
const base={ready:true,insertApplication:async()=>({}),insertLead:async()=>({})};
const security={encrypt:value=>"enc:"+value,contactHash:value=>"phonehash:"+value,hashOpaque:value=>"hmac:"+value};
const createEnabledHandler=options=>createHandler({personalDataIntakeEnabled:true,...options});

test("all consent intake routes remain fail-closed when personal-data readiness is disabled",async()=>{
 const repository={...base,createConsentRequest:async()=>{throw new Error("must not create")}};
 const handler=createHandler({repository,security,personalDataIntakeEnabled:false,
  auth:{requirePartner:async()=>({partnerId:"partner-1",userId:"partner-user",status:"active"}),
   requireAdmin:async()=>({userId:"admin-user"})}});
 const partner=await handler(event("POST","/partner/consent-requests",{}));
 assert.equal(partner.statusCode,503);
 assert.equal(JSON.parse(partner.body).error,"PERSONAL_DATA_INTAKE_DISABLED");
 const confirm=await handler(event("POST","/consent/confirm",{token:"C".repeat(43),consent:true}));
 assert.equal(confirm.statusCode,503);
 assert.equal(JSON.parse(confirm.body).error,"PERSONAL_DATA_INTAKE_DISABLED");
 const admin=await handler(event("POST","/admin/leads/123e4567-e89b-42d3-a456-426614174000/company-consent-request",{
  companyId:"223e4567-e89b-42d3-a456-426614174000",companyPrivacyPolicyUrl:"https://company.example/privacy"
 }));
 assert.equal(admin.statusCode,503);
 assert.equal(JSON.parse(admin.body).error,"PERSONAL_DATA_INTAKE_DISABLED");
});

test("partner creates a one-time client consent link without disclosing client data to API",async()=>{
 let saved;
 const repository={...base,createConsentRequest:async record=>(saved=record,{requestId:record.requestId,purpose:record.purpose,version:"client-processing-v1",expiresAt:record.expiresAt})};
 const handler=createEnabledHandler({repository,security,auth:{requirePartner:async()=>({partnerId:"partner-1",userId:"partner-user",status:"active"})}});
 const res=await handler(event("POST","/partner/consent-requests",{}));
 assert.equal(res.statusCode,201);
 const payload=JSON.parse(res.body);
 assert.match(payload.consentUrl,/^https:\/\/obektika\.ru\/consent\.html#t=[A-Za-z0-9_-]{43}$/);
 assert.equal(saved.purpose,"client_processing");
 assert.equal(saved.partnerId,"partner-1");
 assert.match(saved.tokenHash,/^hmac:/);
});

test("consent link preview does not consume the one-time token",async()=>{
 let confirmed=false,receivedHash;
 const repository={...base,
  getConsentRequest:async hash=>(receivedHash=hash,{purpose:"client_processing",version:"client-processing-v1",templateSha256:"a".repeat(64),textTemplate:"Я, {{SUBJECT_NAME}}, согласен.",expiresAt:"2026-12-13T00:00:00.000Z"}),
  confirmConsentRequest:async()=>{confirmed=true}};
 const handler=createEnabledHandler({repository,security});
 const res=await handler(event("POST","/consent/preview",{token:"A".repeat(43)}));
 assert.equal(res.statusCode,200);
 assert.equal(receivedHash,"hmac:"+"A".repeat(43));
 assert.equal(confirmed,false);
 assert.equal(JSON.parse(res.body).purpose,"client_processing");
});

test("client consent OTP request resolves the token and delegates delivery without exposing enumeration",async()=>{
 let issued;
 const repository={...base,getConsentRequest:async hash=>({
  requestId:"request-1",purpose:"client_processing",hash
 })};
 const clientConsentOtp={ready:true,issue:async value=>(issued=value,{accepted:true})};
 const handler=createEnabledHandler({repository,security,clientConsentOtp});
 const res=await handler(event("POST","/consent/otp/request",{
  token:"B".repeat(43),email:" Person@Example.Test "
 }));
 assert.equal(res.statusCode,202);
 assert.deepEqual(issued,{requestId:"request-1",purpose:"client_processing",email:"person@example.test"});
 assert.match(JSON.parse(res.body).message,/Если запрос действителен/);
});

test("client_processing confirmation passes OTP to repository and never trusts caller verification flags",async()=>{
 let confirmed;
 const repository={...base,
  getConsentRequest:async()=>({purpose:"client_processing",version:"client-processing-v1",templateSha256:"b".repeat(64),
   textTemplate:"Я, {{SUBJECT_NAME}}, согласен на обработку."}),
  confirmConsentRequest:async record=>(confirmed=record,{identityVerificationRequired:true})
 };
 const handler=createEnabledHandler({repository,security});
 const res=await handler(event("POST","/consent/confirm",{
  token:"B".repeat(43),consent:true,consentVersion:"client-processing-v1",templateSha256:"b".repeat(64),
  clientName:"Synthetic Client",clientPhone:"+79990000001",clientEmail:"synthetic@example.test",otpCode:"123456",
  city:"Тестовый город",objectType:"Квартира",requestedService:"Отделка",budgetAmount:100000,
  emailOtpVerified:true,verification_method:"email_otp"
 }));
 assert.equal(res.statusCode,503);
 assert.equal(JSON.parse(res.body).error,"CLIENT_EMAIL_OTP_NOT_CONFIGURED");
 assert.equal(confirmed.otpCode,"123456");
 assert.equal(confirmed.clientEmailCipher,"enc:synthetic@example.test");
 assert.equal(Object.hasOwn(confirmed,"emailOtpVerified"),false);
 assert.equal(confirmed.budgetAmount,0);
});

test("admin lead projection exposes the active recipient consent required for assignment",async()=>{
 const repository={...base,listAdminLeads:async()=>({total:1,items:[{
  leadId:"lead-1",clientEmail:"client@example.test",
  companyConsent:{companyId:"company-1",companyName:"ООО Тест"}
 }]})};
 const handler=createEnabledHandler({repository,security,auth:{requireAdmin:async()=>({userId:"admin-user"})}});
 const res=await handler(event("GET","/admin/leads"));
 assert.equal(res.statusCode,200);
 const lead=JSON.parse(res.body).leads[0];
 assert.equal(lead.clientEmail,"client@example.test");
 assert.deepEqual(lead.companyConsent,{companyId:"company-1",companyName:"ООО Тест"});
});

test("admin creates a recipient-bound company transfer consent request",async()=>{
 let saved;
 const leadId="123e4567-e89b-42d3-a456-426614174000",companyId="223e4567-e89b-42d3-a456-426614174000";
 const repository={...base,createConsentRequest:async record=>(saved=record,{
  requestId:record.requestId,purpose:record.purpose,version:"company-transfer-draft-2026-12-12",expiresAt:record.expiresAt
 })};
 const handler=createEnabledHandler({repository,security,auth:{requireAdmin:async()=>({userId:"admin-user"})}});
 const res=await handler(event("POST",`/admin/leads/${leadId}/company-consent-request`,{
  companyId
 }));
 assert.equal(res.statusCode,201);
 assert.equal(saved.purpose,"company_transfer");
 assert.equal(saved.leadId,leadId);
 assert.equal(saved.companyId,companyId);
 assert.equal(Object.hasOwn(saved,"companyPrivacyPolicyUrl"),false);
 assert.match(JSON.parse(res.body).consentUrl,/^https:\/\/obektika\.ru\/consent\.html#t=/);
});

test("admin can save only an HTTPS company privacy policy URL",async()=>{
 let saved;
 const companyId="223e4567-e89b-42d3-a456-426614174000";
 const repository={...base,updateCompanyPrivacyPolicyUrl:async value=>(saved=value,{companyId,privacyPolicyUrl:value.privacyPolicyUrl})};
 const handler=createEnabledHandler({repository,security,auth:{requireAdmin:async()=>({userId:"admin-user"})}});
 const res=await handler(event("PATCH",`/admin/companies/${companyId}/privacy-policy`,{privacyPolicyUrl:"https://company.example/privacy"}));
 assert.equal(res.statusCode,200);
 assert.equal(saved.companyId,companyId);
 assert.equal(saved.privacyPolicyUrl,"https://company.example/privacy");
 const invalid=await handler(event("PATCH",`/admin/companies/${companyId}/privacy-policy`,{privacyPolicyUrl:"http://company.example/privacy"}));
 assert.equal(invalid.statusCode,400);
});

test("company transfer request is rejected when the original lead has no usable email",async()=>{
 const leadId="123e4567-e89b-42d3-a456-426614174000",companyId="223e4567-e89b-42d3-a456-426614174000";
 const repository={...base,createConsentRequest:async()=>({clientEmailMissing:true})};
 const handler=createEnabledHandler({repository,security,auth:{requireAdmin:async()=>({userId:"admin-user"})}});
 const res=await handler(event("POST",`/admin/leads/${leadId}/company-consent-request`,{
  companyId
 }));
 assert.equal(res.statusCode,409);
 assert.equal(JSON.parse(res.body).error,"CLIENT_EMAIL_REQUIRED_FOR_TRANSFER");
});

test("company transfer OTP is sent only to the lead email stored by OBEKTIKA",async()=>{
 let issued;
 const repository={...base,
  getConsentRequest:async()=>({requestId:"request-transfer",purpose:"company_transfer"}),
  getConsentTransferOtpTarget:async()=>({email:"stored@example.test",leadId:"lead-1",companyId:"company-1"})
 };
 const clientConsentOtp={ready:true,issue:async value=>(issued=value,{accepted:true})};
 const handler=createEnabledHandler({repository,security,clientConsentOtp});
 const res=await handler(event("POST","/consent/otp/request",{
  token:"T".repeat(43),email:"attacker@example.test"
 }));
 assert.equal(res.statusCode,202);
 assert.deepEqual(issued,{requestId:"request-transfer",purpose:"company_transfer",
  email:"stored@example.test",leadId:"lead-1",companyId:"company-1"});
});

test("company transfer confirmation requires OTP and persists exact recipient-bound evidence",async()=>{
 let confirmed;
 const companySnapshot={name:"ООО Тест",inn:"1234567890",address:"Тестовый адрес",privacyPolicyUrl:"https://company.example/privacy",lead:{city:"Тестовый город",objectType:"Квартира",requestedService:"Отделка"}};
 const repository={...base,
  getConsentRequest:async()=>({purpose:"company_transfer",leadId:"lead-1",companyId:"company-1",
   version:"company-transfer-draft-2026-12-12",templateSha256:"f".repeat(64),textTemplate:"Согласие {{SUBJECT_NAME}} компании {{COMPANY_NAME}} ИНН {{COMPANY_INN}} {{COMPANY_ADDRESS}} {{COMPANY_PRIVACY_URL}}. Заявка {{LEAD_CITY}} {{LEAD_OBJECT_TYPE}} {{LEAD_SERVICE}}.",
   companySnapshot}),
  confirmConsentRequest:async record=>(confirmed=record,{consentId:"consent-1",leadId:"lead-1",purpose:"company_transfer",status:"active"})
 };
 const handler=createEnabledHandler({repository,security});
 const withoutOtp=await handler(event("POST","/consent/confirm",{
  token:"U".repeat(43),consent:true,consentVersion:"company-transfer-draft-2026-12-12",templateSha256:"f".repeat(64),
  clientName:"Synthetic Client",clientPhone:"+79990000001"
 }));
 assert.equal(withoutOtp.statusCode,400);
 assert.equal(confirmed,undefined);
 const res=await handler(event("POST","/consent/confirm",{
  token:"U".repeat(43),consent:true,consentVersion:"company-transfer-draft-2026-12-12",templateSha256:"f".repeat(64),
  clientName:"Synthetic Client",clientPhone:"+79990000001",otpCode:"123456"
 }));
 assert.equal(res.statusCode,201);
 assert.equal(confirmed.otpCode,"123456");
 assert.equal(confirmed.clientEmailCipher,null);
 assert.equal(confirmed.clientName,"Synthetic Client");
 assert.equal(confirmed.clientPhone,"+79990000001");
 assert.match(confirmed.textSnapshot,/Тестовый город Квартира Отделка/);
 assert.equal(JSON.parse(res.body).purpose,"company_transfer");
 assert.equal(JSON.parse(res.body).status,"active");
});

test("client can view consent evidence using its separate revocation credential",async()=>{
 let receivedHash;
 const record={consentId:"consent-1",purpose:"client_processing",status:"active",textSnapshot:"Synthetic evidence"};
 const repository={...base,getConsentByRevocationToken:async hash=>(receivedHash=hash,record)};
 const handler=createEnabledHandler({repository,security});
 const res=await handler(event("POST","/consent/record",{revocationToken:"D".repeat(43)}));
 assert.equal(res.statusCode,200);
 assert.equal(receivedHash,"hmac:"+"D".repeat(43));
 assert.deepEqual(JSON.parse(res.body).record,record);
});

test("client revocation requires explicit confirmation and consumes the separate credential",async()=>{
 let calls=0,receivedHash;
 const repository={...base,revokeConsent:async(hash)=>(calls++,receivedHash=hash,{revoked:true,consentId:"consent-1",purpose:"client_processing"})};
 const handler=createEnabledHandler({repository,security});
 const denied=await handler(event("POST","/consent/revoke",{revocationToken:"E".repeat(43),confirm:false}));
 assert.equal(denied.statusCode,400);
 assert.equal(calls,0);
 const accepted=await handler(event("POST","/consent/revoke",{revocationToken:"E".repeat(43),confirm:true}));
 assert.equal(accepted.statusCode,200);
 assert.equal(receivedHash,"hmac:"+"E".repeat(43));
 assert.equal(JSON.parse(accepted.body).status,"revoked");
 assert.equal(calls,1);
});

test("admin can inspect consent evidence for a lead",async()=>{
 const leadId="123e4567-e89b-42d3-a456-426614174000";
 const records=[{consentId:"consent-1",purpose:"client_processing",status:"active"}];
 let requested;
 const repository={...base,listLeadConsents:async id=>(requested=id,records)};
 const handler=createEnabledHandler({repository,security,auth:{requireAdmin:async()=>({userId:"admin-user"})}});
 const res=await handler(event("GET","/admin/leads/"+leadId+"/consents"));
 assert.equal(res.statusCode,200);
 assert.equal(requested,leadId);
 assert.deepEqual(JSON.parse(res.body).records,records);
});

test("link-possession company consent is not enough to disclose client data",async()=>{
 const leadId="123e4567-e89b-42d3-a456-426614174000";
 const companyId="223e4567-e89b-42d3-a456-426614174000";
 let args;
 const repository={...base,assignLeadToCompany:async(...values)=>(args=values,{companyConsentIdentityUnverified:true})};
 const handler=createEnabledHandler({repository,security,auth:{requireAdmin:async()=>({userId:"admin-user"})}});
 const res=await handler(event("PATCH","/admin/leads/"+leadId+"/company",{companyId}));
 assert.equal(res.statusCode,409);
 assert.equal(JSON.parse(res.body).error,"CLIENT_IDENTITY_VERIFICATION_REQUIRED");
 assert.equal(args[0],leadId);
 assert.equal(args[1],companyId);
 assert.equal(args[2].actorSubject,"admin-user");
});

test("company assignment remains fail-closed when exact recipient consent is missing",async()=>{
 const leadId="123e4567-e89b-42d3-a456-426614174000";
 const companyId="223e4567-e89b-42d3-a456-426614174000";
 const repository={...base,assignLeadToCompany:async()=>({companyConsentMissing:true})};
 const handler=createEnabledHandler({repository,security,auth:{requireAdmin:async()=>({userId:"admin-user"})}});
 const res=await handler(event("PATCH","/admin/leads/"+leadId+"/company",{companyId}));
 assert.equal(res.statusCode,409);
 assert.equal(JSON.parse(res.body).error,"CLIENT_COMPANY_TRANSFER_CONSENT_REQUIRED");
});

test("client evidence endpoint refuses a consent snapshot with failed integrity verification", async () => {
 const repository={...base,getConsentByRevocationToken:async()=>({
  consentId:"consent-1",purpose:"client_processing",status:"active",textSnapshot:null,integrityError:true
 })};
 const handler=createEnabledHandler({repository,security});
 const res=await handler(event("POST","/consent/record",{revocationToken:"F".repeat(43)}));
 assert.equal(res.statusCode,409);
 const body=JSON.parse(res.body);
 assert.equal(body.error,"CONSENT_EVIDENCE_INTEGRITY_FAILED");
 assert.equal(body.record.integrityError,true);
 assert.equal(body.record.textSnapshot,null);
});


test("repository identity-verification guard is surfaced as fail-closed HTTP response",async()=>{
 const repository={...base,
  getConsentRequest:async()=>({purpose:"client_processing",version:"client-processing-v1",templateSha256:"a".repeat(64),
   textTemplate:"Я, {{SUBJECT_NAME}}, согласен."}),
  confirmConsentRequest:async()=>({identityVerificationRequired:true})
 };
 const handler=createEnabledHandler({repository,security});
 const res=await handler(event("POST","/consent/confirm",{
  token:"G".repeat(43),consent:true,consentVersion:"client-processing-v1",templateSha256:"a".repeat(64),
  clientName:"Synthetic Client",clientPhone:"+79990000001",clientEmail:"synthetic@example.test",otpCode:"123456",
  city:"Тестовый город",objectType:"Квартира",requestedService:"Отделка"
 }));
 assert.equal(res.statusCode,503);
 assert.equal(JSON.parse(res.body).error,"CLIENT_EMAIL_OTP_NOT_CONFIGURED");
});
