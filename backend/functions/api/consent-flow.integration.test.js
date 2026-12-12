import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import crypto from "node:crypto";
import pg from "pg";
import { createPostgresRepository } from "./postgres-repository.js";

const connectionString=process.env.TEST_DATABASE_URL;

test("PostgreSQL consent intake fails closed without OTP and persists only hashed challenge data",{
 skip:!connectionString
},async t=>{
 const pool=new pg.Pool({connectionString,max:1,ssl:process.env.TEST_DATABASE_SSL==="true"?{rejectUnauthorized:true}:false});
 const client=await pool.connect();
 const schemaName="consent_flow_"+crypto.randomUUID().replaceAll("-","");
 const quoted='"'+schemaName+'"';
 t.after(async()=>{
  const cleanup=await pool.connect();
  try{await cleanup.query("RESET search_path");await cleanup.query("DROP SCHEMA IF EXISTS "+quoted+" CASCADE")}
  finally{cleanup.release();await pool.end()}
 });
 await client.query("CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public");
 await client.query("CREATE SCHEMA "+quoted);
 await client.query("SET search_path TO "+quoted+", public");
 await client.query(`
  create table partners(partner_id uuid primary key,status text not null);
  create table companies(company_id uuid primary key,name_cipher text,full_name_cipher text,inn text,legal_address_cipher text,privacy_policy_url text,status text,representative_verification_status text);
  create table lead_contract_clearances(lead_id uuid,platform_contract_number text,partner_contract_number text,platform_contract_date date,partner_contract_date date);
  create table deal_commission_terms(lead_id uuid,company_id uuid);
  create table leads(
   lead_id uuid primary key,partner_id uuid,client_name_cipher text,client_phone_cipher text,client_email_cipher text,
   phone_hash text,city text,object_type text,requested_service text,budget_amount numeric,consent_at timestamptz,
   consent_version text,referral_token_hash text,status text,duplicate_of uuid,created_at timestamptz,updated_at timestamptz,company_id uuid,company_assigned_at timestamptz
  );
  create table lead_status_events(lead_id uuid,old_status text,new_status text,actor_subject text,note_cipher text,created_at timestamptz);
  create table audit_log(actor_subject text,action text,entity_type text,entity_id uuid,details jsonb);
  create table users(user_id uuid,role text,active boolean,partner_id uuid,company_id uuid);
  create table user_notifications(
   recipient_user_id uuid,recipient_role text,event_type text,title text,body text,entity_type text,entity_id uuid,
   action_path text,dedupe_key text unique,created_at timestamptz
  );
 `);
 const migration=await readFile(new URL("../../migrations/20261212_client_electronic_consent_registry.sql",import.meta.url),"utf8");
 await client.query(migration);
 const timestampGuard=await readFile(new URL("../../migrations/20261212_consent_revocation_timestamp_guard.sql",import.meta.url),"utf8");
 await client.query(timestampGuard);
 const legalApprovalGate=await readFile(new URL("../../migrations/20261212_consent_templates_legal_approval_gate.sql",import.meta.url),"utf8");
 await client.query(legalApprovalGate);
 const draftTemplates=await readFile(new URL("../../migrations/20261212_consent_templates_draft_v2.sql",import.meta.url),"utf8");
 await client.query(draftTemplates);
 const singleActiveCompanyConsentMigration=await readFile(new URL("../../migrations/20261212_single_active_company_transfer_consent.sql",import.meta.url),"utf8");
 await client.query(singleActiveCompanyConsentMigration);
 const otpMigration=await readFile(new URL("../../migrations/20261212_otp_client_consent_email_challenges.sql",import.meta.url),"utf8");
 await client.query(otpMigration);
 const companyPrivacyPolicyMigration=await readFile(new URL("../../migrations/20261212_company_privacy_policy_url.sql",import.meta.url),"utf8");
 await client.query(companyPrivacyPolicyMigration);
 // Draft legal copy is activated only as synthetic test data in this isolated schema.
 await client.query("update consent_text_versions set active=true where version in ('client-processing-draft-2026-12-12','company-transfer-draft-2026-12-12')");
 const partnerId=crypto.randomUUID(),requestId=crypto.randomUUID(),leadId=crypto.randomUUID(),consentId=crypto.randomUUID();
 await client.query("insert into partners(partner_id,status) values($1,'active')",[partnerId]);
 await client.query("insert into users(user_id,role,active) values($1,'admin',true)",[crypto.randomUUID()]);
 client.release();
 const otpTestKey="integration-only-key-never-used-outside-this-isolated-test";
 const security={encrypt:value=>"enc:"+value,decrypt:value=>String(value).replace(/^enc:/,""),contactHash:value=>crypto.createHmac("sha256",otpTestKey).update("contact:"+String(value).trim().toLowerCase()).digest("hex"),hashOpaque:value=>crypto.createHmac("sha256",otpTestKey).update(String(value)).digest("hex")};
 const repository=createPostgresRepository({pool,security});
 const createdAt=new Date().toISOString(),expiresAt=new Date(Date.now()+24*60*60*1000).toISOString();
 const tokenHash=crypto.createHash("sha256").update("synthetic-one-time-token").digest("hex");
 const issued=await repository.createConsentRequest({requestId,tokenHash,purpose:"client_processing",partnerId,
  actorSubject:"synthetic-partner-user",createdAt,expiresAt});
 assert.equal(issued.requestId,requestId);
 assert.equal(issued.purpose,"client_processing");
 const challengeId=crypto.randomUUID();
 const otpCode="482731";
 const challenge=await repository.createConsentOtpChallenge({
  challengeId,requestId,purpose:"client_processing",
  emailHash:security.contactHash("synthetic@example.test"),
  codeHash:security.hashOpaque(["obektika","client-consent-otp","v1",challengeId,"client_processing",otpCode].join(":")),
  createdAt:new Date().toISOString(),expiresAt:new Date(Date.now()+10*60*1000).toISOString()
 });
 assert.deepEqual(challenge,{created:true});
 const storedChallenge=await pool.query("select email_hash,code_hash,attempts,consumed_at,invalidated_at from consent_email_otp_challenges where request_id=$1",[requestId]);
 assert.equal(storedChallenge.rowCount,1);
 assert.equal(storedChallenge.rows[0].email_hash,security.contactHash("synthetic@example.test"));
 assert.equal(storedChallenge.rows[0].code_hash,security.hashOpaque(["obektika","client-consent-otp","v1",challengeId,"client_processing",otpCode].join(":")));
 assert.equal(storedChallenge.rows[0].attempts,0);
 assert.equal(storedChallenge.rows[0].consumed_at,null);
 assert.equal(storedChallenge.rows[0].invalidated_at,null);
 const preview=await repository.getConsentRequest(tokenHash);
 assert.equal(preview.version,"client-processing-draft-2026-12-12");
 assert.ok(preview.textTemplate.toLowerCase().includes("не разрешает передачу"));
 const textSnapshot=preview.textTemplate.replace("{{SUBJECT_NAME}}","Synthetic Client");
 const textSnapshotCipher=security.encrypt(textSnapshot);
 const grantedAt=new Date().toISOString();
 const revocationTokenHash=crypto.createHash("sha256").update("synthetic-revocation-token").digest("hex");
 const record={
  tokenHash,consentId,leadId,textVersion:preview.version,templateSha256:preview.templateSha256,textSnapshot,
  textSha256:crypto.createHash("sha256").update(textSnapshot,"utf8").digest("hex"),textSnapshotCipher,grantedAt,revocationTokenHash,
  clientName:"Synthetic Client",clientPhone:"+79990000001",clientNameCipher:"enc:Synthetic Client",clientPhoneCipher:"enc:+79990000001",
  clientEmailCipher:"enc:synthetic@example.test",phoneHash:"synthetic-phone-hash",
  city:"Synthetic City",objectType:"Квартира",requestedService:"Отделка",budgetAmount:0
 };
 // Link possession alone is not enough; the correct OTP must be consumed atomically with consent persistence.
 const withoutOtp=await repository.confirmConsentRequest(record);
 assert.deepEqual(withoutOtp,{identityVerificationRequired:true});
 const evidenceBeforeOtp=await pool.query("select consent_id from consent_records where consent_id=$1",[consentId]);
 assert.equal(evidenceBeforeOtp.rowCount,0);
 const wrongCode=await repository.confirmConsentRequest({...record,clientEmailHash:security.contactHash("synthetic@example.test"),otpCode:"000000"});
 assert.deepEqual(wrongCode,{otpInvalid:true});
 const afterWrongCode=await pool.query("select attempts,consumed_at from consent_email_otp_challenges where challenge_id=$1",[challengeId]);
 assert.equal(afterWrongCode.rows[0].attempts,1);
 assert.equal(afterWrongCode.rows[0].consumed_at,null);
 const results=await Promise.all([repository.confirmConsentRequest({...record,otpCode}),repository.confirmConsentRequest({...record,otpCode})]);
 const confirmed=results.find(value=>value.purpose==="client_processing");
 assert.ok(confirmed);
 assert.ok(results.some(value=>value.consumed===true));
 assert.equal(confirmed.leadId,leadId);
 const lead=await pool.query("select lead_id from leads where lead_id=$1",[leadId]);
 assert.equal(lead.rowCount,1);
 const evidence=await pool.query("select verification_method from consent_records where consent_id=$1",[consentId]);
 assert.equal(evidence.rows[0].verification_method,"email_otp");
 const consumed=await pool.query("select consumed_at from consent_email_otp_challenges where challenge_id=$1",[challengeId]);
 assert.ok(consumed.rows[0].consumed_at);

 // A second, separate consent is bound to one approved company and uses the
 // email already stored on the lead; no email supplied by the browser is involved.
 await pool.query("update leads set status='approved' where lead_id=$1",[leadId]);
 const companyId=crypto.randomUUID();
 await pool.query(
  "insert into companies(company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,privacy_policy_url,status,representative_verification_status) values($1,$2,$3,$4,$5,$6,'active','verified')",
  [companyId,"enc:Test Company","enc:ООО Тестовая компания","1234567890","enc:Тестовый юридический адрес","https://company.example.test/privacy"]
 );
 await pool.query(
  "insert into lead_contract_clearances(lead_id,platform_contract_number,partner_contract_number,platform_contract_date,partner_contract_date) values($1,'OB-TEST-1','PT-TEST-1',current_date,current_date)",
  [leadId]
 );
 await pool.query("insert into deal_commission_terms(lead_id,company_id) values($1,$2)",[leadId,companyId]);
 const transferRequestId=crypto.randomUUID();
 const transferTokenHash=crypto.createHash("sha256").update("synthetic-company-transfer-token").digest("hex");
 const transferCreated=await repository.createConsentRequest({
  requestId:transferRequestId,tokenHash:transferTokenHash,purpose:"company_transfer",leadId,companyId,
  actorSubject:"synthetic-admin",
  createdAt:new Date().toISOString(),expiresAt:new Date(Date.now()+24*60*60*1000).toISOString()
 });
 assert.equal(transferCreated.purpose,"company_transfer");
 const transferPreview=await repository.getConsentRequest(transferTokenHash);
 assert.equal(transferPreview.companySnapshot.companyId,companyId);
 assert.equal(transferPreview.companySnapshot.name,"ООО Тестовая компания");
 assert.deepEqual(transferPreview.companySnapshot.lead,{city:"Synthetic City",objectType:"Квартира",requestedService:"Отделка"});
 assert.equal(transferPreview.companySnapshot.privacyPolicyUrl,"https://company.example.test/privacy");
 const otpTarget=await repository.getConsentTransferOtpTarget(transferRequestId);
 assert.deepEqual(otpTarget,{email:"synthetic@example.test",leadId,companyId});
 const transferChallengeId=crypto.randomUUID(),transferOtp="731904";
 const transferChallenge=await repository.createConsentOtpChallenge({
  challengeId:transferChallengeId,requestId:transferRequestId,purpose:"company_transfer",leadId,companyId,
  emailHash:security.contactHash("synthetic@example.test"),
  codeHash:security.hashOpaque(["obektika","client-consent-otp","v1",transferChallengeId,"company_transfer",transferOtp].join(":")),
  createdAt:new Date().toISOString(),expiresAt:new Date(Date.now()+10*60*1000).toISOString()
 });
 assert.deepEqual(transferChallenge,{created:true});
 const transferText=transferPreview.textTemplate
  .replaceAll("{{SUBJECT_NAME}}","Synthetic Client")
  .replaceAll("{{COMPANY_NAME}}",transferPreview.companySnapshot.name)
  .replaceAll("{{COMPANY_INN}}",transferPreview.companySnapshot.inn)
  .replaceAll("{{COMPANY_ADDRESS}}",transferPreview.companySnapshot.address)
  .replaceAll("{{COMPANY_PRIVACY_URL}}",transferPreview.companySnapshot.privacyPolicyUrl)
  .replaceAll("{{LEAD_CITY}}",transferPreview.companySnapshot.lead.city)
  .replaceAll("{{LEAD_OBJECT_TYPE}}",transferPreview.companySnapshot.lead.objectType)
  .replaceAll("{{LEAD_SERVICE}}",transferPreview.companySnapshot.lead.requestedService);
 const transferConsentId=crypto.randomUUID(),transferGrantedAt=new Date().toISOString();
 const transferRecord={
  tokenHash:transferTokenHash,consentId:transferConsentId,leadId,
  textVersion:transferPreview.version,templateSha256:transferPreview.templateSha256,
  textSnapshot:transferText,textSha256:crypto.createHash("sha256").update(transferText,"utf8").digest("hex"),
  textSnapshotCipher:security.encrypt(transferText),grantedAt:transferGrantedAt,
  revocationTokenHash:security.hashOpaque("synthetic-transfer-revocation"),
  clientName:"Synthetic Client",clientPhone:"+79990000001",phoneHash:"synthetic-phone-hash",
  otpCode:"000000"
 };
 const wrongTransferOtp=await repository.confirmConsentRequest(transferRecord);
 assert.deepEqual(wrongTransferOtp,{otpInvalid:true});
 const transferAttempts=await pool.query("select attempts,consumed_at from consent_email_otp_challenges where challenge_id=$1",[transferChallengeId]);
 assert.equal(transferAttempts.rows[0].attempts,1);
 assert.equal(transferAttempts.rows[0].consumed_at,null);
 const transferConfirmed=await repository.confirmConsentRequest({...transferRecord,otpCode:transferOtp});
 assert.equal(transferConfirmed.purpose,"company_transfer");
 assert.equal(transferConfirmed.companyId,companyId);
 const transferEvidence=await pool.query("select verification_method,company_id,company_snapshot from consent_records where consent_id=$1",[transferConsentId]);
 assert.equal(transferEvidence.rows[0].verification_method,"email_otp");
 assert.equal(transferEvidence.rows[0].company_id,companyId);
 assert.equal(transferEvidence.rows[0].company_snapshot.companyId,companyId);
 assert.ok(transferEvidence.rows[0].company_snapshot.lead.cityCipher);
 assert.equal(transferEvidence.rows[0].company_snapshot.lead.city,undefined);
 const consentView=await repository.getConsentByRevocationToken(transferRecord.revocationTokenHash);
 assert.equal(consentView.companySnapshot.lead.city,"Synthetic City");
 assert.equal(consentView.companySnapshot.lead.objectType,"Квартира");
 const transferConsumed=await pool.query("select consumed_at from consent_email_otp_challenges where challenge_id=$1",[transferChallengeId]);
 assert.ok(transferConsumed.rows[0].consumed_at);
 await pool.query("update leads set city='Changed City' where lead_id=$1",[leadId]);
 const mismatch=await repository.assignLeadToCompany(leadId,companyId,{actorSubject:"synthetic-admin",assignedAt:new Date().toISOString()});
 assert.equal(mismatch.leadDetailsChanged,true);
 await pool.query("update leads set city='Synthetic City' where lead_id=$1",[leadId]);
 const assigned=await repository.assignLeadToCompany(leadId,companyId,{actorSubject:"synthetic-admin",assignedAt:new Date().toISOString()});
 assert.equal(assigned.leadId,leadId);
 assert.equal(assigned.companyId,companyId);
 assert.equal(assigned.status,"transferred");
});
