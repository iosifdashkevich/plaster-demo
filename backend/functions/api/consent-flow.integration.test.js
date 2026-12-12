import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import crypto from "node:crypto";
import pg from "pg";
import { createPostgresRepository } from "./postgres-repository.js";

const connectionString=process.env.TEST_DATABASE_URL;

test("PostgreSQL consent intake creates lead and immutable consent atomically and rejects replay",{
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
  create table companies(company_id uuid primary key,name_cipher text,full_name_cipher text,inn text,legal_address_cipher text,status text,representative_verification_status text);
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
 const partnerId=crypto.randomUUID(),requestId=crypto.randomUUID(),leadId=crypto.randomUUID(),consentId=crypto.randomUUID();
 await client.query("insert into partners(partner_id,status) values($1,'active')",[partnerId]);
 await client.query("insert into users(user_id,role,active) values($1,'admin',true)",[crypto.randomUUID()]);
 client.release();
 const security={encrypt:value=>"enc:"+value,decrypt:value=>String(value).replace(/^enc:/,"")};
 const repository=createPostgresRepository({pool,security});
 const createdAt=new Date().toISOString(),expiresAt=new Date(Date.now()+24*60*60*1000).toISOString();
 const tokenHash=crypto.createHash("sha256").update("synthetic-one-time-token").digest("hex");
 const issued=await repository.createConsentRequest({requestId,tokenHash,purpose:"client_processing",partnerId,
  actorSubject:"synthetic-partner-user",createdAt,expiresAt});
 assert.equal(issued.requestId,requestId);
 assert.equal(issued.purpose,"client_processing");
 const preview=await repository.getConsentRequest(tokenHash);
 assert.equal(preview.version,"client-processing-v1");
 assert.ok(preview.textTemplate.includes("не разрешает передачу"));
 const textSnapshot=preview.textTemplate.replace("{{SUBJECT_NAME}}","Synthetic Client");
 const textSnapshotCipher=security.encrypt(textSnapshot);
 const grantedAt=new Date().toISOString();
 const revocationTokenHash=crypto.createHash("sha256").update("synthetic-revocation-token").digest("hex");
 const record={
  tokenHash,consentId,leadId,textVersion:preview.version,templateSha256:preview.templateSha256,textSnapshot,
  textSha256:crypto.createHash("sha256").update(textSnapshot,"utf8").digest("hex"),textSnapshotCipher,grantedAt,revocationTokenHash,
  clientName:"Synthetic Client",clientNameCipher:"enc:Synthetic Client",clientPhoneCipher:"enc:+79990000001",
  clientEmailCipher:"enc:synthetic@example.test",phoneHash:"synthetic-phone-hash",
  city:"Synthetic City",objectType:"Квартира",requestedService:"Отделка",budgetAmount:0
 };
 const confirmed=await repository.confirmConsentRequest(record);
 assert.deepEqual(confirmed,{consentId,leadId,purpose:"client_processing",companyId:null,status:"active"});
 const lead=await pool.query("select partner_id,client_name_cipher,client_phone_cipher,client_email_cipher,consent_version,status from leads where lead_id=$1",[leadId]);
 assert.equal(lead.rowCount,1);
 assert.equal(lead.rows[0].partner_id,partnerId);
 assert.equal(lead.rows[0].client_name_cipher,"enc:Synthetic Client");
 assert.equal(lead.rows[0].consent_version,"client-processing-v1");
 assert.equal(lead.rows[0].status,"submitted");
 const evidence=await pool.query("select purpose,text_snapshot_cipher,text_sha256,status from consent_records where consent_id=$1",[consentId]);
 assert.equal(evidence.rowCount,1);
 assert.equal(evidence.rows[0].purpose,"client_processing");
 assert.equal(security.decrypt(evidence.rows[0].text_snapshot_cipher),textSnapshot);
 assert.equal(evidence.rows[0].text_sha256,record.textSha256);
 assert.equal(evidence.rows[0].status,"active");

 // A transfer request is tied to one verified company and cannot be replayed for another recipient.
 await pool.query("update leads set status='approved' where lead_id=$1",[leadId]);
 const companyId=crypto.randomUUID(),otherCompanyId=crypto.randomUUID();
 await pool.query("insert into companies(company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,status,representative_verification_status) values($1,$2,$3,$4,$5,'active','verified'),($6,$7,$8,$9,$10,'active','verified')",
  [companyId,"enc:Build Co","enc:Build Co LLC","1234567890","enc:Synthetic legal address",
   otherCompanyId,"enc:Other Co","enc:Other Co LLC","1234567891","enc:Other legal address"]);
 await pool.query("insert into lead_contract_clearances(lead_id,platform_contract_number,partner_contract_number,platform_contract_date,partner_contract_date) values($1,'PL-1','PT-1','2026-12-01','2026-12-02')",[leadId]);
 await pool.query("insert into deal_commission_terms(lead_id,company_id) values($1,$2),($1,$3)",[leadId,companyId,otherCompanyId]);
 const companyRequestHash=crypto.createHash("sha256").update("synthetic-company-consent-token").digest("hex");
 const companyRevocationHash=crypto.createHash("sha256").update("synthetic-company-revocation-token").digest("hex");
 const companyRequest=await repository.createConsentRequest({requestId:crypto.randomUUID(),tokenHash:companyRequestHash,
  purpose:"company_transfer",leadId,companyId,companyPrivacyPolicyUrl:"https://build.example/privacy",
  actorSubject:"synthetic-admin",createdAt:new Date().toISOString(),expiresAt:new Date(Date.now()+86400000).toISOString()});
 assert.equal(companyRequest.purpose,"company_transfer");
 const companyPreview=await repository.getConsentRequest(companyRequestHash);
 const companyText=companyPreview.textTemplate
  .replace("{{SUBJECT_NAME}}","Synthetic Client").replace("{{COMPANY_NAME}}","Build Co LLC")
  .replace("{{COMPANY_INN}}","1234567890").replace("{{COMPANY_ADDRESS}}","Synthetic legal address")
  .replace("{{COMPANY_PRIVACY_URL}}","https://build.example/privacy");
 const companyGrantedAt=new Date().toISOString();
 const companyConsent=await repository.confirmConsentRequest({
  tokenHash:companyRequestHash,revocationTokenHash:companyRevocationHash,consentId:crypto.randomUUID(),leadId:crypto.randomUUID(),
  textVersion:companyPreview.version,templateSha256:companyPreview.templateSha256,textSnapshot:companyText,
  textSnapshotCipher:security.encrypt(companyText),textSha256:crypto.createHash("sha256").update(companyText,"utf8").digest("hex"),
  grantedAt:companyGrantedAt,clientName:"Synthetic Client",clientPhone:"+79990000001",
  clientNameCipher:"enc:Synthetic Client",clientPhoneCipher:"enc:+79990000001",phoneHash:"synthetic-phone-hash"
 });
 assert.equal(companyConsent.purpose,"company_transfer");
 assert.equal(companyConsent.companyId,companyId);
 const wrongRecipient=await repository.assignLeadToCompany(leadId,otherCompanyId,{actorSubject:"synthetic-admin",assignedAt:new Date().toISOString()});
 assert.equal(wrongRecipient.companyConsentMissing,true);
 const identityGate=await repository.assignLeadToCompany(leadId,companyId,{actorSubject:"synthetic-admin",assignedAt:new Date().toISOString()});
 assert.equal(identityGate.companyConsentIdentityUnverified,true);
 const notTransferred=await pool.query("select company_id,status from leads where lead_id=$1",[leadId]);
 assert.equal(notTransferred.rows[0].company_id,null);
 assert.equal(notTransferred.rows[0].status,"approved");
 const viewed=await repository.getConsentByRevocationToken(revocationTokenHash);
 assert.equal(viewed.consentId,consentId);
 assert.equal(viewed.status,"active");
 assert.equal(viewed.textSnapshot,textSnapshot);
 const revoked=await repository.revokeConsent(revocationTokenHash,new Date().toISOString());
 assert.deepEqual(revoked,{revoked:true,consentId,leadId,purpose:"client_processing",companyId:null});
 const afterRevoke=await repository.getConsentByRevocationToken(revocationTokenHash);
 assert.equal(afterRevoke.status,"revoked");
 assert.ok(afterRevoke.revokedAt);
 const replay=await repository.confirmConsentRequest({...record,consentId:crypto.randomUUID(),leadId:crypto.randomUUID()});
 assert.deepEqual(replay,{consumed:true});
 assert.equal(await repository.getConsentRequest(tokenHash),null);
 const revokeReplay=await repository.revokeConsent(revocationTokenHash,new Date().toISOString());
 assert.deepEqual(revokeReplay,{consumed:true});
 const events=await pool.query("select event_type from consent_events where consent_id=$1 order by created_at",[consentId]);
 assert.deepEqual(events.rows.map(row=>row.event_type),["consent.granted","consent.revoked"]);

 // The second consent is independently bound to one exact company and requires an active first consent.
 const companyId=crypto.randomUUID(),transferRequestId=crypto.randomUUID(),transferConsentId=crypto.randomUUID();
 await pool.query(
  "insert into companies(company_id,name_cipher,full_name_cipher,inn,legal_address_cipher,status,representative_verification_status) values($1,$2,$3,$4,$5,'active','verified')",
  [companyId,"enc:Acme Ltd","enc:Acme Ltd","1234567890","enc:Registered address"]);
 await pool.query("insert into lead_contract_clearances(lead_id,platform_contract_number,partner_contract_number,platform_contract_date,partner_contract_date) values($1,'OB-1','PT-1',current_date,current_date)",[leadId]);
 await pool.query("insert into deal_commission_terms(lead_id,company_id) values($1,$2)",[leadId,companyId]);
 await pool.query("update leads set status='approved' where lead_id=$1",[leadId]);
 const transferTokenHash=crypto.createHash("sha256").update("synthetic-company-consent-token").digest("hex");
 const transferIssued=await repository.createConsentRequest({
  requestId:transferRequestId,tokenHash:transferTokenHash,purpose:"company_transfer",leadId,companyId,
  companyPrivacyPolicyUrl:"https://acme.example/privacy",actorSubject:"synthetic-admin",
  createdAt:new Date().toISOString(),expiresAt:new Date(Date.now()+24*60*60*1000).toISOString()
 });
 assert.equal(transferIssued.purpose,"company_transfer");
 assert.equal(transferIssued.companySnapshot.name,"Acme Ltd");
 const transferPreview=await repository.getConsentRequest(transferTokenHash);
 let transferText=transferPreview.textTemplate;
 for(const [key,value] of Object.entries({
  "{{SUBJECT_NAME}}":"Synthetic Client","{{COMPANY_NAME}}":"Acme Ltd","{{COMPANY_INN}}":"1234567890",
  "{{COMPANY_ADDRESS}}":"Registered address","{{COMPANY_PRIVACY_URL}}":"https://acme.example/privacy"
 }))transferText=transferText.split(key).join(value);
 const transferRecord={
  tokenHash:transferTokenHash,consentId:transferConsentId,leadId:crypto.randomUUID(),
  textVersion:transferPreview.version,templateSha256:transferPreview.templateSha256,textSnapshot:transferText,
  textSnapshotCipher:security.encrypt(transferText),textSha256:crypto.createHash("sha256").update(transferText,"utf8").digest("hex"),
  grantedAt:new Date().toISOString(),clientName:"Synthetic Client",clientNameCipher:"enc:Synthetic Client",
  clientPhone:"+79990000001",clientPhoneCipher:"enc:+79990000001",phoneHash:"synthetic-phone-hash"
 };
 const transferConfirmed=await repository.confirmConsentRequest(transferRecord);
 assert.deepEqual(transferConfirmed,{consentId:transferConsentId,leadId,purpose:"company_transfer",companyId,status:"active"});
 const companyEvidence=await pool.query("select purpose,company_id,company_snapshot,text_snapshot_cipher from consent_records where consent_id=$1",[transferConsentId]);
 assert.equal(companyEvidence.rows[0].purpose,"company_transfer");
 assert.equal(companyEvidence.rows[0].company_id,companyId);
 assert.equal(companyEvidence.rows[0].company_snapshot.name,"Acme Ltd");
 assert.equal(security.decrypt(companyEvidence.rows[0].text_snapshot_cipher),transferText);
});
