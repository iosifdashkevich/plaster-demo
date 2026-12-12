import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import crypto from "node:crypto";
import pg from "pg";

const connectionString=process.env.TEST_DATABASE_URL;

test("PostgreSQL electronic consent migration is idempotent and enforces immutable evidence",{
 skip:!connectionString
},async t=>{
 const pool=new pg.Pool({connectionString,max:1,ssl:process.env.TEST_DATABASE_SSL==="true"?{rejectUnauthorized:true}:false});
 const client=await pool.connect();
 const schemaName="consent_registry_"+crypto.randomUUID().replaceAll("-","");
 const quoted='"'+schemaName+'"';
 t.after(async()=>{
  try{await client.query("RESET search_path");await client.query("DROP SCHEMA IF EXISTS "+quoted+" CASCADE")}
  finally{client.release();await pool.end()}
 });
 await client.query("CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public");
 await client.query("CREATE SCHEMA "+quoted);
 await client.query("SET search_path TO "+quoted+", public");
 await client.query("CREATE TABLE partners(partner_id uuid primary key)");
 await client.query("CREATE TABLE leads(lead_id uuid primary key)");
 await client.query("CREATE TABLE companies(company_id uuid primary key)");
 const migration=await readFile(new URL("../../migrations/20261212_client_electronic_consent_registry.sql",import.meta.url),"utf8");
 await client.query(migration);
 const timestampGuard=await readFile(new URL("../../migrations/20261212_consent_revocation_timestamp_guard.sql",import.meta.url),"utf8");
 await client.query(timestampGuard);
 const legalApprovalGate=await readFile(new URL("../../migrations/20261212_consent_templates_legal_approval_gate.sql",import.meta.url),"utf8");
 await client.query(legalApprovalGate);
 const draftTemplates=await readFile(new URL("../../migrations/20261212_consent_templates_draft_v2.sql",import.meta.url),"utf8");
 await client.query(draftTemplates);
 const inactive=await client.query("select count(*)::int count from consent_text_versions where active=true");
 assert.equal(inactive.rows[0].count,0,"draft consent copy must stay inactive until legal approval");
 // Activate a synthetic test template only inside this isolated temporary schema.
 await client.query("update consent_text_versions set active=true where purpose='client_processing' and version='client-processing-draft-2026-12-12'");
 const template=await client.query("select version,sha256_hex,text_content from consent_text_versions where purpose='client_processing' and active=true");
 assert.equal(template.rowCount,1);
 assert.equal(template.rows[0].sha256_hex,crypto.createHash("sha256").update(template.rows[0].text_content,"utf8").digest("hex"));
 const partnerId=crypto.randomUUID(),requestId=crypto.randomUUID(),leadId=crypto.randomUUID();
 await client.query("insert into partners(partner_id) values($1)",[partnerId]);
 await client.query("insert into leads(lead_id) values($1)",[leadId]);
 await client.query(
  `insert into consent_requests(request_id,token_hash,purpose,text_version,template_sha256,partner_id,created_by,created_at,expires_at)
   values($1,$2,'client_processing',$3,$4,$5,'partner-test',now(),now()+interval '24 hours')`,
  [requestId,"a".repeat(64),template.rows[0].version,template.rows[0].sha256_hex,partnerId]);
 await assert.rejects(client.query("update consent_requests set created_by='tampered' where request_id=$1",[requestId]),/CONSENT_REQUEST_IDENTITY_IMMUTABLE/);
 await assert.rejects(client.query("delete from consent_requests where request_id=$1",[requestId]),/CONSENT_REQUEST_DELETE_FORBIDDEN/);
 const consentId=crypto.randomUUID();
 const snapshot="Я, Тестовый Клиент, даю согласие.";
 await client.query(
  `insert into consent_records(consent_id,request_id,lead_id,purpose,subject_name_cipher,subject_phone_cipher,subject_phone_hash,
   text_version,template_sha256,text_sha256,text_snapshot_cipher,granted_at,capture_method,verification_method)
   values($1,$2,$3,'client_processing','enc:name','enc:phone','phone-hash',$4,$5,$6,$7,now(),'client_one_time_link','link_possession')`,
  [consentId,requestId,leadId,template.rows[0].version,template.rows[0].sha256_hex,crypto.createHash("sha256").update(snapshot,"utf8").digest("hex"),"enc:"+snapshot]);
 const revocationHash="b".repeat(64);
 await client.query("insert into consent_revocation_credentials(consent_id,token_hash) values($1,$2)",[consentId,revocationHash]);
 await assert.rejects(client.query("update consent_revocation_credentials set token_hash='c' where consent_id=$1",[consentId]),/CONSENT_REVOCATION_CREDENTIAL_IMMUTABLE/);
 await assert.rejects(client.query("delete from consent_revocation_credentials where consent_id=$1",[consentId]),/CONSENT_REVOCATION_CREDENTIAL_DELETE_FORBIDDEN/);
 await assert.rejects(client.query("update consent_records set text_snapshot_cipher='tampered' where consent_id=$1",[consentId]),/CONSENT_RECORD_IMMUTABLE/);
 await assert.rejects(client.query("delete from consent_records where consent_id=$1",[consentId]),/CONSENT_RECORD_DELETE_FORBIDDEN/);
 await assert.rejects(client.query("update consent_revocation_credentials set consumed_at=now() where consent_id=$1",[consentId]),/CONSENT_REVOCATION_REQUIRES_REVOKED_RECORD/);
 await assert.rejects(
  client.query("update consent_records set status='revoked',revoked_at=now() where consent_id=$1",[consentId]),
  /CONSENT_REVOCATION_EVENT_REQUIRED/
 );
 const eventId=crypto.randomUUID(),revokedEventId=crypto.randomUUID(),revokedAt=new Date().toISOString();
 await client.query("insert into consent_events(event_id,consent_id,actor_subject,event_type) values($1,$2,'client-test','consent.granted')",[eventId,consentId]);
 await client.query("insert into consent_events(event_id,consent_id,actor_subject,event_type,created_at) values($1,$2,'client-test','consent.revoked',$3)",[revokedEventId,consentId,revokedAt]);
 await client.query("update consent_records set status='revoked',revoked_at=$1 where consent_id=$2",[revokedAt,consentId]);
 await assert.rejects(client.query("update consent_records set status='active',revoked_at=null where consent_id=$1",[consentId]),/CONSENT_REVOCATION_IMMUTABLE/);
 await client.query("update consent_revocation_credentials set consumed_at=now() where consent_id=$1",[consentId]);
 await assert.rejects(client.query("update consent_revocation_credentials set consumed_at=now()+interval '1 second' where consent_id=$1",[consentId]),/CONSENT_REVOCATION_CREDENTIAL_CONSUMPTION_IMMUTABLE/);
 await assert.rejects(client.query("update consent_events set actor_subject='tampered' where event_id=$1",[eventId]),/CONSENT_EVENT_APPEND_ONLY/);
 await assert.rejects(client.query("delete from consent_events where event_id=$1",[eventId]),/CONSENT_EVENT_APPEND_ONLY/);
 await client.query("update consent_requests set consumed_at=now() where request_id=$1",[requestId]);
 await assert.rejects(client.query("update consent_requests set consumed_at=now()+interval '1 second' where request_id=$1",[requestId]),/CONSENT_REQUEST_CONSUMPTION_IMMUTABLE/);
 const invalidTimestampRequestId=crypto.randomUUID(),invalidTimestampConsentId=crypto.randomUUID(),invalidTimestampLeadId=crypto.randomUUID();
 const grantedAt=new Date().toISOString();
 await client.query("insert into leads(lead_id) values($1)",[invalidTimestampLeadId]);
 await client.query(
  `insert into consent_requests(request_id,token_hash,purpose,text_version,template_sha256,partner_id,created_by,created_at,expires_at)
   values($1,$2,'client_processing',$3,$4,$5,'partner-test',$6,$7)`,
  [invalidTimestampRequestId,"d".repeat(64),template.rows[0].version,template.rows[0].sha256_hex,partnerId,grantedAt,new Date(Date.parse(grantedAt)+86400000).toISOString()]);
 await client.query(
  `insert into consent_records(consent_id,request_id,lead_id,purpose,subject_name_cipher,subject_phone_cipher,subject_phone_hash,
   text_version,template_sha256,text_sha256,text_snapshot_cipher,granted_at,capture_method,verification_method)
   values($1,$2,$3,'client_processing','enc:name','enc:phone','phone-hash',$4,$5,$6,$7,$8,'client_one_time_link','link_possession')`,
  [invalidTimestampConsentId,invalidTimestampRequestId,invalidTimestampLeadId,template.rows[0].version,template.rows[0].sha256_hex,
   crypto.createHash("sha256").update(snapshot,"utf8").digest("hex"),"enc:"+snapshot,grantedAt]);
 const invalidRevokedAt=new Date(Date.parse(grantedAt)-1000).toISOString();
 await client.query("insert into consent_events(consent_id,actor_subject,event_type,created_at) values($1,'client-test','consent.revoked',$2)",
  [invalidTimestampConsentId,invalidRevokedAt]);
 await assert.rejects(
  client.query("update consent_records set status='revoked',revoked_at=$1 where consent_id=$2",[invalidRevokedAt,invalidTimestampConsentId]),
  /consent_records_revoked_at_not_before_granted_at_check/
 );
 await client.query(migration);
 await client.query(timestampGuard);
 const count=await client.query("select count(*)::int count from consent_text_versions");
 assert.equal(count.rows[0].count,4);
});
