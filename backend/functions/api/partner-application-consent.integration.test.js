import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import crypto from "node:crypto";
import pg from "pg";
import { createPostgresRepository } from "./postgres-repository.js";

const connectionString=process.env.TEST_DATABASE_URL;

test("partner application consent snapshot is inserted atomically and immutable",{
 skip:!connectionString
},async t=>{
 const pool=new pg.Pool({connectionString,max:1,ssl:process.env.TEST_DATABASE_SSL==="true"?{rejectUnauthorized:true}:false});
 const client=await pool.connect();
 const schemaName="partner_consent_"+crypto.randomUUID().replaceAll("-","");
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
  create table users(user_id uuid primary key,login_hash text,email_hash text,pending_email_hash text);
  create table partner_applications(
   application_id uuid primary key,name_cipher text not null,contact_cipher text not null,contact_hash text not null,
   email_cipher text,email_hash text,city text not null,role text not null,company_cipher text,comment_cipher text,
   consent_at timestamptz not null,consent_version text not null,status text not null,created_at timestamptz not null,
   reviewed_by text,reviewed_at timestamptz,review_note_cipher text
  );
  create table partner_invitations(invitation_id uuid primary key default gen_random_uuid(),application_id uuid,token_hash text,contact_hash text,expires_at timestamptz,created_by text,created_at timestamptz,consumed_at timestamptz);
  create table audit_log(actor_subject text,action text,entity_type text,entity_id uuid,details jsonb);
 `);
 const migration=await readFile(new URL("../../migrations/20261212_partner_application_consent_registry.sql",import.meta.url),"utf8");
 await client.query(migration);
 const receiptMigration=await readFile(new URL("../../migrations/20261212_partner_application_consent_receipt_nonce.sql",import.meta.url),"utf8");
 await client.query(receiptMigration);
 await client.query("update partner_application_consent_text_versions set active=true where version='partner-application-draft-2026-12-12'");
 client.release();

 const secret="synthetic-partner-consent-test-key";
 const security={
  encrypt:value=>"enc:"+value,
  decrypt:value=>String(value).replace(/^enc:/,""),
  contactHash:value=>crypto.createHmac("sha256",secret).update(String(value).trim().toLowerCase()).digest("hex"),
  hashOpaque:value=>crypto.createHmac("sha256",secret).update(String(value)).digest("hex")
 };
 const repository=createPostgresRepository({pool,security});
 const template=await repository.getPartnerApplicationConsentTemplate();
 assert.equal(template.version,"partner-application-draft-2026-12-12");
 assert.equal(template.templateSha256,crypto.createHash("sha256").update(template.textTemplate,"utf8").digest("hex"));

 const name="Synthetic Applicant",email="synthetic.partner@example.test";
 const snapshot=template.textTemplate.replaceAll("{{SUBJECT_NAME}}",name).replaceAll("{{SUBJECT_EMAIL}}",email);
 const grantedAt=new Date().toISOString();
 const record={
  applicationId:crypto.randomUUID(),name,email,nameCipher:security.encrypt(name),
  contactCipher:security.encrypt("+79990000001"),contactHash:security.contactHash("+79990000001"),
  emailCipher:security.encrypt(email),emailHash:security.contactHash(email),city:"Тестовый город",role:"designer",
  companyCipher:null,commentCipher:null,consentAt:grantedAt,consentVersion:template.version,
  consentTemplateSha256:template.templateSha256,consentTextSnapshot:snapshot,
  consentTextSha256:crypto.createHash("sha256").update(snapshot,"utf8").digest("hex"),
  consentTextSnapshotCipher:security.encrypt(snapshot),consentCaptureMethod:"server_signed_receipt",
  consentReceiptNonce:crypto.randomBytes(32).toString("hex"),
  status:"pending_review",createdAt:grantedAt
 };
 const inserted=await repository.insertApplication(record);
 assert.equal(inserted.applicationId,record.applicationId);
 const evidence=await pool.query("select text_version,template_sha256,text_sha256,text_snapshot_cipher,subject_email_hash,capture_method,checkbox_checked,receipt_nonce from partner_application_consent_records where application_id=$1",[record.applicationId]);
 assert.equal(evidence.rowCount,1);
 assert.equal(evidence.rows[0].text_version,template.version);
 assert.equal(evidence.rows[0].template_sha256,template.templateSha256);
 assert.equal(evidence.rows[0].text_sha256,record.consentTextSha256);
 assert.equal(evidence.rows[0].text_snapshot_cipher,security.encrypt(snapshot));
 assert.equal(evidence.rows[0].subject_email_hash,record.emailHash);
 assert.equal(evidence.rows[0].capture_method,"server_signed_receipt");
 assert.equal(evidence.rows[0].receipt_nonce,record.consentReceiptNonce);
 assert.equal(evidence.rows[0].checkbox_checked,true);
 const application=await pool.query("select consent_at,consent_version from partner_applications where application_id=$1",[record.applicationId]);
 assert.equal(application.rows[0].consent_version,template.version);
 assert.ok(application.rows[0].consent_at);

 const replay=await repository.insertApplication({...record,applicationId:crypto.randomUUID()});
 assert.deepEqual(replay,{consentReceiptConsumed:true});
 const replayCount=await pool.query("select count(*)::int as total from partner_applications");
 assert.equal(replayCount.rows[0].total,1);

 const invalid=await repository.insertApplication({...record,applicationId:crypto.randomUUID(),consentTextSnapshot:"tampered",consentTextSha256:"0".repeat(64)});
 assert.deepEqual(invalid,{consentEvidenceInvalid:true});
 const invalidCount=await pool.query("select count(*)::int as total from partner_applications");
 assert.equal(invalidCount.rows[0].total,1);
 const replay=await repository.insertApplication({...record,applicationId:crypto.randomUUID()});
 assert.deepEqual(replay,{consentReceiptConsumed:true});

 const approved=await repository.reviewApplication(record.applicationId,{
  status:"approved",note:"",reviewerSubject:"synthetic-admin",reviewedAt:new Date().toISOString(),
  allowedPreviousStatuses:["pending_review"]
 });
 assert.equal(approved.status,"approved");
 assert.ok(approved.invitation?.token);
 const invitationRows=await pool.query("select count(*)::int as total from partner_invitations where application_id=$1",[record.applicationId]);
 assert.equal(invitationRows.rows[0].total,1);

 const legacyId=crypto.randomUUID();
 await pool.query(
  "insert into partner_applications(application_id,name_cipher,contact_cipher,contact_hash,email_cipher,email_hash,city,role,consent_at,consent_version,status,created_at) values($1,'enc:Legacy','enc:+79990000002',$2,'enc:legacy@example.test',$3,'Тестовый город','agent',now(),'legacy-paper-v2','pending_review',now())",
  [legacyId,security.contactHash("+79990000002"),security.contactHash("legacy@example.test")]
 );
 await pool.query(
  "insert into partner_application_consent_records(application_id,text_version,template_sha256,text_sha256,text_snapshot_cipher,subject_email_hash,granted_at,capture_method,checkbox_checked) values($1,$2,$3,$4,$5,$6,now(),'separate_checkbox',true)",
  [legacyId,template.version,template.templateSha256,"c".repeat(64),"enc:legacy-paper",security.contactHash("legacy@example.test")]
 );
 const legacyReview=await repository.reviewApplication(legacyId,{
  status:"approved",note:"",reviewerSubject:"synthetic-admin",reviewedAt:new Date().toISOString(),
  allowedPreviousStatuses:["pending_review"]
 });
 assert.equal(legacyReview.consentMissing,true);
 const legacyInvitations=await pool.query("select count(*)::int as total from partner_invitations where application_id=$1",[legacyId]);
 assert.equal(legacyInvitations.rows[0].total,0);

 await assert.rejects(
  pool.query("update partner_application_consent_records set checkbox_checked=false where application_id=$1",[record.applicationId]),
  /PARTNER_APPLICATION_CONSENT_EVIDENCE_IMMUTABLE/
 );
 await assert.rejects(
  pool.query("delete from partner_application_consent_records where application_id=$1",[record.applicationId]),
  /PARTNER_APPLICATION_CONSENT_EVIDENCE_IMMUTABLE/
 );
});
