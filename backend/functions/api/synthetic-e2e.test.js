import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createPostgresRepository } from "./postgres-repository.js";
import { createSecurity, hashPassword, verifyPassword } from "./security.js";
import { applicationAllowedPreviousStatuses } from "./application-workflow.js";
import { leadAllowedPreviousStatuses } from "./lead-workflow.js";

function integrationStore() {
  const apps = new Map(), invitations = new Map(), users = new Map(), partners = new Map(), leads = new Map(), events = [], audits = [];
  let invitationId = 0;
  const client = {
    async query(sql, p = []) {
      sql = String(sql).trim();
      if (/^(BEGIN|COMMIT|ROLLBACK)$/i.test(sql) || sql.includes("pg_advisory_xact_lock")) return { rowCount: 0, rows: [] };
      if (sql.startsWith("select application_id from partner_applications where email_hash=")) { const row=[...apps.values()].find(app=>app.email_hash===p[0] && ["pending_review","approved"].includes(app.status)); return { rowCount:row?1:0, rows:row?[{application_id:row.application_id}]:[] }; }
      if (sql.startsWith("insert into partner_applications")) {
        apps.set(p[0],{application_id:p[0],name_cipher:p[1],contact_cipher:p[2],contact_hash:p[3],email_cipher:p[4],email_hash:p[5],city:p[6],role:p[7],company_cipher:p[8],comment_cipher:p[9],consent_at:p[10],consent_version:p[11],status:p[12],created_at:p[13]});
        return { rowCount: 1, rows: [{ application_id: p[0] }] };
      }
      if (sql.startsWith("select * from partner_applications")) {
        const row = apps.get(p[0]); return { rowCount: row ? 1 : 0, rows: row ? [{ ...row }] : [] };
      }
      if (sql.startsWith("select user_id from users")) {
        const row = [...users.values()].find(user => user.login_hash === p[0] || user.email_hash === p[0]);
        return { rowCount: row ? 1 : 0, rows: row ? [{ user_id: row.user_id }] : [] };
      }
      if (sql.startsWith("select invitation_id from partner_invitations")) {
        const expiryParam = sql.includes("application_id<>") ? p[2] : p[1];
        const row = [...invitations.values()].find(invite => invite.contact_hash === p[0] && !invite.consumed_at && new Date(invite.expires_at) > new Date(expiryParam) && (!sql.includes("application_id<>") || invite.application_id !== p[1]));
        return { rowCount: row ? 1 : 0, rows: row ? [{ invitation_id: row.invitation_id }] : [] };
      }
      if (sql.startsWith("insert into partner_invitations")) {
        invitations.set(p[1], { invitation_id: ++invitationId, application_id: p[0], token_hash: p[1], contact_hash: p[2], expires_at: p[3], consumed_at: null,
          created_by: p[4], created_at: p[5] }); return { rowCount: 1, rows: [] };
      }
      if (sql.startsWith("update partner_applications")) {
        const row = apps.get(p[4]); Object.assign(row, { status: p[0], reviewed_by: p[1], reviewed_at: p[2], review_note_cipher: p[3] }); return { rowCount: 1, rows: [] };
      }
      if (sql.startsWith("select i.invitation_id")) {
        const invite = invitations.get(p[0]);
        if (!invite) return { rowCount: 0, rows: [] };
        const app = apps.get(invite.application_id);
        return { rowCount: 1, rows: [{ ...invite, name_cipher: app.name_cipher, contact_cipher: app.contact_cipher, email_hash: app.email_hash, email_cipher: app.email_cipher, city: app.city, role: app.role, company_cipher: app.company_cipher }] };
      }
      if (sql.startsWith("insert into users")) {
        users.set(p[0], { user_id:p[0], login_hash:p[1], login_cipher:p[2], email_hash:p[1], email_cipher:p[2], password_hash:p[3], role:p[4], partner_id:null, active:true, token_version:0, created_at:p[5] }); return { rowCount:1, rows:[] };
      }
      if (sql.startsWith("insert into partners")) {
        partners.set(p[0], { partner_id:p[0], user_id:p[1], name_cipher:p[2], contact_cipher:p[3], contact_hash:p[4], city:p[5], role:p[6], company_cipher:p[7], status:p[8], referral_code:p[9], created_at:p[10], updated_at:p[10] }); return { rowCount:1, rows:[] };
      }
      if (sql.startsWith("update users set partner_id")) { users.get(p[1]).partner_id=p[0]; return { rowCount:1, rows:[] }; }
      if (sql.startsWith("update partner_invitations set consumed_at")) { const invite=[...invitations.values()].find(item=>item.invitation_id===p[1]); if(invite) invite.consumed_at=p[0]; return { rowCount:invite?1:0, rows:[] }; }
      if (sql.startsWith("insert into user_notifications")) return { rowCount: 0, rows: [] };
      if (sql.startsWith("insert into audit_log")) { audits.push({ sql, params:p }); return { rowCount:1, rows:[] }; }
      if (sql.startsWith("select pg_advisory_xact_lock")) return { rowCount:0, rows:[] };
      if (sql.startsWith("select lead_id from leads")) {
        const prior=[...leads.values()].find(x=>x.phone_hash===p[0] && !["rejected","duplicate","closed"].includes(x.status));
        return { rowCount:prior?1:0, rows:prior?[{lead_id:prior.lead_id}]:[] };
      }
      if (sql.startsWith("insert into leads")) {
        const row={lead_id:p[0],partner_id:p[1],client_name_cipher:p[2],client_phone_cipher:p[3],client_email_cipher:p[4],phone_hash:p[5],city:p[6],object_type:p[7],requested_service:p[8],budget_amount:p[9],consent_at:p[10],consent_version:p[11],referral_token_hash:p[12],status:p[13],duplicate_of:p[14],created_at:p[15],updated_at:p[15]};
        leads.set(p[0],row); return {rowCount:1,rows:[{lead_id:p[0],status:p[13]}]};
      }
      if (sql.startsWith("insert into lead_status_events")) { events.push({ lead_id:p[0],old_status:p[1],new_status:p[2],actor_subject:p[3] }); return {rowCount:1,rows:[]}; }
      if (sql.startsWith("select count(distinct payment_kind)::int as count from commission_payments")) return {rowCount:1,rows:[{count:0}]};
      if (sql.startsWith("select status from leads")) { const row=leads.get(p[0]); return {rowCount:row?1:0,rows:row?[{status:row.status}]:[]}; }
      if (sql.startsWith("update leads set status")) {
        const row=leads.get(p[4]); if(!row || row.status!==p[5]) return {rowCount:0,rows:[]};
        Object.assign(row,{status:p[0],internal_note_cipher:p[1],reviewed_by:p[2],reviewed_at:p[3],updated_at:p[3]});
        return {rowCount:1,rows:[{lead_id:row.lead_id,status:row.status}]};
      }
      throw new Error("Unmocked SQL in integration test: "+sql);
    },
    release() {}
  };
  const pool = {
    async connect(){ return client; },
    async query(sql,p=[]){
      sql=String(sql).trim();
      if(sql.startsWith("insert into partner_applications")){
        apps.set(p[0],{application_id:p[0],name_cipher:p[1],contact_cipher:p[2],contact_hash:p[3],email_cipher:p[4],email_hash:p[5],city:p[6],role:p[7],company_cipher:p[8],comment_cipher:p[9],consent_at:p[10],consent_version:p[11],status:p[12],created_at:p[13]});
        return {rowCount:1,rows:[{application_id:p[0]}]};
      }
      if(sql.startsWith("select partner_id,name_cipher")){const row=partners.get(p[0]);return {rowCount:row?1:0,rows:row?[row]:[]};}
      throw new Error("Unmocked pool SQL: "+sql);
    }
  };
  return { pool, apps, invitations, users, partners, leads, events, audits };
}

test("synthetic end-to-end: partner application -> approval/invite -> activation -> referral -> admin status lifecycle", async () => {
  const store=integrationStore();
  const security=createSecurity({encryptionKey:Buffer.alloc(32,3).toString("base64"),hmacKey:Buffer.alloc(32,4).toString("base64")});
  const repo=createPostgresRepository({pool:store.pool,security,clock:()=>new Date("2026-12-08T00:00:00.000Z")});
  const applicationId=crypto.randomUUID();
  await repo.insertApplication({applicationId,nameCipher:security.encrypt("Synthetic Partner"),contactCipher:security.encrypt("+79990000001"),contactHash:security.contactHash("+79990000001"),emailCipher:security.encrypt("synthetic-partner@example.test"),emailHash:security.contactHash("synthetic-partner@example.test"),city:"Екатеринбург",role:"agent",companyCipher:null,commentCipher:null,consentAt:"2026-12-08T00:00:00.000Z",consentVersion:"test-v1",status:"pending_review",createdAt:"2026-12-08T00:00:00.000Z"});
  const reviewed=await repo.reviewApplication(applicationId,{status:"approved",note:"synthetic test",reviewerSubject:"admin-test",reviewedAt:"2026-12-08T00:00:00.000Z",allowedPreviousStatuses:applicationAllowedPreviousStatuses("approved")});
  assert.equal(reviewed.status,"approved");
  const invitation=reviewed.invitation;
  assert.ok(invitation.token);
  assert.ok([...store.invitations.values()].every(row=>row.token_hash!==invitation.token));
  const password="Synthetic-Test-Password-2026!";
  const activation=await repo.activateInvitation(security.hashOpaque(invitation.token),await hashPassword(password),"2026-12-08T00:01:00.000Z");
  assert.ok(activation.partnerId && activation.userId && activation.referralCode);
  assert.equal(store.users.get(activation.userId).partner_id,activation.partnerId);
  assert.equal(await verifyPassword(password,store.users.get(activation.userId).password_hash),true);
  const invite=[...store.invitations.values()][0];
  assert.ok(invite.consumed_at);
  const profile=await repo.getPartnerProfile(activation.partnerId);
  assert.equal(profile.referralCode,activation.referralCode);
  const leadId=crypto.randomUUID();
  const referral=await repo.insertLead({leadId,partnerId:activation.partnerId,clientNameCipher:security.encrypt("Synthetic Client"),clientPhoneCipher:security.encrypt("+79990000002"),phoneHash:security.contactHash("+79990000002"),city:"Екатеринбург",objectType:"apartment",requestedService:"acceptance",budgetAmount:0,consentAt:"2026-12-08T00:02:00.000Z",consentVersion:"test-v1",referralTokenHash:security.hashOpaque(activation.referralCode),status:"submitted",createdAt:"2026-12-08T00:02:00.000Z"});
  assert.equal(referral.status,"submitted");
  const duplicateId=crypto.randomUUID();
  const duplicate=await repo.insertLead({leadId:duplicateId,partnerId:activation.partnerId,clientNameCipher:security.encrypt("Synthetic Client 2"),clientPhoneCipher:security.encrypt("+79990000002"),phoneHash:security.contactHash("+79990000002"),city:"Екатеринбург",objectType:"apartment",requestedService:"acceptance",budgetAmount:0,consentAt:"2026-12-08T00:03:00.000Z",consentVersion:"test-v1",referralTokenHash:null,status:"submitted",createdAt:"2026-12-08T00:03:00.000Z"});
  assert.equal(duplicate.status,"duplicate_check");
  assert.equal(duplicate.duplicateCandidate,true);
  const sequence=["duplicate_check","approved"];
  let previous="submitted";
  for(const status of sequence){
    const changed=await repo.reviewLead(leadId,{status,note:"synthetic review progression",reviewerSubject:"admin-test",reviewedAt:"2026-12-08T00:04:00.000Z",allowedPreviousStatuses:leadAllowedPreviousStatuses(status)});
    assert.equal(changed.previousStatus,previous);
    assert.equal(changed.status,status);
    previous=status;
  }
  // Post-approval assignment and operational lifecycle are owned by their
  // dedicated company/assignment endpoints, not the administrator review API.
  for(const status of ["transferred","in_progress","contract","paid","reward_due","reward_paid","closed"]){
    const blocked=await repo.reviewLead(leadId,{status,note:"must use dedicated workflow",reviewerSubject:"admin-test",reviewedAt:"2026-12-08T00:05:00.000Z",allowedPreviousStatuses:leadAllowedPreviousStatuses(status)});
    assert.equal(blocked.conflict,true,status+" must not be writable through admin review");
    assert.equal(blocked.currentStatus,"approved");
  }
  assert.equal(store.leads.get(leadId).status,"approved");
  assert.equal(store.events.length,4); // two lead submissions plus the two admin-review transitions
  assert.ok(store.audits.length>=3);
  const reused=await repo.activateInvitation(security.hashOpaque(invitation.token),await hashPassword(password),"2026-12-08T00:05:00.000Z");
  assert.deepEqual(reused,{invalid:true});
});
