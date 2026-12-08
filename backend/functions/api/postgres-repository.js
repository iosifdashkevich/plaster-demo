import crypto from "node:crypto";
import { issuePartnerInvitation, activatePartnerInvitation } from "./partner-onboarding.js";

/**
 * PostgreSQL repository adapter.
 * Pass a pg-compatible Pool and the configured field encryption service.
 * This module does not create connections or read environment secrets itself.
 */
export function createPostgresRepository({ pool, security, clock = () => new Date() }) {
  if (!pool?.connect || !security?.decrypt || !security?.encrypt) throw new Error("REPOSITORY_DEPENDENCIES_REQUIRED");
  const ready = true;
  async function healthCheck() {
    try {
      const result = await pool.query(`select
        to_regclass('public.partner_applications') as applications,
        to_regclass('public.leads') as leads,
        to_regclass('public.users') as users,
        to_regclass('public.auth_sessions') as sessions`);
      const row = result.rows[0];
      return Boolean(row?.applications && row?.leads && row?.users && row?.sessions);
    } catch {
      return false;
    }
  }

  const decryptOrNull = value => value == null ? null : security.decrypt(value);
  const iso = value => value instanceof Date ? value.toISOString() : value;

  async function withTransaction(fn) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try { await client.query("ROLLBACK"); } catch {}
      throw error;
    } finally {
      client.release();
    }
  }

  async function insertApplication(record) {
    const result = await pool.query(
      `insert into partner_applications
       (application_id,name_cipher,contact_cipher,contact_hash,city,role,company_cipher,comment_cipher,consent_at,consent_version,status,created_at)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       returning application_id`,
      [record.applicationId,record.nameCipher,record.contactCipher,record.contactHash,record.city,record.role,
       record.companyCipher,record.commentCipher,record.consentAt,record.consentVersion,record.status,record.createdAt]
    );
    return { applicationId: result.rows[0].application_id };
  }

  async function insertLead(record) {
    return withTransaction(async client => {
      // Serialize referrals with the same keyed phone hash to avoid concurrent duplicate misses.
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [record.phoneHash]);
      const prior = await client.query(
        `select lead_id from leads where phone_hash=$1 and status not in ('rejected','duplicate','closed')
         order by created_at asc limit 1`, [record.phoneHash]
      );
      const duplicateOf = prior.rows[0]?.lead_id ?? null;
      const initialStatus = duplicateOf ? "duplicate_check" : record.status;
      const inserted = await client.query(
        `insert into leads
         (lead_id,partner_id,client_name_cipher,client_phone_cipher,phone_hash,city,object_type,requested_service,budget_amount,
          consent_at,consent_version,referral_token_hash,status,duplicate_of,created_at,updated_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$15)
         returning lead_id,status`,
        [record.leadId,record.partnerId,record.clientNameCipher,record.clientPhoneCipher,record.phoneHash,
         record.city,record.objectType,record.requestedService,record.budgetAmount,record.consentAt,
         record.consentVersion,record.referralTokenHash,initialStatus,duplicateOf,record.createdAt]
      );
      await client.query(
        `insert into lead_status_events(lead_id,old_status,new_status,actor_subject,note_cipher,created_at)
         values ($1,null,$2,$3,null,$4)`,
        [record.leadId,initialStatus,record.partnerId,record.createdAt]
      );
      await client.query(
        `insert into audit_log(actor_subject,action,entity_type,entity_id,details)
         values ($1,$2,$3,$4,$5::jsonb)`,
        [record.partnerId,"lead.submitted","lead",record.leadId,JSON.stringify({ duplicateCandidate: Boolean(duplicateOf), initialStatus, source: "partner_portal" })]
      );
      return { leadId: inserted.rows[0].lead_id, status: inserted.rows[0].status, duplicateCandidate: Boolean(duplicateOf) };
    });
  }

  async function getPartnerProfile(partnerId) {
    const result = await pool.query(
      `select partner_id,name_cipher,city,role,status,referral_code,created_at
       from partners where partner_id=$1 limit 1`,
      [partnerId]
    );
    if (!result.rowCount) return null;
    const row = result.rows[0];
    return {
      partnerId: row.partner_id, name: security.decrypt(row.name_cipher), city: row.city,
      role: row.role, status: row.status, referralCode: row.referral_code, createdAt: iso(row.created_at)
    };
  }

  async function listPartnerLeads(partnerId, { limit, offset }) {
    const [items, count] = await Promise.all([
      pool.query(`select lead_id,city,object_type,requested_service,budget_amount,status,created_at,updated_at
        from leads where partner_id=$1 order by created_at desc limit $2 offset $3`, [partnerId,limit,offset]),
      pool.query("select count(*)::int as total from leads where partner_id=$1", [partnerId])
    ]);
    return { items: items.rows.map(row => ({
      leadId: row.lead_id, city: row.city, objectType: row.object_type, requestedService: row.requested_service,
      budgetAmount: Number(row.budget_amount), status: row.status, createdAt: iso(row.created_at), updatedAt: iso(row.updated_at)
    })), total: count.rows[0].total };
  }

  async function listAdminLeads({ status, limit, offset }) {
    const where = status ? "where l.status=$1" : "";
    const args = status ? [status,limit,offset] : [limit,offset];
    const pageLimit = status ? "$2" : "$1", pageOffset = status ? "$3" : "$2";
    const items = await pool.query(
      `select l.lead_id,l.partner_id,p.name_cipher as partner_name_cipher,l.client_name_cipher,l.client_phone_cipher,
       l.city,l.object_type,l.requested_service,l.budget_amount,l.status,l.consent_at,l.consent_version,l.internal_note_cipher,l.created_at,l.updated_at
       from leads l left join partners p on p.partner_id=l.partner_id ${where}
       order by l.created_at desc limit ${pageLimit} offset ${pageOffset}`, args);
    const countArgs = status ? [status] : [];
    const count = await pool.query(`select count(*)::int as total from leads l ${where}`, countArgs);
    return { items: items.rows.map(row => ({
      leadId: row.lead_id, partnerId: row.partner_id, partnerName: decryptOrNull(row.partner_name_cipher),
      clientName: decryptOrNull(row.client_name_cipher), clientPhone: decryptOrNull(row.client_phone_cipher),
      city: row.city, objectType: row.object_type, requestedService: row.requested_service,
      budgetAmount: Number(row.budget_amount), status: row.status, consentAt: iso(row.consent_at), consentVersion: row.consent_version, internalNote: decryptOrNull(row.internal_note_cipher),
      createdAt: iso(row.created_at), updatedAt: iso(row.updated_at)
    })), total: count.rows[0].total };
  }

  async function reviewLead(leadId, { status, note, reviewerSubject, reviewedAt, allowedPreviousStatuses }) {
    return withTransaction(async client => {
      const locked = await client.query("select status from leads where lead_id=$1 for update", [leadId]);
      if (!locked.rowCount) return null;
      const previousStatus = locked.rows[0].status;
      if (!allowedPreviousStatuses.includes(previousStatus)) return { conflict: true, currentStatus: previousStatus };
      const noteCipher = note ? security.encrypt(note) : null;
      const updated = await client.query(
        `update leads set status=$1,internal_note_cipher=$2,reviewed_by=$3,reviewed_at=$4,updated_at=$4
         where lead_id=$5 and status=$6 returning lead_id,status`,
        [status,noteCipher,reviewerSubject,reviewedAt,leadId,previousStatus]
      );
      if (!updated.rowCount) return { conflict: true, currentStatus: previousStatus };
      await client.query(
        `insert into lead_status_events(lead_id,old_status,new_status,actor_subject,note_cipher,created_at)
         values ($1,$2,$3,$4,$5,$6)`,
        [leadId,previousStatus,status,reviewerSubject,noteCipher,reviewedAt]
      );
      await client.query(
        `insert into audit_log(actor_subject,action,entity_type,entity_id,details)
         values ($1,$2,$3,$4,$5::jsonb)`,
        [reviewerSubject,"lead.status_changed","lead",leadId,JSON.stringify({ from: previousStatus, to: status })]
      );
      return { leadId: updated.rows[0].lead_id, previousStatus, status: updated.rows[0].status };
    });
  }

  async function listApplications({ status, limit, offset }) {
    const where = status ? "where status=$1" : "";
    const args = status ? [status,limit,offset] : [limit,offset];
    const lim = status ? "$2" : "$1", off = status ? "$3" : "$2";
    const rows = await pool.query(
      `select application_id,name_cipher,contact_cipher,city,role,company_cipher,comment_cipher,status,created_at,consent_at,consent_version
       from partner_applications ${where} order by created_at desc limit ${lim} offset ${off}`, args);
    const count = await pool.query(`select count(*)::int as total from partner_applications ${where}`, status ? [status] : []);
    return { items: rows.rows.map(row => ({
      applicationId: row.application_id, name: security.decrypt(row.name_cipher), contact: security.decrypt(row.contact_cipher),
      city: row.city, role: row.role, company: decryptOrNull(row.company_cipher), comment: decryptOrNull(row.comment_cipher),
      status: row.status, createdAt: iso(row.created_at), consentAt: iso(row.consent_at), consentVersion: row.consent_version
    })), total: count.rows[0].total };
  }

  async function reviewApplication(applicationId, { status, note, reviewerSubject, reviewedAt, allowedPreviousStatuses }) {
    return withTransaction(async client => {
      const current = await client.query("select * from partner_applications where application_id=$1 for update", [applicationId]);
      if (!current.rowCount) return null;
      const row = current.rows[0];
      if (!allowedPreviousStatuses.includes(row.status)) return { conflict: true, currentStatus: row.status };
      let invitation = null;
      if (status === "approved") {
        // Serialize approval attempts for the same contact across separate applications.
        await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [row.contact_hash]);
        const existingAccount = await client.query("select user_id from users where email_hash=$1 limit 1", [row.contact_hash]);
        if (existingAccount.rowCount) return { conflict: true, currentStatus: row.status, reason: "CONTACT_ALREADY_REGISTERED" };
        const liveInvitation = await client.query(
          "select invitation_id from partner_invitations where contact_hash=$1 and consumed_at is null and expires_at>$2 limit 1",
          [row.contact_hash, reviewedAt]
        );
        if (liveInvitation.rowCount) return { conflict: true, currentStatus: row.status, reason: "INVITATION_ALREADY_ISSUED" };
        invitation = await issuePartnerInvitation(client, row, { security, reviewerSubject, reviewedAt });
      }
      await client.query(
        `update partner_applications set status=$1,reviewed_by=$2,reviewed_at=$3,review_note_cipher=$4 where application_id=$5`,
        [status,reviewerSubject,reviewedAt,note ? security.encrypt(note) : null,applicationId]);
      await client.query(
        `insert into audit_log(actor_subject,action,entity_type,entity_id,details)
         values ($1,$2,$3,$4,$5::jsonb)`,
        [reviewerSubject,"application.reviewed","partner_application",applicationId,JSON.stringify({ from: row.status, to: status })]);
      return { applicationId, previousStatus: row.status, status, invitation };
    });
  }

  async function reissueInvitation(applicationId, { reviewerSubject, reviewedAt }) {
    return withTransaction(async client => {
      const selected = await client.query("select * from partner_applications where application_id=$1 for update", [applicationId]);
      if (!selected.rowCount) return null;
      const application = selected.rows[0];
      if (application.status !== "approved") return { conflict: true, currentStatus: application.status };
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [application.contact_hash]);
      const existingAccount = await client.query("select user_id from users where email_hash=$1 limit 1", [application.contact_hash]);
      if (existingAccount.rowCount) return { conflict: true, currentStatus: application.status, reason: "CONTACT_ALREADY_REGISTERED" };
      const otherLiveInvitation = await client.query(
        "select invitation_id from partner_invitations where contact_hash=$1 and application_id<>$2 and consumed_at is null and expires_at>$3 limit 1",
        [application.contact_hash, applicationId, reviewedAt]
      );
      if (otherLiveInvitation.rowCount) return { conflict: true, currentStatus: application.status, reason: "INVITATION_ALREADY_ISSUED" };
      await client.query("update partner_invitations set consumed_at=$1 where application_id=$2 and consumed_at is null", [reviewedAt,applicationId]);
      const invitation = await issuePartnerInvitation(client, application, { security, reviewerSubject, reviewedAt });
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,$2,$3,$4,$5::jsonb)", [reviewerSubject,"partner.invitation_reissued","partner_application",applicationId,JSON.stringify({ expiresAt: invitation.expiresAt })]);
      return invitation;
    });
  }
  async function activateInvitation(tokenHash, passwordHash, activatedAt) {
    return withTransaction(async client => {
      return activatePartnerInvitation(client, { tokenHash, passwordHash, activatedAt, security });
    });
  }


  async function createCompany({ companyId, nameCipher, contactCipher, contactHash, passwordHash, createdAt, actorSubject }) {
    return withTransaction(async client => {
      await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [contactHash]);
      const exists = await client.query("select user_id from users where email_hash=$1 limit 1", [contactHash]);
      if (exists.rowCount) return { conflict: true };
      await client.query("insert into companies(company_id,name_cipher,contact_cipher,contact_hash,status,created_at,updated_at) values ($1,$2,$3,$4,'active',$5,$5)",
        [companyId,nameCipher,contactCipher,contactHash,createdAt]);
      await client.query("insert into users(email_hash,email_cipher,password_hash,role,company_id,active,created_at) values ($1,$2,$3,'company',$4,true,$5)",
        [contactHash,contactCipher,passwordHash,companyId,createdAt]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,'company.created','company',$2,$3::jsonb)",
        [actorSubject,companyId,JSON.stringify({ createdAt })]);
      return { companyId };
    });
  }

  async function listCompanies({ limit = 100, offset = 0 } = {}) {
    const result = await pool.query("select company_id,name_cipher,status,created_at from companies order by created_at desc limit $1 offset $2",[limit,offset]);
    return result.rows.map(row => ({ companyId: row.company_id, name: security.decrypt(row.name_cipher), status: row.status, createdAt: iso(row.created_at) }));
  }

  async function assignLeadToCompany(leadId, companyId, { actorSubject, assignedAt }) {
    return withTransaction(async client => {
      const company = await client.query("select company_id from companies where company_id=$1 and status='active' for share",[companyId]);
      if (!company.rowCount) return { invalidCompany: true };
      const lead = await client.query("select status,company_id,partner_id,consent_version,consent_at from leads where lead_id=$1 for update",[leadId]);
      if (!lead.rowCount) return null;
      const row = lead.rows[0];
      if (row.consent_version !== "partner-referral-consent-v2") return { consentInvalid: true, currentStatus: row.status };
      if (row.status !== "approved" || row.company_id) return { conflict: true, currentStatus: row.status };
      await client.query("update leads set company_id=$1,company_assigned_at=$2,status='transferred',updated_at=$2 where lead_id=$3",
        [companyId,assignedAt,leadId]);
      await client.query("insert into lead_status_events(lead_id,old_status,new_status,actor_subject,created_at) values ($1,'approved','transferred',$2,$3)",
        [leadId,actorSubject,assignedAt]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,'lead.company_assigned','lead',$2,$3::jsonb)",
        [actorSubject,leadId,JSON.stringify({ companyId, partnerId: row.partner_id, assignedAt })]);
      return { leadId, companyId, status: "transferred" };
    });
  }

  async function listCompanyLeads(companyId, { status, limit = 25, offset = 0 } = {}) {
    const where = status ? "and l.status=$2" : "";
    const args = status ? [companyId,status,limit,offset] : [companyId,limit,offset];
    const lim = status ? "$3" : "$2", off = status ? "$4" : "$3";
    const rows = await pool.query(`select l.lead_id,l.client_name_cipher,l.client_phone_cipher,l.city,l.object_type,l.requested_service,l.status,l.consent_at,l.consent_version,l.created_at,l.updated_at
      from leads l where l.company_id=$1 ${where} order by l.company_assigned_at desc limit ${lim} offset ${off}`,args);
    const count = await pool.query(`select count(*)::int as total from leads l where l.company_id=$1 ${where}`,status?[companyId,status]:[companyId]);
    return { items: rows.rows.map(row => ({ leadId: row.lead_id, clientName: decryptOrNull(row.client_name_cipher),
      clientPhone: decryptOrNull(row.client_phone_cipher), city: row.city, objectType: row.object_type,
      requestedService: row.requested_service, status: row.status, consentAt: iso(row.consent_at), consentVersion: row.consent_version, createdAt: iso(row.created_at), updatedAt: iso(row.updated_at) })),
      total: count.rows[0].total };
  }

  async function updateCompanyLead(leadId, companyId, { status, note, actorSubject, updatedAt }) {
    return withTransaction(async client => {
      const lead = await client.query("select status from leads where lead_id=$1 and company_id=$2 for update",[leadId,companyId]);
      if (!lead.rowCount) return null; // deliberately indistinguishable from an unassigned lead
      const previousStatus = lead.rows[0].status;
      const allowed = { in_progress: ["transferred"], rejected: ["transferred"], contract: ["in_progress"], paid: ["contract"] };
      if (!(allowed[status] || []).includes(previousStatus)) return { conflict: true, currentStatus: previousStatus };
      const noteCipher = note ? security.encrypt(note) : null;
      await client.query("update leads set status=$1,internal_note_cipher=coalesce($2,internal_note_cipher),company_responded_at=$3,updated_at=$3 where lead_id=$4 and company_id=$5",
        [status,noteCipher,updatedAt,leadId,companyId]);
      await client.query("insert into lead_status_events(lead_id,old_status,new_status,actor_subject,note_cipher,created_at) values ($1,$2,$3,$4,$5,$6)",
        [leadId,previousStatus,status,actorSubject,noteCipher,updatedAt]);
      await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,'company.lead_status_changed','lead',$2,$3::jsonb)",
        [actorSubject,leadId,JSON.stringify({ companyId, from: previousStatus, to: status })]);
      return { leadId, previousStatus, status };
    });
  }

  return { ready, healthCheck, createCompany, listCompanies, assignLeadToCompany, listCompanyLeads, updateCompanyLead, insertApplication, insertLead, getPartnerProfile, listPartnerLeads, listAdminLeads, reviewLead, listApplications, reviewApplication, activateInvitation, reissueInvitation };
}
