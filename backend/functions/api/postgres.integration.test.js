import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import crypto from "node:crypto";
import pg from "pg";
import { createPostgresRepository } from "./postgres-repository.js";
import { createPostgresAuthStores } from "./postgres-auth-store.js";
import { createAuthService } from "./auth.js";
import { createOpaqueSessionToken, hashSessionToken } from "./security.js";

const connectionString = process.env.TEST_DATABASE_URL;
const integration = test("PostgreSQL integration: onboarding, lead dedupe, transitions and partner isolation", { skip: !connectionString }, async t => {
  const pool = new pg.Pool({ connectionString, max: 4, ssl: process.env.TEST_DATABASE_SSL === "true" ? { rejectUnauthorized: true } : false });
  t.after(() => pool.end());

  const schema = await readFile(new URL("../../schema.sql", import.meta.url), "utf8");
  await pool.query(schema);
  const clientConsentMigration = await readFile(new URL("../../migrations/20261212_client_electronic_consent_registry.sql", import.meta.url), "utf8");
  await pool.query(clientConsentMigration);
  const consentTimestampGuardMigration = await readFile(new URL("../../migrations/20261212_consent_revocation_timestamp_guard.sql", import.meta.url), "utf8");
  await pool.query(consentTimestampGuardMigration);
  const consentLegalApprovalGateMigration = await readFile(new URL("../../migrations/20261212_consent_templates_legal_approval_gate.sql", import.meta.url), "utf8");
  await pool.query(consentLegalApprovalGateMigration);
  const singleActiveCompanyConsentMigration = await readFile(new URL("../../migrations/20261212_single_active_company_transfer_consent.sql", import.meta.url), "utf8");
  await pool.query(singleActiveCompanyConsentMigration);
  const inactiveConsentTemplates = await pool.query("select count(*)::int count from consent_text_versions where active=true");
  assert.equal(inactiveConsentTemplates.rows[0].count, 0, "draft consent templates must remain inactive outside explicit test setup");
  // This integration suite uses synthetic data and explicitly enables draft copy only in its isolated test database.
  await pool.query("update consent_text_versions set active=true where version in ('client-processing-v1','company-transfer-v1')");
  const documentRegistryMigration = await readFile(new URL("../../migrations/20261211_document_registry_foundation.sql", import.meta.url), "utf8");
  await pool.query(documentRegistryMigration);
  const documentPublicationMigration = await readFile(new URL("../../migrations/20261218_document_publication_state.sql", import.meta.url), "utf8");
  await pool.query(documentPublicationMigration);
  const documentUploadExpiryMigration = await readFile(new URL("../../migrations/20261218_document_upload_expiry.sql", import.meta.url), "utf8");
  await pool.query(documentUploadExpiryMigration);
  const documentNoScannerMigration = await readFile(new URL("../../migrations/20261220_document_manual_review_without_scanner.sql", import.meta.url), "utf8");
  await pool.query(documentNoScannerMigration);
  const documentAutomaticReleaseMigration = await readFile(new URL("../../migrations/20261221_document_automatic_release_and_access_block.sql", import.meta.url), "utf8");
  await pool.query(documentAutomaticReleaseMigration);
  const documentOrphanCleanupMigration = await readFile(new URL("../../migrations/20261212_document_orphan_cleanup_queue.sql", import.meta.url), "utf8");
  await pool.query(documentOrphanCleanupMigration);
  const partnerSourceAssignmentMigration = await readFile(new URL("../../migrations/20261225_partner_source_document_assignment.sql", import.meta.url), "utf8");
  await pool.query(partnerSourceAssignmentMigration);
  const contractAmountGuardMigration = await readFile(new URL("../../migrations/20261215_lead_contract_amount_guard.sql", import.meta.url), "utf8");
  await pool.query(contractAmountGuardMigration);
  const reportReviewGuardMigration = await readFile(new URL("../../migrations/20261216_company_report_review_guard.sql", import.meta.url), "utf8");
  await pool.query(reportReviewGuardMigration);
  const singleContractBaseMigration = await readFile(new URL("../../migrations/20261224_company_report_single_contract_base_guard.sql", import.meta.url), "utf8");
  await pool.query(singleContractBaseMigration);
  const platformRemainderMigration = await readFile(new URL("../../migrations/20261210_platform_remainder_commission.sql", import.meta.url), "utf8");
  const partnerInstallmentSequenceMigration = await readFile(new URL("../../migrations/20261217_partner_installment_sequence_guard.sql", import.meta.url), "utf8");
  const commissionPayoutIntegrityMigration = await readFile(new URL("../../migrations/20261219_commission_payout_integrity_guard.sql", import.meta.url), "utf8");
  const commissionPayoutActualDateMigration = await readFile(new URL("../../migrations/20261223_commission_payout_actual_date_guard.sql", import.meta.url), "utf8");
  const commissionTermsCompanyReportLockMigration = await readFile(new URL("../../migrations/20261226_commission_terms_lock_after_company_report.sql", import.meta.url), "utf8");
  const companyCommissionSettlementMigration = await readFile(new URL("../../migrations/20261229_company_commission_settlement_ledgers.sql", import.meta.url), "utf8");
  const removeCustomerAdvanceGateMigration = await readFile(new URL("../../migrations/20261230_remove_customer_advance_commission_gate.sql", import.meta.url), "utf8");
  const commissionPoolPolicyMigration = await readFile(new URL("../../migrations/20261231_commission_pool_5_8.sql", import.meta.url), "utf8");
  await pool.query("TRUNCATE document_audit_events, document_versions, documents, api_rate_limits, auth_sessions, partner_invitations, lead_status_events, rewards, audit_log, leads, partners, users, partner_applications RESTART IDENTITY CASCADE");

  const security = {
    encrypt: value => value == null ? null : "enc:" + Buffer.from(String(value)).toString("base64"),
    decrypt: value => value == null ? null : Buffer.from(String(value).slice(4), "base64").toString("utf8"),
    hashOpaque: value => crypto.createHash("sha256").update(value).digest("hex"),
    contactHash: value => "test-contact-hash:" + value
  };
  const repository = createPostgresRepository({ pool, security });
  assert.equal(await repository.healthCheck(), true);
  const now = new Date().toISOString();
  const paymentDate = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Moscow" }).format(new Date());
  const pastPaymentDate = new Date(Date.parse(paymentDate+"T12:00:00Z")-86400000).toISOString().slice(0,10);
  const applicationId = crypto.randomUUID();
  await repository.insertApplication({
    applicationId, nameCipher: security.encrypt("Synthetic Partner"), contactCipher: security.encrypt("+79990000001"),
    contactHash: security.contactHash("+79990000001"), emailCipher: security.encrypt("synthetic@example.test"), emailHash: security.contactHash("synthetic@example.test"), city: "Екатеринбург", role: "agent", companyCipher: null,
    commentCipher: null, consentAt: now, consentVersion: "integration-test-v1", status: "pending_review", createdAt: now
  });
  const reviewed = await repository.reviewApplication(applicationId, {
    status: "approved", note: "", reviewerSubject: "integration-admin", reviewedAt: now,
    allowedPreviousStatuses: ["pending_review"]
  });
  assert.equal(reviewed.status, "approved");
  assert.ok(reviewed.invitation.token);

  // A second application with the same contact must not get a parallel live invite.
  const competingApplicationId = crypto.randomUUID();
  await repository.insertApplication({
    applicationId: competingApplicationId, nameCipher: security.encrypt("Synthetic Competing Partner"),
    contactCipher: security.encrypt("+79990000001"), contactHash: security.contactHash("+79990000001"),
    emailCipher: security.encrypt("synthetic-competing@example.test"), emailHash: security.contactHash("synthetic-competing@example.test"), city: "Екатеринбург", role: "agent", companyCipher: null, commentCipher: null,
    consentAt: now, consentVersion: "integration-test-v1", status: "pending_review", createdAt: now
  });
  const competingApproval = await repository.reviewApplication(competingApplicationId, {
    status: "approved", note: "", reviewerSubject: "integration-admin", reviewedAt: now,
    allowedPreviousStatuses: ["pending_review"]
  });
  assert.equal(competingApproval.conflict, true);
  assert.equal(competingApproval.reason, "INVITATION_ALREADY_ISSUED");
  const competingStatus = await pool.query("select status from partner_applications where application_id=$1", [competingApplicationId]);
  assert.equal(competingStatus.rows[0].status, "pending_review");

  // Race two independent admin approvals for a new contact: only one invitation may be active.
  const raceContactHash = "synthetic-race-contact-hash";
  const raceApplicationIds = [crypto.randomUUID(), crypto.randomUUID()];
  for (const raceId of raceApplicationIds) {
    await repository.insertApplication({
      applicationId: raceId, nameCipher: security.encrypt("Synthetic Race Applicant"),
      contactCipher: security.encrypt("+79990000002"), contactHash: raceContactHash,
      emailCipher: security.encrypt("race-" + raceId + "@example.test"), emailHash: security.contactHash("race-" + raceId + "@example.test"), city: "Екатеринбург", role: "agent", companyCipher: null, commentCipher: null,
      consentAt: now, consentVersion: "integration-test-v1", status: "pending_review", createdAt: now
    });
  }
  const raceResults = await Promise.all(raceApplicationIds.map(raceId => repository.reviewApplication(raceId, {
    status: "approved", note: "", reviewerSubject: "integration-admin", reviewedAt: now,
    allowedPreviousStatuses: ["pending_review"]
  })));
  assert.equal(raceResults.filter(result => result.status === "approved").length, 1);
  assert.equal(raceResults.filter(result => result.reason === "INVITATION_ALREADY_ISSUED").length, 1);
  const raceInvites = await pool.query("select count(*)::int as count from partner_invitations where contact_hash=$1 and consumed_at is null", [raceContactHash]);
  assert.equal(raceInvites.rows[0].count, 1);

  const activated = await repository.activateInvitation(security.hashOpaque(reviewed.invitation.token), "test-password-hash", now);
  assert.ok(activated.partnerId);
  assert.equal(activated.contact, "+79990000001");
  assert.equal(activated.email, "synthetic@example.test");
  const profile = await repository.getPartnerProfile(activated.partnerId);
  assert.equal(profile.name, "Synthetic Partner");
  assert.equal(profile.status, "active");

  // Reapplying with the same login contact must not issue an unusable second invite.
  const duplicateApplicationId = crypto.randomUUID();
  const duplicateApplication = await repository.insertApplication({
    applicationId: duplicateApplicationId, nameCipher: security.encrypt("Synthetic Partner Duplicate"),
    contactCipher: security.encrypt("+79990000001"), contactHash: security.contactHash("+79990000001"),
    emailCipher: security.encrypt("synthetic@example.test"), emailHash: security.contactHash("synthetic@example.test"), city: "Екатеринбург", role: "agent", companyCipher: null, commentCipher: null,
    consentAt: now, consentVersion: "integration-test-v1", status: "pending_review", createdAt: now
  });
  assert.equal(duplicateApplication.conflict, true, "an email already used by an active account must be rejected at application intake");
  const duplicateApplicationStatus = await pool.query("select count(*)::int as count from partner_applications where application_id=$1", [duplicateApplicationId]);
  assert.equal(duplicateApplicationStatus.rows[0].count, 0);

  const leadId = crypto.randomUUID();
  const leadRecord = {
    leadId, partnerId: activated.partnerId, clientNameCipher: security.encrypt("Synthetic Client"),
    clientPhoneCipher: security.encrypt("+70000000001"), phoneHash: "synthetic-client-phone-hash",
    city: "Екатеринбург", objectType: "apartment", requestedService: "acceptance", budgetAmount: 0,
    consentAt: now, consentVersion: "partner-referral-consent-v2", referralTokenHash: null, status: "submitted", createdAt: now
  };
  const first = await repository.insertLead(leadRecord);
  assert.equal(first.status, "submitted");
  assert.equal(first.duplicateCandidate, false);

  const approvedLead = await repository.reviewLead(leadId, {
    status: "approved", note: "Synthetic test review", reviewerSubject: "integration-admin",
    reviewedAt: new Date(Date.parse(now) + 1000).toISOString(), allowedPreviousStatuses: ["submitted"]
  });

  assert.equal(approvedLead.status, "approved");

  // Company tenant: only explicitly assigned leads are visible and actionable.
  const companyId = crypto.randomUUID();
  const companyCreated = await repository.createCompany({
    companyId, nameCipher: security.encrypt("Synthetic Construction Company"),
    contactCipher: security.encrypt("company@example.test"), contactHash: security.contactHash("company@example.test"), companyPhoneCipher: security.encrypt("+79990000003"),
    passwordHash: "synthetic-scrypt-hash", createdAt: now, actorSubject: "integration-admin"
  });
  assert.equal(companyCreated.companyId, companyId);
  const authStores = createPostgresAuthStores({ pool, security });
  const companyUser = await authStores.users.getById((await pool.query("select user_id from users where company_id=$1",[companyId])).rows[0].user_id);
  assert.equal(companyUser.role, "company");
  assert.equal(companyUser.companyId, companyId);
  assert.equal(companyUser.status, "active");

  const pendingAssignment = await repository.assignLeadToCompany(leadId, companyId, {
    actorSubject: "integration-admin", assignedAt: new Date(Date.parse(now) + 1900).toISOString()
  });
  assert.deepEqual(pendingAssignment, { representativeUnverified: true });
  const verification = await repository.updateCompanyRepresentativeVerification({
    companyId, status: "verified", noteCipher: security.encrypt("Synthetic integration verification"),
    actorSubject: "integration-admin", verifiedAt: new Date(Date.parse(now) + 1950).toISOString()
  });
  assert.equal(verification.status, "verified");

  // A verified company must lose access immediately when its legal or representative
  // profile changes. Exercise the real PostgreSQL transaction, not only a mocked route.
  const profileUpdate = await repository.updateCompanyProfile({
    companyId,
    companyProfile: {
      inn: "7700000001", ogrn: "1027700000000", kpp: "770001001",
      fullNameCipher: security.encrypt("Synthetic Updated Construction Company"),
      legalAddressCipher: security.encrypt("Synthetic legal address"),
      registryStatus: "active", registrationDate: "2020-01-01",
      okved: "43.39", registryCheckedAt: new Date(Date.parse(now) + 1960).toISOString(),
      registrySource: "synthetic-integration",
      representativeNameCipher: security.encrypt("Synthetic New Representative"),
      representativePositionCipher: security.encrypt("Director"),
      companyPhoneCipher: security.encrypt("+70000000002")
    },
    actorSubject: "integration-admin",
    updatedAt: new Date(Date.parse(now) + 1960).toISOString()
  });
  assert.equal(profileUpdate.companyId, companyId);
  const updatedProfile = await repository.getCompanyProfile(companyId);
  assert.equal(updatedProfile.representativeVerificationStatus, "pending");
  assert.equal(updatedProfile.representativeVerifiedAt, null);
  const assignmentAfterProfileChange = await repository.assignLeadToCompany(leadId, companyId, {
    actorSubject: "integration-admin", assignedAt: new Date(Date.parse(now) + 1970).toISOString()
  });
  assert.deepEqual(assignmentAfterProfileChange, { representativeUnverified: true });

  const reVerification = await repository.updateCompanyRepresentativeVerification({
    companyId, status: "verified", noteCipher: security.encrypt("Synthetic re-verification after profile change"),
    actorSubject: "integration-admin", verifiedAt: new Date(Date.parse(now) + 1980).toISOString()
  });
  assert.equal(reVerification.status, "verified");

  // Real PostgreSQL notification isolation: one account cannot list or mark another
  // account's notification, even when it knows the notification UUID.
  const partnerUserRow = await pool.query("select user_id from users where partner_id=$1 and role='partner' and active=true", [activated.partnerId]);
  assert.equal(partnerUserRow.rowCount, 1);
  const partnerUserId = partnerUserRow.rows[0].user_id;
  // A partner may have multiple active staff accounts; archived/inactive accounts must never receive new notices.
  const secondaryPartnerUserId = crypto.randomUUID();
  const inactivePartnerUserId = crypto.randomUUID();
  await pool.query(
    `insert into users(user_id,login_hash,login_cipher,email_hash,email_cipher,password_hash,role,partner_id,active)
     values ($1,$2,$3,null,null,$4,'partner',$6,true),($5,$7,$8,null,null,$9,'partner',$6,false)`,
    [secondaryPartnerUserId,"synthetic-secondary-partner-user","secondary@example.test","synthetic-password-hash",
     inactivePartnerUserId,activated.partnerId,"synthetic-inactive-partner-user","inactive@example.test","synthetic-password-hash"]
  );
  const notificationId = await repository.createNotification({
    recipientUserId: partnerUserId, recipientRole: "partner", eventType: "integration.test",
    title: "Synthetic notification", body: "PostgreSQL recipient isolation test",
    entityType: "lead", entityId: leadId, actionPath: "/partner/leads",
    dedupeKey: "integration.notification:" + partnerUserId, createdAt: now
  });
  assert.ok(notificationId);
  const duplicateNotificationId=await repository.createNotification({
    recipientUserId:partnerUserId,recipientRole:"partner",eventType:"integration.test",
    title:"Duplicate must be ignored",body:"This duplicate must not create another row",
    entityType:"lead",entityId:leadId,actionPath:"/partner/leads",
    dedupeKey:"integration.notification:"+partnerUserId,createdAt:now
  });
  assert.equal(duplicateNotificationId,null);
  const partnerNotifications = await repository.listNotifications(partnerUserId, { limit: 10, offset: 0 });
  assert.ok(partnerNotifications.total >= 1);
  assert.equal(partnerNotifications.items.some(item => item.notificationId === notificationId), true);
  assert.equal(partnerNotifications.items.filter(item=>item.eventType==="integration.test").length,1);
  const companyNotifications = await repository.listNotifications(companyUser.userId, { limit: 10, offset: 0 });
  assert.equal(companyNotifications.total, 0);
  assert.equal(await repository.markNotificationRead(companyUser.userId, notificationId, now), null);
  const unreadBeforeForeignBulkRead = (await repository.listNotifications(partnerUserId, { limit: 10, offset: 0 })).unreadCount;
  assert.ok(unreadBeforeForeignBulkRead >= 1);
  assert.deepEqual(await repository.markAllNotificationsRead(companyUser.userId, now), { updated: 0 });
  assert.equal((await repository.listNotifications(partnerUserId, { limit: 10, offset: 0 })).unreadCount, unreadBeforeForeignBulkRead);
  assert.equal((await repository.listNotifications(inactivePartnerUserId,{limit:10,offset:0})).total,0);
  const ownRead=await repository.markNotificationRead(partnerUserId,notificationId,now);
  assert.ok(ownRead?.readAt);
  assert.equal((await repository.markNotificationRead(partnerUserId,notificationId,new Date(Date.parse(now)+5000).toISOString())).readAt,ownRead.readAt);
  const clearance = await repository.saveLeadContractClearance(leadId, {
    platformContractNumber: "PL-TEST-001", platformContractDate: now.slice(0,10),
    partnerContractNumber: "PT-TEST-001", partnerContractDate: now.slice(0,10),
    actorSubject: "integration-admin", recordedAt: new Date(Date.parse(now) + 1500).toISOString()
  });
  assert.equal(clearance.contractsRecorded, true);
  // Execute the real production migrations after an unpaid lead exists. Commission
  // terms stay blocked until the complete settlement schema and 5-8% policy are ready.
  await pool.query(platformRemainderMigration);
  await pool.query(partnerInstallmentSequenceMigration);
  await pool.query(commissionPayoutIntegrityMigration);
  await pool.query(commissionPayoutActualDateMigration);
  await pool.query(commissionTermsCompanyReportLockMigration);
  await pool.query(companyCommissionSettlementMigration);
  await pool.query(removeCustomerAdvanceGateMigration);
  const prePolicyTerms = await repository.saveCommissionTerms(leadId, {
    estimateAmount: 100000, totalPoolPercent: 6, partnerPercent: 2,
    companyId, actorSubject: "integration-admin",
    confirmedAt: new Date(Date.parse(now) + 1600).toISOString()
  });
  assert.deepEqual(prePolicyTerms,{conflict:true,reason:"COMMISSION_SETTLEMENT_NOT_MIGRATED"});
  const prePolicySettlement = await repository.recordCompanyCommissionReceipt({
    leadId:crypto.randomUUID(),amount:1,paymentDate:now.slice(0,10),
    referenceCipher:security.encrypt("pre-policy-migration"),
    referenceHash:security.hashOpaque("pre-policy-migration"),
    actorSubject:"integration-admin",recordedAt:now
  });
  assert.equal(prePolicySettlement.conflict,true);
  assert.equal(prePolicySettlement.reason,"COMMISSION_SETTLEMENT_NOT_MIGRATED",
    "new settlement operations must remain closed until the 5-8% policy constraint is validated");
  await pool.query(commissionPoolPolicyMigration);
  const commissionTerms = await repository.saveCommissionTerms(leadId, {
    estimateAmount: 100000, totalPoolPercent: 6, partnerPercent: 2,
    companyId, actorSubject: "integration-admin",
    confirmedAt: new Date(Date.parse(now) + 1600).toISOString()
  });
  assert.equal(commissionTerms.partnerAmount, 2000);
  assert.equal(commissionTerms.customerAdvanceRequired,0);
  assert.equal(commissionTerms.contractSignedAt,null);
  assert.equal(commissionTerms.objectAcceptedAt,null);
  await assert.rejects(
    pool.query("update leads set contract_amount=99999 where lead_id=$1",[leadId]),
    /LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE/
  );
  const canonicalContract=await pool.query("select contract_amount from leads where lead_id=$1",[leadId]);
  assert.equal(Number(canonicalContract.rows[0].contract_amount),100000,
    "direct SQL cannot detach the contract amount from the approved estimate");
  const migratedUnpaidTerms = await pool.query("select platform_percent,admin_amount,partner_amount from deal_commission_terms where lead_id=$1",[leadId]);
  assert.equal(Number(migratedUnpaidTerms.rows[0].platform_percent),4);
  assert.equal(Number(migratedUnpaidTerms.rows[0].admin_amount),4000);
  assert.equal(Number(migratedUnpaidTerms.rows[0].partner_amount),2000);
  // Company report facts lock an already-approved commission base; no customer
  // payment or contract milestone is needed for the new model.
  const chronologyLeadId=crypto.randomUUID();
  await repository.insertLead({
    leadId:chronologyLeadId,partnerId:activated.partnerId,clientNameCipher:security.encrypt("Report Lock Test Client"),
    clientPhoneCipher:security.encrypt("+70000000002"),phoneHash:"synthetic-report-lock-phone-hash",
    city:"Москва",objectType:"apartment",requestedService:"renovation",budgetAmount:0,
    consentAt:now,consentVersion:"partner-referral-consent-v2",referralTokenHash:null,status:"submitted",
    createdAt:new Date(Date.parse(now)+3000).toISOString()
  });
  const chronologyApproved=await repository.reviewLead(chronologyLeadId,{
    status:"approved",note:"Report lock integration test",reviewerSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+3100).toISOString(),allowedPreviousStatuses:["submitted"]
  });
  assert.equal(chronologyApproved.status,"approved");
  await repository.saveCommissionTerms(chronologyLeadId,{
    estimateAmount:50000,totalPoolPercent:6,partnerPercent:2,companyId,
    actorSubject:"integration-admin",confirmedAt:new Date(Date.parse(now)+3200).toISOString()
  });
  // Isolate the company-report lock from payments and milestones: this lead has neither.
  const reportOnlyLockClient=await pool.connect();
  try {
    await reportOnlyLockClient.query("BEGIN");
    await reportOnlyLockClient.query("update leads set company_id=$1,status='transferred' where lead_id=$2",[companyId,chronologyLeadId]);
    await reportOnlyLockClient.query(
      `insert into company_deal_reports(lead_id,company_id,partner_id,estimate_amount,contract_amount,created_at)
       values($1,$2,$3,50000,50000,now())`,
      [chronologyLeadId,companyId,activated.partnerId]
    );
    await assert.rejects(
      reportOnlyLockClient.query("update deal_commission_terms set partner_percent=3 where lead_id=$1",[chronologyLeadId]),
      /COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT/,
      "company financial report alone must freeze the approved commission terms"
    );
  } finally {
    await reportOnlyLockClient.query("ROLLBACK");
    reportOnlyLockClient.release();
  }

  // Partner commission projection must expose only that partner's approved amount and milestones.
  const partnerCommission = await repository.getPartnerCommission(activated.partnerId);
  const partnerCommissionForLead = partnerCommission.find(item => item.leadId === leadId);
  assert.ok(partnerCommissionForLead);
  assert.equal(partnerCommissionForLead.partnerCommission, 2000);
  for (const secretField of ["totalPoolPercent", "platformPercent", "adminPercent", "adminAmount", "adminCommission", "adminResidual", "partnerPercent", "partner_percent"]) {
    assert.equal(Object.hasOwn(partnerCommissionForLead, secretField), false, "partner commission must not expose " + secretField);
  }
  assert.deepEqual(await repository.getPartnerCommission(crypto.randomUUID()), []);
  // Synthetic independent email-OTP evidence exercises the positive repository path.
  // The production client flow currently records link possession only and therefore stays blocked.
  const consentGrantedAt=new Date(Date.parse(now)+1990).toISOString();
  const consentCreatedAt=new Date(Date.parse(now)+1985).toISOString();
  const consentExpiresAt=new Date(Date.parse(now)+86400000).toISOString();
  const leadEvidence=(await pool.query(
    "select client_name_cipher,client_phone_cipher,client_email_cipher,phone_hash from leads where lead_id=$1",[leadId]
  )).rows[0];
  const companyEvidence=(await pool.query(
    "select company_id,full_name_cipher,name_cipher,inn,legal_address_cipher from companies where company_id=$1",[companyId]
  )).rows[0];
  const clientName=security.decrypt(leadEvidence.client_name_cipher);
  const companySnapshot={
    companyId:companyEvidence.company_id,
    name:security.decrypt(companyEvidence.full_name_cipher)||security.decrypt(companyEvidence.name_cipher),
    inn:companyEvidence.inn,
    address:security.decrypt(companyEvidence.legal_address_cipher),
    privacyPolicyUrl:"https://synthetic.example/privacy"
  };
  const processingTemplate=(await pool.query(
    "select version,sha256_hex,text_content from consent_text_versions where purpose='client_processing' and active=true"
  )).rows[0];
  const transferTemplate=(await pool.query(
    "select version,sha256_hex,text_content from consent_text_versions where purpose='company_transfer' and active=true"
  )).rows[0];
  const processingText=processingTemplate.text_content.replace("{{SUBJECT_NAME}}",clientName);
  const transferText=transferTemplate.text_content
    .replace("{{SUBJECT_NAME}}",clientName)
    .replace("{{COMPANY_NAME}}",companySnapshot.name)
    .replace("{{COMPANY_INN}}",companySnapshot.inn)
    .replace("{{COMPANY_ADDRESS}}",companySnapshot.address)
    .replace("{{COMPANY_PRIVACY_URL}}",companySnapshot.privacyPolicyUrl);
  const processingRequestId=crypto.randomUUID(),transferRequestId=crypto.randomUUID();
  const processingConsentId=crypto.randomUUID(),transferConsentId=crypto.randomUUID();
  const processingTokenHash=crypto.createHash("sha256").update("synthetic-processing-request").digest("hex");
  const transferTokenHash=crypto.createHash("sha256").update("synthetic-transfer-request").digest("hex");
  await pool.query(
    "insert into consent_requests(request_id,token_hash,purpose,text_version,template_sha256,partner_id,created_by,created_at,expires_at,consumed_at) values($1,$2,'client_processing',$3,$4,$5,'synthetic-client',$6,$7,$8)",
    [processingRequestId,processingTokenHash,processingTemplate.version,processingTemplate.sha256_hex,activated.partnerId,consentCreatedAt,consentExpiresAt,consentGrantedAt]
  );
  await pool.query(
    "insert into consent_requests(request_id,token_hash,purpose,text_version,template_sha256,lead_id,company_id,company_snapshot,created_by,created_at,expires_at,consumed_at) values($1,$2,'company_transfer',$3,$4,$5,$6,$7::jsonb,'synthetic-client',$8,$9,$10)",
    [transferRequestId,transferTokenHash,transferTemplate.version,transferTemplate.sha256_hex,leadId,companyId,JSON.stringify(companySnapshot),consentCreatedAt,consentExpiresAt,consentGrantedAt]
  );
  await pool.query(
    "insert into consent_records(consent_id,request_id,lead_id,purpose,subject_name_cipher,subject_phone_cipher,subject_email_cipher,subject_phone_hash,text_version,template_sha256,text_sha256,text_snapshot_cipher,granted_at,capture_method,verification_method,status) values($1,$2,$3,'client_processing',$4,$5,$6,$7,$8,$9,$10,$11,$12,'client_one_time_link','email_otp','active')",
    [processingConsentId,processingRequestId,leadId,leadEvidence.client_name_cipher,leadEvidence.client_phone_cipher,leadEvidence.client_email_cipher,leadEvidence.phone_hash,
     processingTemplate.version,processingTemplate.sha256_hex,crypto.createHash("sha256").update(processingText,"utf8").digest("hex"),security.encrypt(processingText),consentGrantedAt]
  );
  await pool.query(
    "insert into consent_records(consent_id,request_id,lead_id,purpose,company_id,company_snapshot,subject_name_cipher,subject_phone_cipher,subject_email_cipher,subject_phone_hash,text_version,template_sha256,text_sha256,text_snapshot_cipher,granted_at,capture_method,verification_method,status) values($1,$2,$3,'company_transfer',$4,$5::jsonb,$6,$7,$8,$9,$10,$11,$12,$13,$14,'client_one_time_link','email_otp','active')",
    [transferConsentId,transferRequestId,leadId,companyId,JSON.stringify(companySnapshot),leadEvidence.client_name_cipher,leadEvidence.client_phone_cipher,leadEvidence.client_email_cipher,leadEvidence.phone_hash,
     transferTemplate.version,transferTemplate.sha256_hex,crypto.createHash("sha256").update(transferText,"utf8").digest("hex"),security.encrypt(transferText),consentGrantedAt]
  );
  await pool.query(
    "insert into consent_events(consent_id,actor_subject,event_type,details,created_at) values($1,'synthetic-client','consent.granted',$2::jsonb,$3),($4,'synthetic-client','consent.granted',$5::jsonb,$3)",
    [processingConsentId,JSON.stringify({purpose:"client_processing",verificationMethod:"email_otp",testOnly:true}),consentGrantedAt,
     transferConsentId,JSON.stringify({purpose:"company_transfer",companyId,verificationMethod:"email_otp",testOnly:true})]
  );
  await pool.query(
    "insert into consent_revocation_credentials(consent_id,token_hash,created_at) values($1,$2,$3),($4,$5,$3)",
    [processingConsentId,crypto.createHash("sha256").update("synthetic-processing-revocation").digest("hex"),consentGrantedAt,
     transferConsentId,crypto.createHash("sha256").update("synthetic-transfer-revocation").digest("hex")]
  );


  const preAssignmentPartnerDocumentId=crypto.randomUUID(),preAssignmentPartnerVersionId=crypto.randomUUID();
  const preAssignmentPartnerDocument=await repository.createDocumentUploadIntent({
    documentId:preAssignmentPartnerDocumentId,versionId:preAssignmentPartnerVersionId,leadId,
    partnerId:activated.partnerId,companyId:null,category:"partner_source_material",
    audience:"assigned_parties_and_admin",title:"Материалы до назначения компании",
    filename:"pre-assignment.pdf",contentType:"application/pdf",contentLength:2048,
    storageKey:`quarantine/${preAssignmentPartnerDocumentId}/${preAssignmentPartnerVersionId}`,
    uploadExpiresAt:new Date(Date.parse(now)+3600000).toISOString(),actorRole:"partner",
    actorUserId:"synthetic-pre-assignment-uploader",createdAt:new Date(Date.parse(now)+1900).toISOString()
  });
  assert.equal(preAssignmentPartnerDocument.created,true);
  const assigned = await repository.assignLeadToCompany(leadId, companyId, {
    actorSubject: "integration-admin", assignedAt: new Date(Date.parse(now) + 2000).toISOString()
  });
  assert.equal(assigned.status, "transferred");
  const preAssignmentLinkedDocument=await pool.query(
    "select company_id from documents where document_id=$1",[preAssignmentPartnerDocumentId]);
  assert.equal(preAssignmentLinkedDocument.rows[0].company_id,companyId,
    "partner source material uploaded before assignment must be linked to the company during assignment");
  const assignmentAudit=await pool.query(
    "select action from document_audit_events where document_id=$1 and action='document.assigned_company_linked'",
    [preAssignmentPartnerDocumentId]);
  assert.equal(assignmentAudit.rowCount,1);

  // Document registry: real PostgreSQL tenant isolation, latest-version DTOs and
  // deliberate omission of private storage/hash/review fields.
  const partnerDocumentId = crypto.randomUUID();
  const companyDocumentId = crypto.randomUUID();
  const profileDocumentId = crypto.randomUUID();
  const platformAgreementDocumentId = crypto.randomUUID();
  const documentVersionIds = [crypto.randomUUID(),crypto.randomUUID(),crypto.randomUUID(),crypto.randomUUID()];
  await pool.query(
    `insert into documents(document_id,lead_id,partner_id,company_id,category,audience,title,created_by)
     values ($1,$4,$5,null,'partner_source_material','partner_and_admin','Материалы клиента','partner-session'),
            ($2,$4,$5,$6,'company_estimate','company_and_admin','Утверждённая смета','company-session'),
            ($3,null,null,$6,'company_registration','company_and_admin','Регистрационные документы','company-session'),
            ($7,null,null,$6,'platform_company_contract','company_and_admin','Договор с платформой','company-session')`,
    [partnerDocumentId,companyDocumentId,profileDocumentId,leadId,activated.partnerId,companyId,platformAgreementDocumentId]
  );
  for (const [index,documentId] of [partnerDocumentId,companyDocumentId,profileDocumentId,platformAgreementDocumentId].entries()) {
    await pool.query(
      `insert into document_versions(document_version_id,document_id,version_number,storage_key,
        original_filename,detected_mime_type,byte_size,sha256_hex,uploaded_by)
       values ($1,$2,1,$3,$4,'application/pdf',2048,$5,$6)`,
      [documentVersionIds[index],documentId,"private/object/"+documentId,"synthetic-"+index+".pdf",
       crypto.createHash("sha256").update("synthetic-document-"+index).digest("hex"),"synthetic-uploader"]
    );
  }

  await pool.query(
    `insert into document_versions(document_id,version_number,storage_key,original_filename,
      detected_mime_type,byte_size,sha256_hex,upload_status,uploaded_by,uploaded_at)
     values ($1,2,$2,'synthetic-latest.pdf','application/pdf',3072,$3,'uploaded','synthetic-uploader',$4)`,
    [partnerDocumentId,"private/object/"+partnerDocumentId+"/v2",
      crypto.createHash("sha256").update("synthetic-document-latest").digest("hex"),now]
  );
  const legacySharedDocumentId=crypto.randomUUID();
  await pool.query(
    `insert into documents(document_id,lead_id,partner_id,company_id,category,audience,title,created_by)
     values($1,$2,$3,null,'partner_source_material','assigned_parties_and_admin','Старые материалы партнёра','legacy-partner')`,
    [legacySharedDocumentId,leadId,activated.partnerId]
  );
  await pool.query(
    `insert into document_versions(document_id,version_number,storage_key,original_filename,
      detected_mime_type,byte_size,sha256_hex,uploaded_by)
     values($1,1,$2,'legacy-shared.pdf','application/pdf',2048,$3,'legacy-partner')`,
    [legacySharedDocumentId,"quarantine/"+legacySharedDocumentId+"/legacy-v1",
      crypto.createHash("sha256").update("legacy-shared-document").digest("hex")]
  );

  // Reapplying the foundation migration must preserve metadata; the later assignment
  // migration then safely backfills explicitly shared partner documents.
  await pool.query(documentRegistryMigration);
  await pool.query(partnerSourceAssignmentMigration);
  const legacyLinkedDocument=await pool.query("select company_id from documents where document_id=$1",[legacySharedDocumentId]);
  assert.equal(legacyLinkedDocument.rows[0].company_id,companyId);
  const legacyLinkAudit=await pool.query(
    "select 1 from document_audit_events where document_id=$1 and action='document.assigned_company_linked'",
    [legacySharedDocumentId]);
  assert.equal(legacyLinkAudit.rowCount,1);
  const preservedDocuments=await pool.query("select count(*)::int total from documents");
  assert.equal(preservedDocuments.rows[0].total,6);

  const partnerDocuments = await repository.listPartnerDocuments(activated.partnerId,{limit:25,offset:0});
  assert.equal(partnerDocuments.total,3);
  const partnerDocumentRecord=partnerDocuments.items.find(item=>item.documentId===partnerDocumentId);
  assert.ok(partnerDocumentRecord);
  assert.equal(partnerDocumentRecord.partnerId,activated.partnerId);
  assert.equal(partnerDocumentRecord.currentVersion.filename,"synthetic-latest.pdf");
  assert.equal(partnerDocumentRecord.currentVersion.versionNumber,2);
  assert.equal(partnerDocumentRecord.currentVersion.uploadStatus,"uploaded");
  assert.equal(Object.hasOwn(partnerDocumentRecord.currentVersion,"storageKey"),false);
  assert.equal((await repository.listPartnerDocuments(crypto.randomUUID())).total,0);

  const pendingCompanyDocuments = await repository.listCompanyDocuments(companyId,{includeLeadDocuments:false,limit:25,offset:0});
  assert.equal(pendingCompanyDocuments.total,1);
  assert.equal(pendingCompanyDocuments.items[0].documentId,profileDocumentId);
  const verifiedCompanyDocuments = await repository.listCompanyDocuments(companyId,{includeLeadDocuments:true,limit:25,offset:0});
  assert.equal(verifiedCompanyDocuments.total,5);
  const partnerSharedDocumentId=crypto.randomUUID(), partnerSharedVersionId=crypto.randomUUID();
  const partnerSharedIntent=await repository.createDocumentUploadIntent({
    documentId:partnerSharedDocumentId,versionId:partnerSharedVersionId,leadId,partnerId:activated.partnerId,
    companyId:null,category:"partner_source_material",audience:"assigned_parties_and_admin",
    title:"Материалы партнёра для назначенной компании",filename:"partner-source.pdf",
    contentType:"application/pdf",contentLength:2048,storageKey:`quarantine/${partnerSharedDocumentId}/${partnerSharedVersionId}`,
    uploadExpiresAt:new Date(Date.parse(now)+3600000).toISOString(),actorRole:"partner",
    actorUserId:"synthetic-partner-uploader",createdAt:new Date(Date.parse(now)+2400).toISOString()
  });
  assert.equal(partnerSharedIntent.created,true);
  const partnerSharedCompanyRow=await pool.query("select company_id from documents where document_id=$1",[partnerSharedDocumentId]);
  assert.equal(partnerSharedCompanyRow.rows[0].company_id,companyId,
    "partner source material must inherit the assigned company from the locked lead, not client input");
  const companyVisiblePartnerDocs=await repository.listCompanyDocuments(companyId,{includeLeadDocuments:true,limit:25,offset:0});
  assert.ok(companyVisiblePartnerDocs.items.some(item=>item.documentId===partnerSharedDocumentId),
    "assigned company must see partner source material shared with assigned parties");
  const partnerVisibleSharedDocs=await repository.listPartnerDocuments(activated.partnerId,{limit:25,offset:0});
  assert.ok(partnerVisibleSharedDocs.items.some(item=>item.documentId===partnerSharedDocumentId),
    "owning partner must retain access to their shared source material");

  assert.deepEqual(new Set(verifiedCompanyDocuments.items.map(item=>item.documentId)),
    new Set([companyDocumentId,profileDocumentId,platformAgreementDocumentId,preAssignmentPartnerDocumentId,legacySharedDocumentId]));
  assert.equal((await repository.listCompanyDocuments(crypto.randomUUID())).total,0);

  // A verified company can upload its own platform agreement without a lead.
  // This exercises both the role allowlist and the profile-scoped repository query.
  const companyAgreementUploadId=crypto.randomUUID(),companyAgreementVersionId=crypto.randomUUID();
  const companyAgreementUpload=await repository.createDocumentUploadIntent({
    documentId:companyAgreementUploadId,versionId:companyAgreementVersionId,leadId:null,
    partnerId:null,companyId,category:"platform_company_contract",audience:"company_and_admin",
    title:"Подписанный договор с OBEKTIKA",filename:"platform-agreement.pdf",
    contentType:"application/pdf",contentLength:2048,
    storageKey:`quarantine/${companyAgreementUploadId}/${companyAgreementVersionId}`,
    uploadExpiresAt:new Date(Date.parse(now)+3600000).toISOString(),
    actorRole:"company",actorUserId:"synthetic-company-uploader",
    createdAt:new Date(Date.parse(now)+3600).toISOString()
  });
  assert.equal(companyAgreementUpload.created,true);
  const companyAgreementIntent=await repository.getDocumentUploadIntent({
    documentId:companyAgreementUploadId,versionId:companyAgreementVersionId,
    actorRole:"company",tenantId:companyId,userId:"synthetic-company-uploader"
  });
  assert.equal(companyAgreementIntent.category,"platform_company_contract");
  assert.equal(companyAgreementIntent.leadId,null);
  assert.equal(companyAgreementIntent.companyId,companyId);
  const companyDocsAfterAgreementUpload=await repository.listCompanyDocuments(companyId,{includeLeadDocuments:true,limit:25,offset:0});
  assert.ok(companyDocsAfterAgreementUpload.items.some(item=>item.documentId===companyAgreementUploadId),
    "the verified company must see its newly uploaded platform agreement in its own registry");
  assert.equal((await repository.getDocumentUploadIntent({
    documentId:companyAgreementUploadId,versionId:companyAgreementVersionId,
    actorRole:"company",tenantId:crypto.randomUUID(),userId:"synthetic-company-uploader"
  })),null);

  await assert.rejects(
    pool.query("update documents set title='tampered title' where document_id=$1",[partnerDocumentId]),
    /DOCUMENT_IDENTITY_IMMUTABLE/
  );
  await assert.rejects(
    pool.query("update documents set company_id=$1 where document_id=$2",[companyId,partnerDocumentId]),
    /DOCUMENT_IDENTITY_IMMUTABLE/,
    "partner-only documents must not be made visible to a company by direct SQL"
  );
  await assert.rejects(
    pool.query("update documents set company_id=$1 where document_id=$2",[crypto.randomUUID(),preAssignmentPartnerDocumentId]),
    /DOCUMENT_IDENTITY_IMMUTABLE/,
    "an assigned partner document cannot be reassigned to another company"
  );
  await assert.rejects(
    pool.query("update document_versions set storage_key='public/tampered' where document_version_id=$1",[documentVersionIds[0]]),
    /DOCUMENT_VERSION_CONTENT_IMMUTABLE/
  );
  await assert.rejects(
    pool.query("update document_versions set review_status='approved',reviewed_by='integration-admin',reviewed_at=$2 where document_version_id=$1",
      [documentVersionIds[0],now]),
    /DOCUMENT_REVIEW_REQUIRES_CLEAN_SCAN/
  );
  const documentAuditEventId=crypto.randomUUID();
  await pool.query(
    "insert into document_audit_events(event_id,document_id,actor_subject,action) values ($1,$2,'integration-admin','document.created')",
    [documentAuditEventId,partnerDocumentId]
  );
  await assert.rejects(
    pool.query("update document_audit_events set action='upload.failed' where event_id=$1",[documentAuditEventId]),
    /DOCUMENT_AUDIT_APPEND_ONLY/
  );
  await assert.rejects(
    pool.query("delete from document_audit_events where event_id=$1",[documentAuditEventId]),
    /DOCUMENT_AUDIT_APPEND_ONLY/
  );

  const adminDocumentQueue = await repository.listAdminDocuments({reviewStatus:"pending_review",limit:25,offset:0});
  assert.equal(adminDocumentQueue.total,8, "includes the company platform agreement upload intent");
  assert.equal(adminDocumentQueue.items.some(item=>item.documentId===partnerDocumentId&&item.partnerId===activated.partnerId),true);
  assert.equal(adminDocumentQueue.items.some(item=>item.documentId===partnerSharedDocumentId),true);
  for (const item of [...partnerDocuments.items,...verifiedCompanyDocuments.items,...adminDocumentQueue.items]) {
    const serialized=JSON.stringify(item);
    assert.equal(serialized.includes("private/object/"),false);
    assert.equal(Object.hasOwn(item,"sha256Hex"),false);
    assert.equal(Object.hasOwn(item.currentVersion || {},"reviewNoteCipher"),false);
  }

  // Administrator review is version-specific, requires a clean quarantined object,
  // and stores the optional review note encrypted while appending an immutable event.
  await pool.query(
    "update document_versions set upload_status='quarantined',scan_status='clean',uploaded_at=$2,scan_completed_at=$2 where document_version_id=$1",
    [documentVersionIds[0],now]
  );
  const approvedDocumentVersion=await repository.reviewDocumentVersion({
    documentId:partnerDocumentId,versionId:documentVersionIds[0],decision:"approved",
    note:"Synthetic review note",actorSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+2500).toISOString()
  });
  assert.equal(approvedDocumentVersion.reviewed,true);
  assert.equal(approvedDocumentVersion.decision,"approved");
  const persistedReview=await pool.query(
    "select review_status,reviewed_by,review_note_cipher from document_versions where document_version_id=$1",
    [documentVersionIds[0]]
  );
  assert.equal(persistedReview.rows[0].review_status,"approved");
  assert.equal(persistedReview.rows[0].reviewed_by,"integration-admin");
  assert.notEqual(persistedReview.rows[0].review_note_cipher,"Synthetic review note");
  assert.equal(security.decrypt(persistedReview.rows[0].review_note_cipher),"Synthetic review note");
  const reviewAudit=await pool.query(
    "select action,details from document_audit_events where document_version_id=$1 and action='review.approved'",
    [documentVersionIds[0]]
  );
  assert.equal(reviewAudit.rowCount,1);
  assert.deepEqual(reviewAudit.rows[0].details,{decision:"approved",hasNote:true});
  assert.deepEqual(await repository.reviewDocumentVersion({
    documentId:partnerDocumentId,versionId:documentVersionIds[0],decision:"rejected",
    actorSubject:"integration-admin",reviewedAt:new Date(Date.parse(now)+2600).toISOString()
  }),{conflict:true,reviewStatus:"approved"});

  await pool.query(
    "update document_versions set upload_status='quarantined',scan_status='rejected',uploaded_at=$2,scan_completed_at=$2 where document_version_id=$1",
    [documentVersionIds[1],now]
  );
  const infectedReview=await repository.reviewDocumentVersion({
    documentId:companyDocumentId,versionId:documentVersionIds[1],decision:"rejected",
    actorSubject:"integration-admin",reviewedAt:new Date(Date.parse(now)+2700).toISOString()
  });
  assert.deepEqual(infectedReview,{notReviewable:true,uploadStatus:"quarantined",scanStatus:"rejected"});


  const companyLeads = await repository.listCompanyLeads(companyId, { limit: 20, offset: 0 });
  assert.equal(companyLeads.total, 1);
  assert.equal(companyLeads.items[0].clientPhone, "+70000000001");
  assert.equal(companyLeads.items[0].consentVersion, "partner-referral-consent-v2");
  for (const commissionField of ["totalPoolPercent", "adminPercent", "adminAmount", "partnerPercent", "partnerAmount"]) {
    assert.equal(Object.hasOwn(companyLeads.items[0], commissionField), false, "company lead projection must not expose " + commissionField);
  }
  const isolatedCompanyLeads = await repository.listCompanyLeads(crypto.randomUUID(), { limit: 20, offset: 0 });
  assert.equal(isolatedCompanyLeads.total, 0);
  const accepted = await repository.updateCompanyLead(leadId, companyId, {
    status: "in_progress", note: "", actorSubject: "synthetic-company-user",
    updatedAt: new Date(Date.parse(now) + 3000).toISOString()
  });
  assert.equal(accepted.status, "in_progress");
  const contractStatus=await repository.updateCompanyLead(leadId,companyId,{
    status:"contract",note:"Synthetic main contract signed",actorSubject:"synthetic-company-user",
    updatedAt:new Date(Date.parse(now)+3500).toISOString()
  });
  assert.equal(contractStatus.status,"contract");
  assert.equal(await repository.updateCompanyLead(leadId, crypto.randomUUID(), {
    status: "rejected", note: "not assigned", actorSubject: "other-company",
    updatedAt: new Date(Date.parse(now) + 4000).toISOString()
  }), null);

  const oneKopekContractMismatch=await repository.insertCompanyDealReport(leadId,companyId,{
    contactedAt:null,estimateAmount:null,contractAmount:99999.99,paymentAmount:null,paymentDate:null,noteCipher:null
  },{actorSubject:"synthetic-company-user",createdAt:new Date(Date.parse(now)+4500).toISOString()});
  assert.equal(oneKopekContractMismatch.reason,"REPORT_CONTRACT_AMOUNT_MISMATCH");
  const oneKopekEstimateMismatch=await repository.insertCompanyDealReport(leadId,companyId,{
    contactedAt:null,estimateAmount:100000.01,contractAmount:null,paymentAmount:null,paymentDate:null,noteCipher:null
  },{actorSubject:"synthetic-company-user",createdAt:new Date(Date.parse(now)+4750).toISOString()});
  assert.equal(oneKopekEstimateMismatch.reason,"REPORT_ESTIMATE_AMOUNT_MISMATCH");

  const dealReport = await repository.insertCompanyDealReport(leadId,companyId,{
    contactedAt:new Date(Date.parse(now)+5000).toISOString(),estimateAmount:100000,
    contractAmount:100000,paymentAmount:null,paymentDate:null,
    noteCipher:security.encrypt("Synthetic main contract and work report")
  },{actorSubject:"synthetic-company-user",createdAt:new Date(Date.parse(now)+6000).toISOString()});
  assert.equal(dealReport.reviewStatus,"pending_review");
  assert.ok(dealReport.reportId);
  const changedTermsAfterCompanyReport=await repository.saveCommissionTerms(leadId,{
    estimateAmount:110000,totalPoolPercent:6,partnerPercent:2,companyId,
    actorSubject:"integration-admin",confirmedAt:new Date(Date.parse(now)+6050).toISOString()
  });
  assert.equal(changedTermsAfterCompanyReport.reason,"COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT");
  await assert.rejects(
    pool.query("update deal_commission_terms set partner_percent=3 where lead_id=$1",[leadId]),
    /COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT/,
    "direct SQL must not change the approved commission base after the company has declared contract facts"
  );
  await assert.rejects(
    pool.query(
      `insert into company_deal_reports(lead_id,company_id,partner_id,estimate_amount,contract_amount,created_at)
       values($1,$2,$3,100001,100001,now())`,
      [leadId,companyId,activated.partnerId]
    ),
    /COMPANY_REPORT_AMOUNT_MUST_MATCH_APPROVED_CONTRACT/
  );
  await assert.rejects(
    pool.query(
      `insert into company_deal_reports(lead_id,company_id,partner_id,estimate_amount,created_at)
       values($1,$2,$3,100000,now())`,
      [leadId,companyId,activated.partnerId]
    ),
    /COMPANY_REPORT_SINGLE_AMOUNT_REQUIRED/
  );
  const ownCompanyReports=await repository.listCompanyDealReports(companyId,{limit:20,offset:0});
  assert.equal(ownCompanyReports.total,1);
  assert.equal(ownCompanyReports.items[0].reportId,dealReport.reportId);
  assert.equal(ownCompanyReports.items[0].reviewStatus,"pending_review");
  assert.equal(ownCompanyReports.items[0].estimateAmount,100000);
  for(const field of ["paymentAmount","paymentDate","verifiedPaymentAmount","verifiedPaymentCount","verifiedPayments"])
    assert.equal(Object.hasOwn(ownCompanyReports.items[0],field),false);
  const isolatedCompanyReports=await repository.listCompanyDealReports(crypto.randomUUID(),{limit:20,offset:0});
  assert.equal(isolatedCompanyReports.total,0);

  assert.equal(await repository.insertCompanyDealReport(leadId,crypto.randomUUID(),{
    contactedAt:null,estimateAmount:100,contractAmount:null,paymentAmount:null,paymentDate:null,noteCipher:null
  },{actorSubject:"other-company",createdAt:now}),null);
  const adminReports=await repository.listAdminCompanyDealReports({limit:20,offset:0,reviewStatus:"pending_review"});
  const submittedReport=adminReports.items.find(item=>item.reportId===dealReport.reportId);
  assert.ok(submittedReport);
  assert.equal(submittedReport.partnerId,activated.partnerId);
  assert.equal(submittedReport.contractAmount,100000);
  assert.equal(submittedReport.note,"Synthetic main contract and work report");
  for(const field of ["paymentAmount","paymentDate","verifiedPaymentAmount","verifiedPaymentCount","verifiedPayments"])
    assert.equal(Object.hasOwn(submittedReport,field),false);
  await assert.rejects(pool.query("update company_deal_reports set contract_amount=1 where report_id=$1",[dealReport.reportId]),/COMPANY_DEAL_REPORT_FACTS_IMMUTABLE/);
  await assert.rejects(pool.query("delete from company_deal_reports where report_id=$1",[dealReport.reportId]),/COMPANY_DEAL_REPORT_DELETE_FORBIDDEN/);
  const leadAmounts=await pool.query("select contract_amount,paid_amount from leads where lead_id=$1",[leadId]);
  assert.equal(Number(leadAmounts.rows[0].contract_amount),100000);
  assert.equal(Number(leadAmounts.rows[0].paid_amount),0);

  const reviewedReport = await repository.reviewCompanyDealReport(dealReport.reportId,{
    status:"confirmed",note:"Synthetic report review",reviewerSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+7000).toISOString()
  });
  assert.equal(reviewedReport.status,"confirmed");
  const reviewRow=await pool.query("select review_status,reviewed_by,reviewed_at,review_note_cipher,contract_amount from company_deal_reports where report_id=$1",[dealReport.reportId]);
  assert.equal(reviewRow.rows[0].review_status,"confirmed");
  assert.equal(reviewRow.rows[0].reviewed_by,"integration-admin");
  assert.equal(reviewRow.rows[0].review_note_cipher,security.encrypt("Synthetic report review"));
  assert.equal(Number(reviewRow.rows[0].contract_amount),100000);
  await assert.rejects(
    pool.query("update company_deal_reports set review_status='disputed' where report_id=$1",[dealReport.reportId]),
    /COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE/
  );
  await assert.rejects(
    pool.query("update company_deal_reports set reviewed_by='tampered-admin' where report_id=$1",[dealReport.reportId]),
    /COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE/
  );
  assert.equal(await repository.reviewCompanyDealReport(dealReport.reportId,{status:"disputed",note:"second review",reviewerSubject:"integration-admin",reviewedAt:now}).then(x=>x.conflict),true);

  // The company may close the object on work completion alone. Customer payment
  // counters remain zero and are not read by the closeout path.
  const successfulCloseout=await repository.updateCompanyLead(leadId,companyId,{
    status:"paid",note:"Synthetic work completion",workCompleted:true,
    actorSubject:"synthetic-company-user",updatedAt:new Date(Date.parse(now)+24000).toISOString()
  });
  assert.equal(successfulCloseout.status,"paid");
  const closeoutPaidAmount=await pool.query("select paid_amount from leads where lead_id=$1",[leadId]);
  assert.equal(Number(closeoutPaidAmount.rows[0].paid_amount),0);

  // Keep one legacy payout row as history; the new settlement ledger must not
  // double-count or re-process this old deal.
  const legacyClient=await pool.connect();
  let legacyPayout;
  try{
    await legacyClient.query("SET session_replication_role=replica");
    legacyPayout=await legacyClient.query(
      `insert into commission_payments(lead_id,partner_id,payment_kind,amount,payment_date,reference_cipher,reference_hash,recorded_by)
       values($1,$2,'admin_single',4000,$3,$4,$5,'integration-admin') returning commission_payment_id`,
      [leadId,activated.partnerId,paymentDate,security.encrypt("synthetic-legacy-admin-payout"),
        security.hashOpaque("synthetic-legacy-admin-payout")]
    );
  }finally{
    await legacyClient.query("SET session_replication_role=origin");
    legacyClient.release();
  }
  assert.ok(legacyPayout.rows[0].commission_payment_id);
  const legacyPartnerCommission=(await repository.getPartnerCommission(activated.partnerId)).find(item=>item.leadId===leadId);
  assert.equal(legacyPartnerCommission.legacyHistory,true);
  assert.equal(legacyPartnerCommission.payoutStatus,"historical");
  assert.equal(legacyPartnerCommission.paidAmount,0);
  assert.equal((await repository.listNotifications(partnerUserId,{limit:100,offset:0})).items
    .some(item=>["commission.partner_first_payable","commission.partner_second_payable"].includes(item.eventType)),false);
  const changedTermsAfterLegacyPayout=await repository.saveCommissionTerms(leadId,{
    estimateAmount:110000,totalPoolPercent:6,partnerPercent:2,companyId,
    actorSubject:"integration-admin",confirmedAt:new Date(Date.parse(now)+25000).toISOString()
  });
  assert.equal(changedTermsAfterLegacyPayout.reason,"COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT");

  const dealTimeline = await repository.listAdminLeadEvents(leadId, { limit: 100 });
  assert.ok(dealTimeline.some(event => event.eventType === "status" && event.newStatus === "transferred"));
  assert.ok(dealTimeline.some(event => event.eventType === "audit" && event.action === "lead.contracts_recorded"));
  assert.ok(dealTimeline.some(event => event.eventType === "audit" && event.action === "lead.company_assigned"));
  assert.ok(dealTimeline.some(event => event.eventType === "company_report"));
  assert.ok(dealTimeline.some(event => event.eventType === "report_review"));
  assert.equal(dealTimeline.some(event=>event.eventType==="customer_payment"),false);
  assert.equal(dealTimeline.filter(event => event.eventType === "commission_payment").length, 1);

  const duplicate = await repository.insertLead({ ...leadRecord, leadId: crypto.randomUUID(), createdAt: new Date(Date.now()+1).toISOString() });
  assert.equal(duplicate.status, "duplicate_check");
  assert.equal(duplicate.duplicateCandidate, true);

  const ownLeads = await repository.listPartnerLeads(activated.partnerId, { limit: 20, offset: 0 });
  // Legacy duplicate referrals without client-origin processing consent are deliberately hidden from the partner's active lead list.
  assert.equal(ownLeads.total, 1, "only leads with active client-origin processing consent are visible");
  assert.equal(ownLeads.items.some(item => item.leadId === leadId && item.status === "paid"), true);
  assert.equal(ownLeads.items.some(item => item.leadId === chronologyLeadId), false,
    "legacy partner-origin lead without client-origin consent remains hidden");
  assert.equal(ownLeads.items.some(item => item.leadId === duplicate.leadId && item.status === "duplicate_check"), false,
    "legacy duplicate without client-origin consent remains hidden");
  const otherPartnerLeads = await repository.listPartnerLeads(crypto.randomUUID(), { limit: 20, offset: 0 });
  assert.equal(otherPartnerLeads.total, 0);

  // Simultaneous submissions for one contact must serialize at the advisory lock.
  const concurrentHash = "synthetic-concurrent-phone-hash";
  const concurrentRecords = [1, 2].map(index => ({
    ...leadRecord,
    leadId: crypto.randomUUID(),
    clientNameCipher: security.encrypt("Synthetic Concurrent Client " + index),
    clientPhoneCipher: security.encrypt("+70000000002"),
    phoneHash: concurrentHash,
    createdAt: new Date(Date.now() + index * 10).toISOString()
  }));
  const concurrentResults = await Promise.all(concurrentRecords.map(record => repository.insertLead(record)));
  assert.equal(concurrentResults.filter(result => result.status === "submitted").length, 1);
  assert.equal(concurrentResults.filter(result => result.status === "duplicate_check").length, 1);
  assert.equal(concurrentResults.filter(result => result.duplicateCandidate).length, 1);

  const events = await pool.query("select old_status,new_status from lead_status_events where lead_id=$1 order by created_at,event_id", [leadId]);
  assert.deepEqual(events.rows.map(row => row.new_status), ["submitted", "approved", "transferred", "in_progress", "contract", "paid"]);
  const audit = await pool.query("select count(*)::int as count from audit_log where entity_id=$1", [leadId]);
  // Includes contract clearance and immutable commission milestone audit events.
  assert.ok(audit.rows[0].count >= 5, "contract clearance, commission terms, company assignment and report actions remain audited");

  const reusedInvite = await repository.activateInvitation(security.hashOpaque(reviewed.invitation.token), "another-password-hash", now);
  assert.deepEqual(reusedInvite, { invalid: true });

  // Archiving a partner or pausing a company must invalidate every already-issued session.
  await pool.query("update users set email_verified_at=$2 where user_id in ($1,$3)", [partnerUserId, now, companyUser.userId]);
  const authService = createAuthService({ users: authStores.users, sessions: authStores.sessions, security });
  const partnerToken = createOpaqueSessionToken();
  const partnerSession = await authStores.users.getById(partnerUserId);
  await authStores.sessions.create({
    sessionHash: hashSessionToken(partnerToken), userId: partnerUserId,
    createdAt: now, expiresAt: new Date(Date.now() + 60_000).toISOString(),
    revoked: false, tokenVersion: partnerSession.tokenVersion
  });
  assert.equal((await authService.authenticate({ headers: { authorization: "Bearer " + partnerToken } })).partnerId, activated.partnerId);

  const companyToken = createOpaqueSessionToken();
  await authStores.sessions.create({
    sessionHash: hashSessionToken(companyToken), userId: companyUser.userId,
    createdAt: now, expiresAt: new Date(Date.now() + 60_000).toISOString(),
    revoked: false, tokenVersion: companyUser.tokenVersion
  });
  assert.equal((await authService.authenticate({ headers: { authorization: "Bearer " + companyToken } })).companyId, companyId);

  const partnerArchived = await repository.setPartnerStatus({
    partnerId: activated.partnerId, status: "archived",
    actorSubject: "integration-admin", updatedAt: new Date().toISOString()
  });
  assert.equal(partnerArchived.status, "archived");
  assert.equal(await authService.authenticate({ headers: { authorization: "Bearer " + partnerToken } }), null);
  const archivedUserStates=await pool.query("select user_id,active from users where user_id=any($1::uuid[])",[[partnerUserId,secondaryPartnerUserId,inactivePartnerUserId]]);
  assert.equal(archivedUserStates.rows.filter(row=>row.active).length,2);
  assert.equal(archivedUserStates.rows.find(row=>row.user_id===inactivePartnerUserId).active,false);
  assert.equal(await authService.login("synthetic@example.test","any-password"),null);
  const partnerRestored = await repository.setPartnerStatus({
    partnerId: activated.partnerId, status: "active",
    actorSubject: "integration-admin", updatedAt: new Date().toISOString()
  });
  assert.equal(partnerRestored.status, "active");
  assert.equal(await authService.authenticate({ headers: { authorization: "Bearer " + partnerToken } }), null);
  const restoredUserStates=await pool.query("select user_id,active from users where user_id=any($1::uuid[])",[[partnerUserId,secondaryPartnerUserId,inactivePartnerUserId]]);
  assert.equal(restoredUserStates.rows.filter(row=>row.active).length,2);
  assert.equal(restoredUserStates.rows.find(row=>row.user_id===inactivePartnerUserId).active,false);
  assert.equal(await authService.authenticate({headers:{authorization:"Bearer "+partnerToken}}),null);

  // Upload intents cannot know a trusted digest before the object exists.
  // The server may attach the digest exactly once when accepting the uploaded object.
  const pendingVersionId=crypto.randomUUID();
  await pool.query(
    `insert into document_versions(document_version_id,document_id,version_number,storage_key,
      original_filename,detected_mime_type,byte_size,uploaded_by)
     values ($1,$2,3,$3,'pending-intent.pdf','application/pdf',4096,'integration-uploader')`,
    [pendingVersionId,partnerDocumentId,"quarantine/"+partnerDocumentId+"/"+pendingVersionId]
  );
  const trustedDigest=crypto.createHash("sha256").update("verified-upload-bytes").digest("hex");
  await pool.query(
    "update document_versions set sha256_hex=$2,upload_status='uploaded',uploaded_at=$3 where document_version_id=$1",
    [pendingVersionId,trustedDigest,new Date().toISOString()]
  );
  await assert.rejects(
    pool.query("update document_versions set sha256_hex=$2 where document_version_id=$1",
      [pendingVersionId,crypto.createHash("sha256").update("tampered").digest("hex")]),
    /DOCUMENT_VERSION_DIGEST_IMMUTABLE/
  );
  const pendingVersion=await pool.query(
    "select sha256_hex,upload_status from document_versions where document_version_id=$1",[pendingVersionId]
  );
  assert.equal(pendingVersion.rows[0].sha256_hex,trustedDigest);
  assert.equal(pendingVersion.rows[0].upload_status,"uploaded");

  const companyPaused = await repository.setCompanyStatus({
    companyId, status: "paused",
    actorSubject: "integration-admin", updatedAt: new Date().toISOString()
  });
  assert.equal(companyPaused.status, "paused");
  assert.equal(await authService.authenticate({ headers: { authorization: "Bearer " + companyToken } }), null);
  const companyRestored = await repository.setCompanyStatus({
    companyId, status: "active",
    actorSubject: "integration-admin", updatedAt: new Date().toISOString()
  });
  assert.equal(companyRestored.status, "active");
  assert.equal(await authService.authenticate({ headers: { authorization: "Bearer " + companyToken } }), null);

  // Deals with existing legacy payout rows must never be settled again through the new ledger.
  const legacySettlementAttempt = await repository.recordCompanyCommissionReceipt({
    leadId,amount:1,paymentDate,
    referenceCipher:security.encrypt("legacy-settlement-attempt"),
    referenceHash:security.hashOpaque("legacy-settlement-attempt"),
    actorSubject:"integration-admin",recordedAt:new Date().toISOString()
  });
  assert.equal(legacySettlementAttempt.conflict,true);
  assert.equal(legacySettlementAttempt.reason,"LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION");
  await assert.rejects(pool.query(
    `insert into company_commission_receipts
      (lead_id,company_id,amount,payment_date,reference_cipher,reference_hash,recorded_by)
     values($1,$2,1,$3,$4,$5,'integration-admin')`,
    [leadId,companyId,paymentDate,security.encrypt("legacy-direct-sql-attempt"),
      security.hashOpaque("legacy-direct-sql-attempt")]
  ),/LEGACY_COMMISSION_HISTORY_REQUIRES_RECONCILIATION/);

  // A fresh deal uses the new model: the company pays the whole pool to OBEKTIKA,
  // then the administrator records a separate partner distribution.
  const settlementLeadInsert = await pool.query(
    `insert into leads(partner_id,client_name_cipher,client_phone_cipher,phone_hash,consent_at,consent_version)
     values($1,$2,$3,$4,$5,'partner-referral-consent-v2') returning lead_id`,
    [activated.partnerId,security.encrypt("Settlement Test Client"),security.encrypt("+79990000111"),
      "settlement-phone-"+crypto.randomUUID(),now]
  );
  const settlementLeadId = settlementLeadInsert.rows[0].lead_id;
  const settlementApproved=await repository.reviewLead(settlementLeadId,{
    status:"approved",note:"Settlement integration test",reviewerSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+26000).toISOString(),allowedPreviousStatuses:["submitted"]
  });
  assert.equal(settlementApproved.status,"approved");
  const settlementTerms=await repository.saveCommissionTerms(settlementLeadId,{
    estimateAmount:100000,totalPoolPercent:6,partnerPercent:2,companyId,
    actorSubject:"integration-admin",confirmedAt:new Date(Date.parse(now)+26100).toISOString()
  });
  assert.equal(settlementTerms.partnerAmount,2000);
  const settlementClearance=await repository.saveLeadContractClearance(settlementLeadId,{
    platformContractNumber:"PL-SETTLEMENT-001",platformContractDate:now.slice(0,10),
    partnerContractNumber:"PT-SETTLEMENT-001",partnerContractDate:now.slice(0,10),
    actorSubject:"integration-admin",recordedAt:new Date(Date.parse(now)+26150).toISOString()
  });
  assert.equal(settlementClearance.contractsRecorded,true);
  await repository.updateCompanyRepresentativeVerification({
    companyId,status:"verified",noteCipher:security.encrypt("Settlement integration re-verification"),
    actorSubject:"integration-admin",verifiedAt:new Date(Date.parse(now)+26180).toISOString()
  });
  // This second synthetic deal also receives both consent records; no legacy consent field authorizes assignment.
  const settlementConsentCreatedAt=new Date(Date.parse(now)+26185).toISOString();
  const settlementConsentGrantedAt=new Date(Date.parse(now)+26190).toISOString();
  const settlementConsentExpiresAt=new Date(Date.parse(now)+86400000).toISOString();
  const settlementLeadEvidence=(await pool.query(
    "select client_name_cipher,client_phone_cipher,client_email_cipher,phone_hash from leads where lead_id=$1",[settlementLeadId]
  )).rows[0];
  const settlementCompanyEvidence=(await pool.query(
    "select company_id,full_name_cipher,name_cipher,inn,legal_address_cipher from companies where company_id=$1",[companyId]
  )).rows[0];
  const settlementClientName=security.decrypt(settlementLeadEvidence.client_name_cipher);
  const settlementCompanySnapshot={
    companyId:settlementCompanyEvidence.company_id,
    name:security.decrypt(settlementCompanyEvidence.full_name_cipher)||security.decrypt(settlementCompanyEvidence.name_cipher),
    inn:settlementCompanyEvidence.inn,address:security.decrypt(settlementCompanyEvidence.legal_address_cipher),
    privacyPolicyUrl:"https://synthetic.example/privacy"
  };
  const settlementProcessingTemplate=(await pool.query(
    "select version,sha256_hex,text_content from consent_text_versions where purpose='client_processing' and active=true"
  )).rows[0];
  const settlementTransferTemplate=(await pool.query(
    "select version,sha256_hex,text_content from consent_text_versions where purpose='company_transfer' and active=true"
  )).rows[0];
  const settlementProcessingText=settlementProcessingTemplate.text_content.replace("{{SUBJECT_NAME}}",settlementClientName);
  const settlementTransferText=settlementTransferTemplate.text_content
    .replace("{{SUBJECT_NAME}}",settlementClientName)
    .replace("{{COMPANY_NAME}}",settlementCompanySnapshot.name)
    .replace("{{COMPANY_INN}}",settlementCompanySnapshot.inn)
    .replace("{{COMPANY_ADDRESS}}",settlementCompanySnapshot.address)
    .replace("{{COMPANY_PRIVACY_URL}}",settlementCompanySnapshot.privacyPolicyUrl);
  const settlementProcessingRequestId=crypto.randomUUID(),settlementTransferRequestId=crypto.randomUUID();
  const settlementProcessingConsentId=crypto.randomUUID(),settlementTransferConsentId=crypto.randomUUID();
  await pool.query(
    "insert into consent_requests(request_id,token_hash,purpose,text_version,template_sha256,partner_id,created_by,created_at,expires_at,consumed_at) values($1,$2,'client_processing',$3,$4,$5,'synthetic-client',$6,$7,$8)",
    [settlementProcessingRequestId,crypto.createHash("sha256").update(crypto.randomUUID()).digest("hex"),
     settlementProcessingTemplate.version,settlementProcessingTemplate.sha256_hex,activated.partnerId,
     settlementConsentCreatedAt,settlementConsentExpiresAt,settlementConsentGrantedAt]
  );
  await pool.query(
    "insert into consent_requests(request_id,token_hash,purpose,text_version,template_sha256,lead_id,company_id,company_snapshot,created_by,created_at,expires_at,consumed_at) values($1,$2,'company_transfer',$3,$4,$5,$6,$7::jsonb,'synthetic-client',$8,$9,$10)",
    [settlementTransferRequestId,crypto.createHash("sha256").update(crypto.randomUUID()).digest("hex"),
     settlementTransferTemplate.version,settlementTransferTemplate.sha256_hex,settlementLeadId,companyId,
     JSON.stringify(settlementCompanySnapshot),settlementConsentCreatedAt,settlementConsentExpiresAt,settlementConsentGrantedAt]
  );
  await pool.query(
    "insert into consent_records(consent_id,request_id,lead_id,purpose,subject_name_cipher,subject_phone_cipher,subject_email_cipher,subject_phone_hash,text_version,template_sha256,text_sha256,text_snapshot_cipher,granted_at,capture_method,verification_method,status) values($1,$2,$3,'client_processing',$4,$5,$6,$7,$8,$9,$10,$11,$12,'client_one_time_link','email_otp','active')",
    [settlementProcessingConsentId,settlementProcessingRequestId,settlementLeadId,settlementLeadEvidence.client_name_cipher,
     settlementLeadEvidence.client_phone_cipher,settlementLeadEvidence.client_email_cipher,settlementLeadEvidence.phone_hash,
     settlementProcessingTemplate.version,settlementProcessingTemplate.sha256_hex,
     crypto.createHash("sha256").update(settlementProcessingText,"utf8").digest("hex"),
     security.encrypt(settlementProcessingText),settlementConsentGrantedAt]
  );
  await pool.query(
    "insert into consent_records(consent_id,request_id,lead_id,purpose,company_id,company_snapshot,subject_name_cipher,subject_phone_cipher,subject_email_cipher,subject_phone_hash,text_version,template_sha256,text_sha256,text_snapshot_cipher,granted_at,capture_method,verification_method,status) values($1,$2,$3,'company_transfer',$4,$5::jsonb,$6,$7,$8,$9,$10,$11,$12,$13,$14,'client_one_time_link','email_otp','active')",
    [settlementTransferConsentId,settlementTransferRequestId,settlementLeadId,companyId,JSON.stringify(settlementCompanySnapshot),
     settlementLeadEvidence.client_name_cipher,settlementLeadEvidence.client_phone_cipher,settlementLeadEvidence.client_email_cipher,
     settlementLeadEvidence.phone_hash,settlementTransferTemplate.version,settlementTransferTemplate.sha256_hex,
     crypto.createHash("sha256").update(settlementTransferText,"utf8").digest("hex"),
     security.encrypt(settlementTransferText),settlementConsentGrantedAt]
  );
  await pool.query(
    "insert into consent_events(consent_id,actor_subject,event_type,details,created_at) values($1,'synthetic-client','consent.granted',$2::jsonb,$3),($4,'synthetic-client','consent.granted',$5::jsonb,$3)",
    [settlementProcessingConsentId,JSON.stringify({purpose:"client_processing",verificationMethod:"email_otp",testOnly:true}),
     settlementConsentGrantedAt,settlementTransferConsentId,
     JSON.stringify({purpose:"company_transfer",companyId,verificationMethod:"email_otp",testOnly:true})]
  );
  await pool.query(
    "insert into consent_revocation_credentials(consent_id,token_hash,created_at) values($1,$2,$3),($4,$5,$3)",
    [settlementProcessingConsentId,crypto.createHash("sha256").update(crypto.randomUUID()).digest("hex"),settlementConsentGrantedAt,
     settlementTransferConsentId,crypto.createHash("sha256").update(crypto.randomUUID()).digest("hex")]
  );

  const settlementAssigned=await repository.assignLeadToCompany(settlementLeadId,companyId,{
    actorSubject:"integration-admin",assignedAt:new Date(Date.parse(now)+26200).toISOString()
  });
  assert.equal(settlementAssigned.status,"transferred",JSON.stringify(settlementAssigned));
  const settlementStarted=await repository.updateCompanyLead(settlementLeadId,companyId,{
    status:"in_progress",note:"Settlement test work started",actorSubject:"synthetic-company-user",
    updatedAt:new Date(Date.parse(now)+26300).toISOString()
  });
  assert.equal(settlementStarted.status,"in_progress");
  const settlementContract=await repository.updateCompanyLead(settlementLeadId,companyId,{
    status:"contract",note:"Settlement test main contract",actorSubject:"synthetic-company-user",
    updatedAt:new Date(Date.parse(now)+26400).toISOString()
  });
  assert.equal(settlementContract.status,"contract");
  const companyPoolReceipt = await repository.recordCompanyCommissionReceipt({
    leadId:settlementLeadId,amount:6000,paymentDate,
    referenceCipher:security.encrypt("synthetic-company-commission-pool"),
    referenceHash:security.hashOpaque("synthetic-company-commission-pool"),
    actorSubject:"integration-admin",recordedAt:new Date().toISOString()
  });
  assert.ok(companyPoolReceipt.receiptId);
  assert.equal(companyPoolReceipt.poolDue,6000);
  assert.equal(companyPoolReceipt.totalReceived,6000);
  const partnerDistribution = await repository.recordPartnerCommissionDistribution({
    leadId:settlementLeadId,amount:2000,paymentDate,
    referenceCipher:security.encrypt("synthetic-partner-distribution"),
    referenceHash:security.hashOpaque("synthetic-partner-distribution"),
    actorSubject:"integration-admin",recordedAt:new Date().toISOString()
  });
  assert.ok(partnerDistribution.distributionId);
  assert.equal(partnerDistribution.totalDistributed,2000);
  const distributionNotice=await pool.query(
    "select event_type from user_notifications where recipient_user_id=$1 and entity_id=$2 and event_type='commission.partner_distribution_recorded'",
    [partnerUserId,settlementLeadId]
  );
  assert.equal(distributionNotice.rowCount,1,
    "partner receives a notification only after OBEKTIKA records an actual distribution");
  const settlementBalance = await pool.query(
    "select pool_due,pool_received,pool_outstanding,partner_distributed,partner_remaining,platform_retained_from_received,legacy_history from company_commission_balance_by_lead where lead_id=$1",
    [settlementLeadId]
  );
  assert.equal(Number(settlementBalance.rows[0].pool_due),6000);
  assert.equal(Number(settlementBalance.rows[0].pool_received),6000);
  assert.equal(Number(settlementBalance.rows[0].pool_outstanding),0);
  assert.equal(Number(settlementBalance.rows[0].partner_distributed),2000);
  assert.equal(Number(settlementBalance.rows[0].partner_remaining),0);
  assert.equal(Number(settlementBalance.rows[0].platform_retained_from_received),4000);
  assert.equal(settlementBalance.rows[0].legacy_history,false);
  const partnerSettlementProjection=(await repository.getPartnerCommission(activated.partnerId))
    .find(item=>item.leadId===settlementLeadId);
  assert.equal(partnerSettlementProjection.paidAmount,2000);
  assert.equal(partnerSettlementProjection.remainingAmount,0);
  assert.equal(partnerSettlementProjection.settlementAvailable,true);
  assert.equal(partnerSettlementProjection.payoutStatus,"paid");
  const partnerSettlementTimeline=await repository.listPartnerLeadEvents(activated.partnerId,settlementLeadId);
  const partnerSettlementTimelinePayouts=partnerSettlementTimeline.filter(event=>event.eventType==="partner_payout");
  assert.equal(partnerSettlementTimelinePayouts.length,1,
    "the partner timeline must show the actual new-ledger commission distribution");
  assert.equal(partnerSettlementTimelinePayouts[0].title,"Комиссия перечислена");
  assert.equal(partnerSettlementTimelinePayouts[0].description,"2 000 ₽ · "+paymentDate);
  for(const secret of ["totalPoolPercent","platformPercent","adminPercent","adminAmount","platformRetainedFromReceived"])
    assert.equal(Object.hasOwn(partnerSettlementProjection,secret),false,
      "partner projection must not disclose platform or total pool figures");
  const adminSettlementProjection=await repository.listAdminCommissionSettlements();
  assert.equal(adminSettlementProjection.available,true);
  const adminSettlement=adminSettlementProjection.settlements.find(item=>item.leadId===settlementLeadId);
  assert.equal(adminSettlement.poolReceived,6000);
  assert.equal(adminSettlement.platformRetainedFromReceived,4000);

  // A company can close completed work without reporting or verifying any customer payments.
  const workClosedWithoutCustomerPayment=await repository.updateCompanyLead(settlementLeadId,companyId,{
    status:"paid",note:"Synthetic completed work; no customer payment data supplied",workCompleted:true,
    actorSubject:"synthetic-company-user",updatedAt:new Date(Date.parse(now)+26500).toISOString()
  });
  assert.equal(workClosedWithoutCustomerPayment.status,"paid");
  const noCustomerPaymentLedger=await pool.query(
    "select paid_amount from leads where lead_id=$1",[settlementLeadId]);
  assert.equal(Number(noCustomerPaymentLedger.rows[0].paid_amount),0);

  const overEntitlement = await repository.recordPartnerCommissionDistribution({
    leadId:settlementLeadId,amount:0.01,paymentDate,
    referenceCipher:security.encrypt("partner-over-entitlement"),
    referenceHash:security.hashOpaque("partner-over-entitlement"),
    actorSubject:"integration-admin",recordedAt:new Date().toISOString()
  });
  assert.equal(overEntitlement.conflict,true);
  assert.equal(overEntitlement.reason,"PARTNER_DISTRIBUTIONS_EXCEED_ENTITLEMENT");
  await assert.rejects(pool.query(
    "update company_commission_receipts set amount=1 where receipt_id=$1",
    [companyPoolReceipt.receiptId]
  ),/COMMISSION_LEDGER_IMMUTABLE/);
  await assert.rejects(pool.query(
    "delete from partner_commission_distributions where distribution_id=$1",
    [partnerDistribution.distributionId]
  ),/COMMISSION_LEDGER_IMMUTABLE/);

});
