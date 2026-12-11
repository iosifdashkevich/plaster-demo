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
  const verifiedPaymentAdjustmentsMigration = await readFile(new URL("../../migrations/20261227_verified_payment_adjustments.sql", import.meta.url), "utf8");
  const verifiedPaymentNetReadModelMigration = await readFile(new URL("../../migrations/20261228_verified_payment_net_read_model.sql", import.meta.url), "utf8");
  const companyCommissionSettlementMigration = await readFile(new URL("../../migrations/20261229_company_commission_settlement_ledgers.sql", import.meta.url), "utf8");
  const removeCustomerAdvanceGateMigration = await readFile(new URL("../../migrations/20261230_remove_customer_advance_commission_gate.sql", import.meta.url), "utf8");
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
  const signedAt = new Date(Date.parse(now) + 13000).toISOString();
  const acceptedAt = new Date(Date.parse(now) + 14000).toISOString();
  const commissionTerms = await repository.saveCommissionTerms(leadId, {
    estimateAmount: 100000, totalPoolPercent: 6, partnerPercent: 2,
    companyId, customerAdvanceRequired: 0, contractSignedAt: signedAt, objectAcceptedAt: acceptedAt,
    actorSubject: "integration-admin", confirmedAt: new Date(Date.parse(now) + 1600).toISOString()
  });
  assert.equal(commissionTerms.partnerAmount, 2000);
  await assert.rejects(
    pool.query("update leads set contract_amount=99999 where lead_id=$1",[leadId]),
    /LEAD_CONTRACT_AMOUNT_MUST_MATCH_APPROVED_ESTIMATE/
  );
  const canonicalContract=await pool.query("select contract_amount from leads where lead_id=$1",[leadId]);
  assert.equal(Number(canonicalContract.rows[0].contract_amount),100000,
    "direct SQL cannot detach the contract amount from the approved estimate");
  const acceptanceWithoutSignature=await repository.saveCommissionTerms(leadId,{
    estimateAmount:100000,totalPoolPercent:6,partnerPercent:2,companyId,
    customerAdvanceRequired:8000,contractSignedAt:null,objectAcceptedAt:acceptedAt,
    actorSubject:"integration-admin",confirmedAt:new Date(Date.parse(now)+1650).toISOString()
  });
  assert.equal(acceptanceWithoutSignature.reason,"CONTRACT_SIGNATURE_REQUIRED_BEFORE_ACCEPTANCE");
  const acceptanceBeforeSignature=await repository.saveCommissionTerms(leadId,{
    estimateAmount:100000,totalPoolPercent:6,partnerPercent:2,companyId,
    customerAdvanceRequired:8000,contractSignedAt:acceptedAt,
    objectAcceptedAt:signedAt,actorSubject:"integration-admin",
    confirmedAt:new Date(Date.parse(now)+1660).toISOString()
  });
  assert.equal(acceptanceBeforeSignature.reason,"OBJECT_ACCEPTANCE_CANNOT_PRECEDE_CONTRACT");
  // Execute the real production migration against PostgreSQL after an unpaid deal exists.
  await pool.query(platformRemainderMigration);
  await pool.query(partnerInstallmentSequenceMigration);
  await pool.query(commissionPayoutIntegrityMigration);
  await pool.query(commissionPayoutActualDateMigration);
  await pool.query(commissionTermsCompanyReportLockMigration);
  await pool.query(verifiedPaymentAdjustmentsMigration);
  await pool.query(verifiedPaymentNetReadModelMigration);
  await pool.query(companyCommissionSettlementMigration);
  await pool.query(removeCustomerAdvanceGateMigration);
  const migratedUnpaidTerms = await pool.query("select platform_percent,admin_amount,partner_amount from deal_commission_terms where lead_id=$1",[leadId]);
  assert.equal(Number(migratedUnpaidTerms.rows[0].platform_percent),4);
  assert.equal(Number(migratedUnpaidTerms.rows[0].admin_amount),4000);
  assert.equal(Number(migratedUnpaidTerms.rows[0].partner_amount),2000);
  const recordedMilestones=await repository.recordCommissionMilestones(leadId,{
    contractSignedAt:signedAt,objectAcceptedAt:acceptedAt,actorSubject:"integration-admin",
    recordedAt:new Date(Date.parse(now)+1700).toISOString()
  });
  assert.equal(recordedMilestones.contractSignedAt,signedAt);
  assert.equal(recordedMilestones.objectAcceptedAt,acceptedAt);
  await assert.rejects(
    pool.query("update deal_commission_terms set partner_percent=3 where lead_id=$1",[leadId]),
    /COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT/
  );
  await assert.rejects(
    pool.query("update deal_commission_terms set contract_signed_at=$1 where lead_id=$2",
      [new Date(Date.parse(signedAt)+86400000).toISOString(),leadId]),
    /COMMISSION_MILESTONE_IMMUTABLE/
  );
  const changedMilestone=await repository.recordCommissionMilestones(leadId,{
    contractSignedAt:new Date(Date.parse(signedAt)+86400000).toISOString(),objectAcceptedAt:null,
    actorSubject:"integration-admin",recordedAt:new Date(Date.parse(now)+1750).toISOString()
  });
  assert.equal(changedMilestone.reason,"COMMISSION_MILESTONE_ALREADY_RECORDED");

  // A fresh lead proves the repository rejects object acceptance dated before
  // contract signature, independently of the immutable-milestone check above.
  const chronologyLeadId=crypto.randomUUID();
  await repository.insertLead({
    leadId:chronologyLeadId,partnerId:activated.partnerId,clientNameCipher:security.encrypt("Chronology Test Client"),
    clientPhoneCipher:security.encrypt("+70000000002"),phoneHash:"synthetic-chronology-phone-hash",
    city:"Москва",objectType:"apartment",requestedService:"renovation",budgetAmount:0,
    consentAt:now,consentVersion:"partner-referral-consent-v2",referralTokenHash:null,status:"submitted",
    createdAt:new Date(Date.parse(now)+3000).toISOString()
  });
  const chronologyApproved=await repository.reviewLead(chronologyLeadId,{
    status:"approved",note:"Chronology integration test",reviewerSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+3100).toISOString(),allowedPreviousStatuses:["submitted"]
  });
  assert.equal(chronologyApproved.status,"approved");
  await repository.saveCommissionTerms(chronologyLeadId,{
    estimateAmount:50000,totalPoolPercent:6,partnerPercent:2,
    companyId,customerAdvanceRequired:0,contractSignedAt:null,objectAcceptedAt:null,
    actorSubject:"integration-admin",confirmedAt:new Date(Date.parse(now)+3200).toISOString()
  });
  const laterSignature=new Date(Date.parse(now)+3*86400000).toISOString();
  const earlierAcceptance=new Date(Date.parse(now)+2*86400000).toISOString();
  const invalidChronology=await repository.recordCommissionMilestones(chronologyLeadId,{
    contractSignedAt:laterSignature,objectAcceptedAt:earlierAcceptance,
    actorSubject:"integration-admin",recordedAt:new Date(Date.parse(now)+3300).toISOString()
  });
  assert.equal(invalidChronology.conflict,true);
  assert.equal(invalidChronology.reason,"OBJECT_ACCEPTANCE_CANNOT_PRECEDE_CONTRACT");
  const chronologyTerms=await pool.query(
    "select contract_signed_at,object_accepted_at from deal_commission_terms where lead_id=$1",[chronologyLeadId]
  );
  assert.equal(chronologyTerms.rows[0].contract_signed_at,null);
  assert.equal(chronologyTerms.rows[0].object_accepted_at,null);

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
    contractAmount:100000,paymentAmount:50000,paymentDate:"2026-12-08",
    noteCipher:security.encrypt("Synthetic payment reported; not yet reconciled")
  },{actorSubject:"synthetic-company-user",createdAt:new Date(Date.parse(now)+6000).toISOString()});
  assert.equal(dealReport.reviewStatus,"pending_review");
  assert.ok(dealReport.reportId);
  const changedTermsAfterCompanyReport=await repository.saveCommissionTerms(leadId,{
    estimateAmount:110000,totalPoolPercent:6,partnerPercent:2,companyId,
    customerAdvanceRequired:8800,contractSignedAt:null,objectAcceptedAt:null,
    actorSubject:"integration-admin",confirmedAt:new Date(Date.parse(now)+6050).toISOString()
  });
  assert.equal(changedTermsAfterCompanyReport.reason,"COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT");
  await assert.rejects(
    pool.query("update deal_commission_terms set partner_percent=3 where lead_id=$1",[leadId]),
    /COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT/,
    "direct SQL must not change the approved commission base after the company has declared financial facts"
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
  assert.equal(submittedReport.paymentAmount,50000);
  assert.equal(submittedReport.note,"Synthetic payment reported; not yet reconciled");
  await assert.rejects(pool.query("update company_deal_reports set contract_amount=1 where report_id=$1",[dealReport.reportId]),/COMPANY_DEAL_REPORT_FACTS_IMMUTABLE/);
  await assert.rejects(pool.query("delete from company_deal_reports where report_id=$1",[dealReport.reportId]),/COMPANY_DEAL_REPORT_DELETE_FORBIDDEN/);
  const leadAmounts=await pool.query("select contract_amount,paid_amount from leads where lead_id=$1",[leadId]);
  assert.equal(Number(leadAmounts.rows[0].contract_amount),100000);
  assert.equal(Number(leadAmounts.rows[0].paid_amount),0);

  await assert.rejects(pool.query(
    `insert into verified_payments(report_id,lead_id,company_id,partner_id,amount,payment_date,reference_cipher,reference_hash,created_by)
     values($1,$2,$3,$4,1,'2026-12-08',$5,$6,'integration-admin')`,
    [dealReport.reportId,leadId,companyId,activated.partnerId,security.encrypt("pending-report-direct-insert"),security.hashOpaque("pending-report-direct-insert")]
  ),/VERIFIED_PAYMENT_REPORT_NOT_CONFIRMED/);

  const reviewedReport = await repository.reviewCompanyDealReport(dealReport.reportId,{
    status:"confirmed",note:"Synthetic report review",reviewerSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+7000).toISOString()
  });
  assert.equal(reviewedReport.status,"confirmed");
  const reviewRow=await pool.query("select review_status,reviewed_by,reviewed_at,review_note_cipher,contract_amount,payment_amount from company_deal_reports where report_id=$1",[dealReport.reportId]);
  assert.equal(reviewRow.rows[0].review_status,"confirmed");
  assert.equal(reviewRow.rows[0].reviewed_by,"integration-admin");
  assert.equal(reviewRow.rows[0].review_note_cipher,security.encrypt("Synthetic report review"));
  assert.equal(Number(reviewRow.rows[0].contract_amount),100000);
  assert.equal(Number(reviewRow.rows[0].payment_amount),50000);
  await assert.rejects(
    pool.query("update company_deal_reports set review_status='disputed' where report_id=$1",[dealReport.reportId]),
    /COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE/
  );
  await assert.rejects(
    pool.query("update company_deal_reports set reviewed_by='tampered-admin' where report_id=$1",[dealReport.reportId]),
    /COMPANY_DEAL_REPORT_REVIEW_IMMUTABLE/
  );
  assert.equal(await repository.reviewCompanyDealReport(dealReport.reportId,{status:"disputed",note:"second review",reviewerSubject:"integration-admin",reviewedAt:now}).then(x=>x.conflict),true);

  await assert.rejects(pool.query(
    `insert into verified_payments(report_id,lead_id,company_id,partner_id,amount,payment_date,reference_cipher,reference_hash,created_by)
     values($1,$2,$3,$4,1,'2026-12-08',$5,$6,'integration-admin')`,
    [dealReport.reportId,crypto.randomUUID(),companyId,activated.partnerId,security.encrypt("wrong-lead-direct-insert"),security.hashOpaque("wrong-lead-direct-insert")]
  ),/VERIFIED_PAYMENT_REPORT_SCOPE_MISMATCH/);
  await assert.rejects(pool.query(
    `insert into verified_payments(report_id,lead_id,company_id,partner_id,amount,payment_date,reference_cipher,reference_hash,created_by)
     values($1,$2,$3,$4,50001,'2026-12-08',$5,$6,'integration-admin')`,
    [dealReport.reportId,leadId,companyId,activated.partnerId,security.encrypt("over-report-direct-insert"),security.hashOpaque("over-report-direct-insert")]
  ),/VERIFIED_PAYMENT_EXCEEDS_REPORT_AMOUNT/);

  const overReportedPayment=await repository.registerVerifiedPayment({reportId:dealReport.reportId,amount:50001,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-overreported-reference"),referenceHash:security.hashOpaque("synthetic-overreported-reference"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+8000).toISOString()});
  assert.equal(overReportedPayment.reason,"VERIFIED_AMOUNT_EXCEEDS_REPORTED_PAYMENT");
  const belowAdvance=await repository.registerVerifiedPayment({reportId:dealReport.reportId,amount:7999.99,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-bank-reference-001"),referenceHash:security.hashOpaque("synthetic-bank-reference-001"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+9000).toISOString()});
  assert.equal(belowAdvance.amount,7999.99);assert.equal(belowAdvance.totalPaid,7999.99);
  const prematureFirst=await repository.recordCommissionPayment({
    leadId,kind:"partner_first",amount:1000,paymentDate:"2026-12-10",
    referenceCipher:security.encrypt("synthetic-first-below-advance"),
    referenceHash:security.hashOpaque("synthetic-first-below-advance"),
    actorSubject:"integration-admin",recordedAt:new Date(Date.parse(now)+9050).toISOString()
  });
  assert.equal(prematureFirst.reason,"COMMISSION_PAYMENT_TRIGGER_NOT_MET");
  const noticesBeforeAdvance=(await repository.listNotifications(partnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.partner_first_payable"&&item.entityId===leadId);
  assert.equal(noticesBeforeAdvance.length,0);
  const thresholdPayment=await repository.registerVerifiedPayment({reportId:dealReport.reportId,amount:0.01,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-bank-reference-threshold"),referenceHash:security.hashOpaque("synthetic-bank-reference-threshold"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+9075).toISOString()});
  assert.equal(thresholdPayment.amount,0.01);assert.equal(thresholdPayment.totalPaid,8000);
  await assert.rejects(pool.query(
    `insert into commission_payments(lead_id,partner_id,payment_kind,amount,payment_date,reference_cipher,reference_hash,recorded_by)
     values($1,$2,'partner_first',999,$5,$3,$4,'integration-admin')`,
    [leadId,activated.partnerId,security.encrypt("invalid-direct-commission-payout"),security.hashOpaque("invalid-direct-commission-payout"),paymentDate]
  ),/COMMISSION_PAYMENT_AMOUNT_MISMATCH/);
  const changedTermsAfterCustomerPayment=await repository.saveCommissionTerms(leadId,{
    estimateAmount:110000,totalPoolPercent:6,partnerPercent:2,companyId,
    customerAdvanceRequired:8800,contractSignedAt:signedAt,objectAcceptedAt:acceptedAt,
    actorSubject:"integration-admin",confirmedAt:new Date(Date.parse(now)+9080).toISOString()
  });
  assert.equal(changedTermsAfterCustomerPayment.reason,"COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT");
  const termsAfterCustomerPayment=await pool.query("select estimate_amount,partner_amount from deal_commission_terms where lead_id=$1",[leadId]);
  assert.equal(Number(termsAfterCustomerPayment.rows[0].estimate_amount),100000);
  assert.equal(Number(termsAfterCustomerPayment.rows[0].partner_amount),2000);
  const firstPayableAtThreshold=(await repository.listNotifications(partnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.partner_first_payable"&&item.entityId===leadId);
  assert.equal(firstPayableAtThreshold.length,1);
  const verified=await repository.registerVerifiedPayment({reportId:dealReport.reportId,amount:42000,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-bank-reference-002"),referenceHash:security.hashOpaque("synthetic-bank-reference-002"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+9100).toISOString()});
  assert.equal(verified.amount,42000);assert.equal(verified.totalPaid,50000);
  const duplicateReferenceReport=await repository.insertCompanyDealReport(leadId,companyId,{
    contactedAt:null,estimateAmount:100000,contractAmount:100000,paymentAmount:50000,paymentDate:"2026-12-08",
    noteCipher:security.encrypt("Synthetic second report for duplicate-reference protection")
  },{actorSubject:"integration-company",createdAt:new Date(Date.parse(now)+9200).toISOString()});
  assert.ok(duplicateReferenceReport.reportId);
  const duplicateReportReview=await repository.reviewCompanyDealReport(duplicateReferenceReport.reportId,{
    status:"confirmed",note:"Synthetic duplicate-reference test report",reviewerSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+9300).toISOString()
  });
  assert.equal(duplicateReportReview.status,"confirmed");
  const duplicateAcrossReports=await repository.registerVerifiedPayment({reportId:duplicateReferenceReport.reportId,amount:1,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-bank-reference-002"),referenceHash:security.hashOpaque("synthetic-bank-reference-002"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+9400).toISOString()});
  assert.deepEqual(duplicateAcrossReports,{conflict:true,reason:"PAYMENT_REFERENCE_ALREADY_REGISTERED"});
  await assert.rejects(pool.query(
    `insert into verified_payments(report_id,lead_id,company_id,partner_id,amount,payment_date,reference_cipher,reference_hash,created_by)
     values($1,$2,$3,$4,1,'2026-12-08',$5,$6,'integration-admin')`,
    [duplicateReferenceReport.reportId,leadId,companyId,activated.partnerId,security.encrypt("duplicate-reference-direct-insert"),security.hashOpaque("synthetic-bank-reference-002")]
  ),/duplicate key value violates unique constraint/);
  const companyPaymentView=await repository.listCompanyDealReports(companyId,{limit:20,offset:0});
  const companyPaymentReport=companyPaymentView.items.find(item=>item.reportId===dealReport.reportId);
  assert.ok(companyPaymentReport);
  assert.equal(Object.hasOwn(companyPaymentReport,"verifiedPaymentAmount"),false);
  assert.equal(Object.hasOwn(companyPaymentReport,"verifiedPaymentCount"),false);
  assert.equal(Object.hasOwn(companyPaymentReport,"verifiedPayments"),false,
    "active company report view must not expose customer payment reconciliation data");
  const adminPaymentView=await repository.listAdminVerifiedPayments({limit:100,offset:0});
  assert.equal(adminPaymentView.items.find(payment=>payment.paymentId===verified.paymentId).reference,"synthetic-bank-reference-002",
    "admin retains access to decrypted bank references for reconciliation");
  const firstPayableNotices=(await repository.listNotifications(partnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.partner_first_payable"&&item.entityId===leadId);
  assert.equal(firstPayableNotices.length,1);
  assert.match(firstPayableNotices[0].body,/первой выплат/i);
  const secondaryFirstPayable=(await repository.listNotifications(secondaryPartnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.partner_first_payable"&&item.entityId===leadId);
  assert.equal(secondaryFirstPayable.length,1);
  assert.equal((await repository.listNotifications(inactivePartnerUserId,{limit:100,offset:0})).items
    .some(item=>item.eventType==="commission.partner_first_payable"&&item.entityId===leadId),false);
  // Further verified customer payments after the threshold must not create another eligibility notice.
  const followupReport=await repository.insertCompanyDealReport(leadId,companyId,{
    contactedAt:new Date(Date.parse(now)+9200).toISOString(),estimateAmount:100000,
    contractAmount:100000,paymentAmount:1000,paymentDate:"2026-12-08",
    noteCipher:security.encrypt("Synthetic follow-up installment")
  },{actorSubject:"synthetic-company-user",createdAt:new Date(Date.parse(now)+9300).toISOString()});
  const followupReview=await repository.reviewCompanyDealReport(followupReport.reportId,{
    status:"confirmed",note:"Synthetic follow-up approved",reviewerSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+9400).toISOString()
  });
  assert.equal(followupReview.status,"confirmed");
  const followupPayment=await repository.registerVerifiedPayment({reportId:followupReport.reportId,amount:1000,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-followup-bank-reference"),referenceHash:security.hashOpaque("synthetic-followup-bank-reference"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+9450).toISOString()});
  assert.equal(followupPayment.totalPaid,51000);

  // The approved-contract ceiling applies cumulatively across separate company reports.
  const contractCeilingReport=await repository.insertCompanyDealReport(leadId,companyId,{
    contactedAt:new Date(Date.parse(now)+9600).toISOString(),estimateAmount:100000,
    contractAmount:100000,paymentAmount:50000,paymentDate:"2026-12-08",
    noteCipher:security.encrypt("Synthetic contract ceiling check")
  },{actorSubject:"synthetic-company-user",createdAt:new Date(Date.parse(now)+9650).toISOString()});
  const contractCeilingReview=await repository.reviewCompanyDealReport(contractCeilingReport.reportId,{
    status:"confirmed",note:"Synthetic contract ceiling approval",reviewerSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+9700).toISOString()
  });
  assert.equal(contractCeilingReview.status,"confirmed");
  const overContractPayment=await repository.registerVerifiedPayment({reportId:contractCeilingReport.reportId,amount:49000.01,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-over-contract-reference"),referenceHash:security.hashOpaque("synthetic-over-contract-reference"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+9750).toISOString()});
  assert.equal(overContractPayment.reason,"VERIFIED_AMOUNT_EXCEEDS_APPROVED_CONTRACT");

  assert.equal((await repository.listNotifications(partnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.partner_first_payable"&&item.entityId===leadId).length,1);
  assert.equal((await repository.listNotifications(secondaryPartnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.partner_first_payable"&&item.entityId===leadId).length,1);
  const overCumulativePayment=await repository.registerVerifiedPayment({reportId:dealReport.reportId,amount:1,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-extra-reference"),referenceHash:security.hashOpaque("synthetic-extra-reference"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+10000).toISOString()});
  assert.equal(overCumulativePayment.reason,"VERIFIED_AMOUNT_EXCEEDS_REPORTED_PAYMENT");
  const duplicatePayment=await repository.registerVerifiedPayment({reportId:dealReport.reportId,amount:50000,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-bank-reference-001"),referenceHash:security.hashOpaque("synthetic-bank-reference-001"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+11000).toISOString()});
  assert.equal(duplicatePayment.reason,"PAYMENT_REFERENCE_ALREADY_REGISTERED");
  const overReported=await repository.registerVerifiedPayment({reportId:dealReport.reportId,amount:1,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-bank-reference-overreported"),referenceHash:security.hashOpaque("synthetic-bank-reference-overreported"),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+9500).toISOString()});
  assert.equal(overReported.reason,"VERIFIED_AMOUNT_EXCEEDS_REPORTED_PAYMENT");
  const paymentList=await repository.listAdminVerifiedPayments({limit:20,offset:0});
  assert.ok(paymentList.items.some(x=>x.paymentId===belowAdvance.paymentId&&x.reference==="synthetic-bank-reference-001"));
  const canonicalPaid=await pool.query("select paid_amount,status from leads where lead_id=$1",[leadId]);
  assert.equal(Number(canonicalPaid.rows[0].paid_amount),51000);
  // Concurrent administrator reconciliation must serialize on the report row and never over-verify its cap.
  const concurrentReport=await repository.insertCompanyDealReport(leadId,companyId,{
    contactedAt:new Date(Date.parse(now)+12000).toISOString(),estimateAmount:100000,
    contractAmount:100000,paymentAmount:1000,paymentDate:"2026-12-08",
    noteCipher:security.encrypt("Synthetic concurrent payment reconciliation")
  },{actorSubject:"synthetic-company-user",createdAt:new Date(Date.parse(now)+12500).toISOString()});
  const concurrentReview=await repository.reviewCompanyDealReport(concurrentReport.reportId,{
    status:"confirmed",note:"Synthetic concurrent report approval",reviewerSubject:"integration-admin",
    reviewedAt:new Date(Date.parse(now)+13000).toISOString()
  });
  assert.equal(concurrentReview.status,"confirmed");
  const concurrentPayments=await Promise.all([1,2].map(index=>repository.registerVerifiedPayment({
    reportId:concurrentReport.reportId,amount:700,paymentDate:"2026-12-08",
    referenceCipher:security.encrypt("synthetic-concurrent-bank-reference-"+index),
    referenceHash:security.hashOpaque("synthetic-concurrent-bank-reference-"+index),
    actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+14000+index*1000).toISOString()
  })));
  assert.equal(concurrentPayments.filter(result=>result.paymentId).length,1);
  assert.equal(concurrentPayments.filter(result=>result.reason==="VERIFIED_AMOUNT_EXCEEDS_REPORTED_PAYMENT").length,1);
  const concurrentLedger=await pool.query("select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where report_id=$1",[concurrentReport.reportId]);
  assert.equal(Number(concurrentLedger.rows[0].total),700);
  const paidAfterConcurrent=await pool.query("select paid_amount from leads where lead_id=$1",[leadId]);
  assert.equal(Number(paidAfterConcurrent.rows[0].paid_amount),51700);

  // Different reports for the same deal must still serialize on the lead row.
  // Only one 30,000 ₽ payment can fit into the remaining 48,300 ₽ contract balance.
  const crossReportA=await repository.insertCompanyDealReport(leadId,companyId,{
    contactedAt:new Date(Date.parse(now)+15000).toISOString(),estimateAmount:100000,
    contractAmount:100000,paymentAmount:30000,paymentDate:"2026-12-08",
    noteCipher:security.encrypt("Synthetic cross-report concurrency A")
  },{actorSubject:"synthetic-company-user",createdAt:new Date(Date.parse(now)+15100).toISOString()});
  const crossReportB=await repository.insertCompanyDealReport(leadId,companyId,{
    contactedAt:new Date(Date.parse(now)+15200).toISOString(),estimateAmount:100000,
    contractAmount:100000,paymentAmount:30000,paymentDate:"2026-12-08",
    noteCipher:security.encrypt("Synthetic cross-report concurrency B")
  },{actorSubject:"synthetic-company-user",createdAt:new Date(Date.parse(now)+15300).toISOString()});
  for(const report of [crossReportA,crossReportB]){
    const review=await repository.reviewCompanyDealReport(report.reportId,{
      status:"confirmed",note:"Synthetic cross-report concurrency approval",
      reviewerSubject:"integration-admin",reviewedAt:new Date(Date.parse(now)+15400).toISOString()
    });
    assert.equal(review.status,"confirmed");
  }
  const crossReportPayments=await Promise.all([crossReportA,crossReportB].map((report,index)=>
    repository.registerVerifiedPayment({
      reportId:report.reportId,amount:30000,paymentDate:"2026-12-08",
      referenceCipher:security.encrypt("synthetic-cross-report-payment-"+index),
      referenceHash:security.hashOpaque("synthetic-cross-report-payment-"+index),
      actorSubject:"integration-admin",createdAt:new Date(Date.parse(now)+15500+index*100).toISOString()
    })
  ));
  assert.equal(crossReportPayments.filter(result=>result?.paymentId).length,1);
  assert.equal(crossReportPayments.filter(result=>result?.reason==="VERIFIED_AMOUNT_EXCEEDS_APPROVED_CONTRACT").length,1);
  const crossReportLedger=await pool.query(
    "select coalesce(sum(amount),0)::numeric(14,2) total from verified_payments where lead_id=$1",[leadId]);
  assert.equal(Number(crossReportLedger.rows[0].total),81700);
  const unusedCrossReport=crossReportPayments[0]?.paymentId?crossReportB:crossReportA;
  await assert.rejects(pool.query(
    `insert into verified_payments(report_id,lead_id,company_id,partner_id,amount,payment_date,reference_cipher,reference_hash,created_by)
     values($1,$2,$3,$4,20000,'2026-12-08',$5,$6,'integration-admin')`,
    [unusedCrossReport.reportId,leadId,companyId,activated.partnerId,security.encrypt("over-contract-direct-insert"),security.hashOpaque("over-contract-direct-insert")]
  ),/VERIFIED_PAYMENT_EXCEEDS_APPROVED_CONTRACT/);
  // Customer payment ledger rows do not control the new company work-completion status.
  assert.equal(canonicalPaid.rows[0].status,"contract");
  await assert.rejects(pool.query("update verified_payments set amount=1 where payment_id=$1",[verified.paymentId]),/VERIFIED_PAYMENT_IMMUTABLE/);

  // Commission payout gates, exact tranche amounts, idempotency and post-payout locking.
  assert.equal(commissionTerms.adminAmount, 4000);
  assert.equal(commissionTerms.partnerAmount, 2000);
  const prematureSecond = await repository.recordCommissionPayment({
    leadId, kind: "partner_second", amount: 1000, paymentDate,
    referenceCipher: security.encrypt("synthetic-second-premature"),
    referenceHash: security.hashOpaque("synthetic-second-premature"),
    actorSubject: "integration-admin", recordedAt: new Date(Date.parse(now) + 16000).toISOString()
  });
  assert.equal(prematureSecond.reason, "PARTNER_FIRST_INSTALLMENT_REQUIRED");
  await assert.rejects(pool.query(
    `insert into commission_payments(lead_id,partner_id,payment_kind,amount,payment_date,reference_cipher,reference_hash,recorded_by)
     values($1,$2,'partner_second',1000,$5,$3,$4,'integration-admin')`,
    [leadId,activated.partnerId,security.encrypt("synthetic-direct-premature-second"),security.hashOpaque("synthetic-direct-premature-second"),paymentDate]
  ),/PARTNER_FIRST_INSTALLMENT_REQUIRED/);
  await assert.rejects(pool.query(
    `insert into commission_payments(lead_id,partner_id,payment_kind,amount,payment_date,reference_cipher,reference_hash,recorded_by)
     values($1,$2,'partner_first',1000,$5,$3,$4,'integration-admin')`,
    [leadId,crypto.randomUUID(),security.encrypt("synthetic-wrong-partner-first"),security.hashOpaque("synthetic-wrong-partner-first"),paymentDate]
  ),/COMMISSION_PAYMENT_PARTNER_MISMATCH/);
  const wrongAmount = await repository.recordCommissionPayment({
    leadId, kind: "admin_single", amount: 3999, paymentDate,
    referenceCipher: security.encrypt("synthetic-admin-wrong-amount"),
    referenceHash: security.hashOpaque("synthetic-admin-wrong-amount"),
    actorSubject: "integration-admin", recordedAt: new Date(Date.parse(now) + 17000).toISOString()
  });
  assert.equal(wrongAmount.reason, "COMMISSION_PAYMENT_AMOUNT_MISMATCH");
  const futurePaymentDate = new Date(Date.parse(paymentDate+"T12:00:00Z")+86400000).toISOString().slice(0,10);
  await assert.rejects(pool.query(
    `insert into commission_payments(lead_id,partner_id,payment_kind,amount,payment_date,reference_cipher,reference_hash,recorded_by)
     values($1,$2,'admin_single',4000,$5,$3,$4,'integration-admin')`,
    [leadId,activated.partnerId,security.encrypt("synthetic-future-commission-transfer"),
      security.hashOpaque("synthetic-future-commission-transfer"),futurePaymentDate]
  ),/COMMISSION_PAYMENT_DATE_IN_FUTURE/);
  const concurrentCommissionReference = "synthetic-concurrent-commission-bank-reference";
  const concurrentAdminPayouts = await Promise.all([1,2].map(index => repository.recordCommissionPayment({
    leadId, kind: "admin_single", amount: 4000, paymentDate: pastPaymentDate,
    referenceCipher: security.encrypt(concurrentCommissionReference),
    referenceHash: security.hashOpaque(concurrentCommissionReference),
    actorSubject: "integration-admin", recordedAt: new Date(Date.parse(now) + 18000 + index * 1000).toISOString()
  })));
  assert.equal(concurrentAdminPayouts.filter(result => result?.amount === 4000).length, 1);
  assert.equal(concurrentAdminPayouts.filter(result => result?.reason === "COMMISSION_PAYMENT_ALREADY_RECORDED").length, 1);
  const adminPayout = concurrentAdminPayouts.find(result => result?.amount === 4000);
  assert.ok(adminPayout?.paymentId);
  const reusedCommissionReference = await repository.recordCommissionPayment({
    leadId, kind: "partner_first", amount: 1000, paymentDate,
    referenceCipher: security.encrypt(concurrentCommissionReference),
    referenceHash: security.hashOpaque(concurrentCommissionReference),
    actorSubject: "integration-admin", recordedAt: new Date(Date.parse(now) + 19500).toISOString()
  });
  assert.equal(reusedCommissionReference.reason, "PAYMENT_REFERENCE_ALREADY_REGISTERED");


  // Complete the customer-payment ledger, close the object, and then release the partner's second tranche.
  const finalReport = await repository.insertCompanyDealReport(leadId, companyId, {
    contactedAt: new Date(Date.parse(now) + 22000).toISOString(),
    estimateAmount: 100000, contractAmount: 100000, paymentAmount: 18300,
    paymentDate, noteCipher: security.encrypt("Synthetic final customer installment")
  }, { actorSubject: "synthetic-company-user", createdAt: new Date(Date.parse(now) + 22500).toISOString() });
  assert.ok(finalReport.reportId);
  const finalReview = await repository.reviewCompanyDealReport(finalReport.reportId, {
    status: "confirmed", note: "Synthetic final payment approved", reviewerSubject: "integration-admin",
    reviewedAt: new Date(Date.parse(now) + 23000).toISOString()
  });
  assert.equal(finalReview.status, "confirmed");
  const finalCustomerPayment = await repository.registerVerifiedPayment({
    reportId: finalReport.reportId, amount: 18300, paymentDate,
    referenceCipher: security.encrypt("synthetic-final-customer-payment"),
    referenceHash: security.hashOpaque("synthetic-final-customer-payment"),
    actorSubject: "integration-admin", createdAt: new Date(Date.parse(now) + 23500).toISOString()
  });
  assert.equal(finalCustomerPayment.totalPaid, 100000);
  assert.equal(finalCustomerPayment.fullPaymentVerified, true);
  const successfulCloseout = await repository.updateCompanyLead(leadId, companyId, {
    status: "paid", note: "Synthetic work completion", workCompleted: true,
    actorSubject: "synthetic-company-user", updatedAt: new Date(Date.parse(now) + 24000).toISOString()
  });
  assert.equal(successfulCloseout.status, "paid");
  const prematureSecondPayout=await repository.recordCommissionPayment({
    leadId,kind:"partner_second",amount:1000,paymentDate:"2026-12-10",
    referenceCipher:security.encrypt("synthetic-premature-second-payout"),
    referenceHash:security.hashOpaque("synthetic-premature-second-payout"),
    actorSubject:"integration-admin",recordedAt:new Date(Date.parse(now)+24050).toISOString()
  });
  assert.equal(prematureSecondPayout.reason,"PARTNER_FIRST_INSTALLMENT_REQUIRED");
  const commissionBeforeFirst=(await repository.getPartnerCommission(activated.partnerId)).find(item=>item.leadId===leadId);
  assert.equal(commissionBeforeFirst.legacyHistory,true,
    "deals with old payout records remain visible as historical until reconciled");
  assert.equal(commissionBeforeFirst.payoutStatus,"historical");
  assert.equal((await repository.listNotifications(partnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.partner_second_payable"&&item.entityId===leadId).length,0,
    "the second-tranche notification must wait for the first payout");

  const partnerFirstPayout = await repository.recordCommissionPayment({
    leadId, kind: "partner_first", amount: 1000, paymentDate,
    referenceCipher: security.encrypt("synthetic-partner-first-payout"),
    referenceHash: security.hashOpaque("synthetic-partner-first-payout"),
    actorSubject: "integration-admin", recordedAt: new Date(Date.parse(now) + 24100).toISOString()
  });
  assert.equal(partnerFirstPayout.amount, 1000);
  const firstPayoutNotifications = await repository.listNotifications(partnerUserId, { limit: 100, offset: 0 });
  const firstPayoutNotices = firstPayoutNotifications.items.filter(item => item.eventType === "commission.payment_recorded" && item.entityId === leadId);
  assert.equal(firstPayoutNotices.length, 1);
  assert.match(firstPayoutNotices[0].body, /первая выплата/i);
  assert.equal((await repository.listNotifications(secondaryPartnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.payment_recorded"&&item.entityId===leadId).length,1);
  assert.equal((await repository.listNotifications(inactivePartnerUserId,{limit:100,offset:0})).items
    .some(item=>item.eventType==="commission.payment_recorded"&&item.entityId===leadId),false);
  assert.doesNotMatch(firstPayoutNotices[0].body, /администратор|общий пул|доля/i);

  const secondPayableNotices=(await repository.listNotifications(partnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.partner_second_payable"&&item.entityId===leadId);
  assert.equal(secondPayableNotices.length,1);
  assert.match(secondPayableNotices[0].body,/полная оплата/i);
  assert.equal((await repository.listNotifications(secondaryPartnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.partner_second_payable"&&item.entityId===leadId).length,1);
  assert.equal((await repository.listNotifications(inactivePartnerUserId,{limit:100,offset:0})).items
    .some(item=>item.eventType==="commission.partner_second_payable"&&item.entityId===leadId),false);
  const partnerSecondPayout = await repository.recordCommissionPayment({
    leadId, kind: "partner_second", amount: 1000, paymentDate,
    referenceCipher: security.encrypt("synthetic-partner-second-payout"),
    referenceHash: security.hashOpaque("synthetic-partner-second-payout"),
    actorSubject: "integration-admin", recordedAt: new Date(Date.parse(now) + 24500).toISOString()
  });
  assert.equal(partnerSecondPayout.amount, 1000);
  // Re-run the migration after payouts exist: it must be idempotent and preserve the paid ledger terms.
  await pool.query(platformRemainderMigration);
  const migratedPaidTerms = await pool.query("select platform_percent,admin_amount,partner_amount from deal_commission_terms where lead_id=$1",[leadId]);
  assert.equal(Number(migratedPaidTerms.rows[0].platform_percent),4);
  assert.equal(Number(migratedPaidTerms.rows[0].admin_amount),4000);
  assert.equal(Number(migratedPaidTerms.rows[0].partner_amount),2000);
  const allPayoutNotifications = await repository.listNotifications(partnerUserId, { limit: 100, offset: 0 });
  const payoutNotices = allPayoutNotifications.items.filter(item => item.eventType === "commission.payment_recorded" && item.entityId === leadId);
  assert.equal(payoutNotices.length, 2);
  assert.ok(payoutNotices.some(item => /окончательная выплата/i.test(item.body)));
  assert.equal((await repository.listNotifications(secondaryPartnerUserId,{limit:100,offset:0})).items
    .filter(item=>item.eventType==="commission.payment_recorded"&&item.entityId===leadId).length,2);
  assert.equal((await repository.listNotifications(inactivePartnerUserId,{limit:100,offset:0})).items
    .some(item=>item.eventType==="commission.payment_recorded"&&item.entityId===leadId),false);
  const reconciledPartnerCommission = await repository.getPartnerCommission(activated.partnerId);
  const reconciledLeadCommission = reconciledPartnerCommission.find(item => item.leadId === leadId);
  assert.equal(reconciledLeadCommission.paidAmount, 2000);
  assert.equal(reconciledLeadCommission.remainingAmount, 0);
  assert.deepEqual(reconciledLeadCommission.installments.map(item => item.status), ["paid", "paid"]);
  const adminLedgerAfterCloseout=await repository.listAdminCommission();
  const reconciledAdminDeal=adminLedgerAfterCloseout.items.find(item=>item.leadId===leadId);
  assert.ok(reconciledAdminDeal,"administrator ledger must retain the fully reconciled deal");
  assert.deepEqual(reconciledAdminDeal.expectedAmounts,{admin:4000,partner:2000,totalPool:6000});
  assert.deepEqual(reconciledAdminDeal.paidAmounts,{admin:4000,partner:2000});
  assert.deepEqual(reconciledAdminDeal.remainingPayableAmounts,{admin:0,partner:0});
  assert.deepEqual(reconciledAdminDeal.notYetAccruedAmounts,{admin:0,partner:0});
  assert.equal(reconciledAdminDeal.reconciliation.adminPayoutAboveAccrued,false);
  assert.equal(reconciledAdminDeal.reconciliation.partnerPayoutAboveAccrued,false);
  assert.equal(reconciledAdminDeal.reconciliation.adminPayoutAboveTerms,false);
  assert.equal(reconciledAdminDeal.reconciliation.partnerPayoutAboveTerms,false);
  assert.equal(reconciledAdminDeal.reconciliation.commissionPayoutAbovePool,false);
  assert.equal(Math.round((reconciledAdminDeal.paidAmounts.admin+reconciledAdminDeal.paidAmounts.partner)*100),
    Math.round(reconciledAdminDeal.expectedAmounts.totalPool*100),
    "platform remainder plus partner payouts must exactly equal the approved commission pool to the kopek");
  const dealTimeline = await repository.listAdminLeadEvents(leadId, { limit: 100 });
  assert.ok(dealTimeline.some(event => event.eventType === "status" && event.newStatus === "transferred"));
  assert.ok(dealTimeline.some(event => event.eventType === "audit" && event.action === "lead.contracts_recorded"));
  assert.ok(dealTimeline.some(event => event.eventType === "audit" && event.action === "lead.company_assigned"));
  assert.ok(dealTimeline.some(event => event.eventType === "company_report"));
  assert.ok(dealTimeline.some(event => event.eventType === "report_review"));
  assert.ok(dealTimeline.some(event => event.eventType === "customer_payment" && event.details.amount === 18300));
  assert.equal(dealTimeline.filter(event => event.eventType === "commission_payment").length, 3);
  assert.deepEqual(dealTimeline.map(event => Date.parse(event.createdAt)),
    [...dealTimeline.map(event => Date.parse(event.createdAt))].sort((a,b)=>a-b),
    "deal timeline must be chronological");


  const changedTermsAfterPayout = await repository.saveCommissionTerms(leadId, {
    estimateAmount: 110000, totalPoolPercent: 6, partnerPercent: 2,
    companyId, customerAdvanceRequired: 0, contractSignedAt: signedAt, objectAcceptedAt: acceptedAt,
    actorSubject: "integration-admin", confirmedAt: new Date(Date.parse(now) + 21000).toISOString()
  });
  assert.equal(changedTermsAfterPayout.reason, "COMMISSION_TERMS_LOCKED_AFTER_FINANCIAL_EVENT");
  const persistedTerms = await pool.query("select estimate_amount,admin_amount,partner_amount from deal_commission_terms where lead_id=$1", [leadId]);
  assert.equal(Number(persistedTerms.rows[0].estimate_amount), 100000);
  assert.equal(Number(persistedTerms.rows[0].admin_amount), 4000);
  assert.equal(Number(persistedTerms.rows[0].partner_amount), 2000);


  const duplicate = await repository.insertLead({ ...leadRecord, leadId: crypto.randomUUID(), createdAt: new Date(Date.now()+1).toISOString() });
  assert.equal(duplicate.status, "duplicate_check");
  assert.equal(duplicate.duplicateCandidate, true);

  const ownLeads = await repository.listPartnerLeads(activated.partnerId, { limit: 20, offset: 0 });
  // The duplicate candidate is still this partner's referral and remains visible in their own history.
  assert.equal(ownLeads.total, 3);
  assert.equal(ownLeads.items.some(item => item.leadId === leadId && item.status === "paid"), true);
  assert.equal(ownLeads.items.some(item => item.leadId === duplicate.leadId && item.status === "duplicate_check"), true);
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
  assert.equal(audit.rows[0].count, 9);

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

  // Append-only customer receipt corrections are isolated from the original verified receipt.
  const receiptAdjustmentBase = {
    paymentId: finalCustomerPayment.paymentId,
    reportId: finalReport.reportId,
    leadId,
    companyId,
    partnerId: activated.partnerId
  };
  const refundAdjustment = await pool.query(
    `insert into verified_payment_adjustments
      (payment_id,report_id,lead_id,company_id,partner_id,adjustment_kind,amount,adjustment_date,
       reference_cipher,reference_hash,reason_cipher,idempotency_key,created_by)
     values ($1,$2,$3,$4,$5,'refund',3000,$6,$7,$8,$9,$10,'integration-admin')
     returning adjustment_id`,
    [receiptAdjustmentBase.paymentId,receiptAdjustmentBase.reportId,leadId,companyId,activated.partnerId,
      paymentDate,security.encrypt("synthetic-customer-refund"),security.hashOpaque("synthetic-customer-refund"),
      security.encrypt("Synthetic verified customer refund"),"refund-"+crypto.randomUUID()]
  );
  assert.ok(refundAdjustment.rows[0].adjustment_id);
  const reversalAdjustment = await pool.query(
    `insert into verified_payment_adjustments
      (payment_id,report_id,lead_id,company_id,partner_id,adjustment_kind,amount,adjustment_date,
       reason_cipher,idempotency_key,created_by)
     values ($1,$2,$3,$4,$5,'reversal',2000,$6,$7,$8,'integration-admin')
     returning adjustment_id`,
    [receiptAdjustmentBase.paymentId,receiptAdjustmentBase.reportId,leadId,companyId,activated.partnerId,
      paymentDate,security.encrypt("Synthetic correction of an erroneous receipt confirmation"),"reversal-"+crypto.randomUUID()]
  );
  assert.ok(reversalAdjustment.rows[0].adjustment_id);

  await assert.rejects(pool.query(
    `insert into verified_payment_adjustments
      (payment_id,report_id,lead_id,company_id,partner_id,adjustment_kind,amount,adjustment_date,
       reason_cipher,idempotency_key,created_by)
     values ($1,$2,$3,$4,$5,'reversal',1,$6,$7,$8,'integration-admin')`,
    [receiptAdjustmentBase.paymentId,receiptAdjustmentBase.reportId,leadId,companyId,activated.partnerId,
      paymentDate,security.encrypt("Repeated idempotency key must be rejected"),(await pool.query("select idempotency_key from verified_payment_adjustments where adjustment_id=$1",[reversalAdjustment.rows[0].adjustment_id])).rows[0].idempotency_key]
  ),/verified_payment_adjustments_idempotency_uidx/);


  await assert.rejects(pool.query(
    `insert into verified_payment_adjustments
      (payment_id,report_id,lead_id,company_id,partner_id,adjustment_kind,amount,adjustment_date,
       reference_cipher,reference_hash,reason_cipher,idempotency_key,created_by)
     values ($1,$2,$3,$4,$5,'refund',1,$6,$7,$8,$9,$10,'integration-admin')`,
    [receiptAdjustmentBase.paymentId,receiptAdjustmentBase.reportId,leadId,companyId,activated.partnerId,
      paymentDate,security.encrypt("reused-original-reference"),security.hashOpaque("synthetic-final-customer-payment"),
      security.encrypt("Duplicate reference must be rejected"),"duplicate-original-"+crypto.randomUUID()]
  ),/VERIFIED_PAYMENT_ADJUSTMENT_REFERENCE_ALREADY_REGISTERED/);
  const futureAdjustmentDate = new Date(Date.parse(paymentDate+"T12:00:00Z")+86400000).toISOString().slice(0,10);
  await assert.rejects(pool.query(
    `insert into verified_payment_adjustments
      (payment_id,report_id,lead_id,company_id,partner_id,adjustment_kind,amount,adjustment_date,
       reason_cipher,idempotency_key,created_by)
     values ($1,$2,$3,$4,$5,'reversal',1,$6,$7,$8,'integration-admin')`,
    [receiptAdjustmentBase.paymentId,receiptAdjustmentBase.reportId,leadId,companyId,activated.partnerId,
      futureAdjustmentDate,security.encrypt("Future-dated adjustment must be rejected"),"future-"+crypto.randomUUID()]
  ),/VERIFIED_PAYMENT_ADJUSTMENT_DATE_IN_FUTURE/);

  const adjustedReceipt = await pool.query(
    "select amount,(select coalesce(sum(amount),0) from verified_payment_adjustments where payment_id=$1) adjusted from verified_payments where payment_id=$1",
    [finalCustomerPayment.paymentId]
  );
  assert.equal(Number(adjustedReceipt.rows[0].amount),18300,"the original receipt must remain unchanged");
  assert.equal(Number(adjustedReceipt.rows[0].adjusted),5000);
  await assert.rejects(pool.query(
    `insert into verified_payment_adjustments
      (payment_id,report_id,lead_id,company_id,partner_id,adjustment_kind,amount,adjustment_date,
       reason_cipher,idempotency_key,created_by)
     values ($1,$2,$3,$4,$5,'reversal',13301,$6,$7,$8,'integration-admin')`,
    [receiptAdjustmentBase.paymentId,receiptAdjustmentBase.reportId,leadId,companyId,activated.partnerId,
      paymentDate,security.encrypt("Over-adjustment must be rejected"),"over-"+crypto.randomUUID()]
  ),/VERIFIED_PAYMENT_ADJUSTMENT_EXCEEDS_SOURCE/);
  await assert.rejects(pool.query(
    "update verified_payment_adjustments set amount=1 where adjustment_id=$1",
    [refundAdjustment.rows[0].adjustment_id]
  ),/VERIFIED_PAYMENT_ADJUSTMENT_IMMUTABLE/);
  await assert.rejects(pool.query(
    "delete from verified_payment_adjustments where adjustment_id=$1",
    [refundAdjustment.rows[0].adjustment_id]
  ),/VERIFIED_PAYMENT_ADJUSTMENT_IMMUTABLE/);
  const concurrentAdjustmentResults = await Promise.all([1,2].map(index=>pool.query(
    `insert into verified_payment_adjustments
      (payment_id,report_id,lead_id,company_id,partner_id,adjustment_kind,amount,adjustment_date,
       reason_cipher,idempotency_key,created_by)
     values ($1,$2,$3,$4,$5,'reversal',7000,$6,$7,$8,'integration-admin')`,
    [receiptAdjustmentBase.paymentId,receiptAdjustmentBase.reportId,leadId,companyId,activated.partnerId,
      paymentDate,security.encrypt("Concurrent adjustment "+index),"concurrent-"+crypto.randomUUID()]
  ).then(()=>({ok:true})).catch(error=>({ok:false,code:error.message}))));
  assert.equal(concurrentAdjustmentResults.filter(result=>result.ok).length,1);
  assert.equal(concurrentAdjustmentResults.filter(result=>!result.ok&&/VERIFIED_PAYMENT_ADJUSTMENT_EXCEEDS_SOURCE/.test(result.code)).length,1);
  const finalAdjustedReceipt = await pool.query(
    "select coalesce(sum(amount),0)::numeric(14,2) adjusted from verified_payment_adjustments where payment_id=$1",
    [finalCustomerPayment.paymentId]
  );
  assert.equal(Number(finalAdjustedReceipt.rows[0].adjusted),12000);
  const originalReceiptStillPresent = await pool.query(
    "select amount,reference_hash from verified_payments where payment_id=$1",[finalCustomerPayment.paymentId]
  );
  assert.equal(Number(originalReceiptStillPresent.rows[0].amount),18300);
  assert.equal(originalReceiptStillPresent.rows[0].reference_hash,security.hashOpaque("synthetic-final-customer-payment"));
  const effectiveReceipt = await pool.query(
    "select gross_amount,refunded_amount,reversed_amount,adjusted_amount,net_amount,adjustment_count from verified_payment_net_by_payment where payment_id=$1",
    [finalCustomerPayment.paymentId]
  );
  assert.equal(Number(effectiveReceipt.rows[0].gross_amount),18300);
  assert.equal(Number(effectiveReceipt.rows[0].refunded_amount),3000);
  assert.equal(Number(effectiveReceipt.rows[0].reversed_amount),9000);
  assert.equal(Number(effectiveReceipt.rows[0].adjusted_amount),12000);
  assert.equal(Number(effectiveReceipt.rows[0].net_amount),6300);
  assert.equal(Number(effectiveReceipt.rows[0].adjustment_count),3);
  const leadNetReceipts = await pool.query(
    "select gross_amount,refunded_amount,reversed_amount,adjusted_amount,net_amount from verified_payment_net_by_lead where lead_id=$1",
    [leadId]
  );
  assert.ok(leadNetReceipts.rowCount===1);
  assert.equal(Number(leadNetReceipts.rows[0].net_amount),
    Number(leadNetReceipts.rows[0].gross_amount)-Number(leadNetReceipts.rows[0].adjusted_amount));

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
    `insert into leads(partner_id,company_id,client_name_cipher,client_phone_cipher,phone_hash,consent_at,consent_version,contract_amount)
     values($1,$2,$3,$4,$5,$6,'settlement-integration-v1',100000) returning lead_id`,
    [activated.partnerId,companyId,security.encrypt("Settlement Test Client"),security.encrypt("+79990000111"),
      "settlement-phone-"+crypto.randomUUID(),now]
  );
  const settlementLeadId = settlementLeadInsert.rows[0].lead_id;
  await pool.query(
    `insert into deal_commission_terms
      (lead_id,partner_id,company_id,estimate_amount,total_pool_percent,partner_percent,admin_amount,partner_amount,customer_advance_required,confirmed_by)
     values($1,$2,$3,100000,6,2,4000,2000,8000,'integration-admin')`,
    [settlementLeadId,activated.partnerId,companyId]
  );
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
  for(const secret of ["totalPoolPercent","platformPercent","adminPercent","adminAmount","platformRetainedFromReceived"])
    assert.equal(Object.hasOwn(partnerSettlementProjection,secret),false,
      "partner projection must not disclose platform or total pool figures");
  const adminSettlementProjection=await repository.listAdminCommissionSettlements();
  assert.equal(adminSettlementProjection.available,true);
  const adminSettlement=adminSettlementProjection.settlements.find(item=>item.leadId===settlementLeadId);
  assert.equal(adminSettlement.poolReceived,6000);
  assert.equal(adminSettlement.platformRetainedFromReceived,4000);

  // A company can close completed work without reporting or verifying any customer payments.
  await pool.query("update leads set status='contract' where lead_id=$1",[settlementLeadId]);
  const workClosedWithoutCustomerPayment=await repository.updateCompanyLead(settlementLeadId,companyId,{
    status:"paid",note:"Synthetic completed work; no customer payment data supplied",workCompleted:true,
    actorSubject:"synthetic-company-user",updatedAt:new Date(Date.parse(now)+26000).toISOString()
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
