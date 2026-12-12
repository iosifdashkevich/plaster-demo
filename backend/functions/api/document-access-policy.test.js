import test from "node:test";
import assert from "node:assert/strict";
import {
  canCreateDocument,
  canReadDocument,
  canReviewDocument,
  canSetVersionReviewStatus,
  DOCUMENT_CATEGORIES,
  isDocumentAudience,
  isDocumentCategory
} from "./document-access-policy.js";

const admin = { role: "admin", userId: "admin-1" };
const partner = { role: "partner", partnerId: "partner-1" };
const verifiedCompany = {
  role: "company", companyId: "company-1", companyStatus: "active",
  representativeVerificationStatus: "verified"
};
const pendingCompany = {
  ...verifiedCompany, representativeVerificationStatus: "pending"
};

test("document taxonomy is explicit and rejects unknown categories/audiences", () => {
  assert.equal(isDocumentCategory("company_estimate"), true);
  assert.equal(new Set(DOCUMENT_CATEGORIES).size, DOCUMENT_CATEGORIES.length, "document category registry must not contain duplicates");
  assert.equal(isDocumentCategory("public_file"), false);
  assert.equal(isDocumentAudience("assigned_parties_and_admin"), true);
  assert.equal(isDocumentAudience("public"), false);
});

test("partner can submit source material only for their own lead", () => {
  assert.equal(canCreateDocument(partner, {
    category: "partner_source_material", partnerId: "partner-1",
    leadId: "lead-1", companyId: null
  }), true);
  assert.equal(canCreateDocument(partner, {
    category: "company_estimate", partnerId: "partner-1",
    leadId: "lead-1", companyId: null
  }), false);
  assert.equal(canCreateDocument(partner, {
    category: "partner_source_material", partnerId: "partner-2",
    leadId: "lead-1", companyId: null
  }), false);
});

test("pending company representative may upload only own company verification files", () => {
  assert.equal(canCreateDocument(pendingCompany, {
    category: "company_registration", companyId: "company-1", leadId: null
  }), true);
  assert.equal(canCreateDocument(pendingCompany, {
    category: "representative_authority", companyId: "company-1", leadId: null
  }), true);
  assert.equal(canCreateDocument(pendingCompany, {
    category: "company_estimate", companyId: "company-1", leadId: "lead-1"
  }), false);
  assert.equal(canCreateDocument(pendingCompany, {
    category: "company_registration", companyId: "company-2", leadId: null
  }), false);
});

test("verified company can upload deal documents only for its own company scope and cannot upload customer payment evidence", () => {
  assert.equal(canCreateDocument(verifiedCompany, {
    category: "company_estimate", companyId: "company-1", leadId: "lead-1"
  }), true);
  assert.equal(canCreateDocument(verifiedCompany, {
    category: "partner_company_contract", companyId: "company-1", leadId: "lead-1"
  }), true);
  assert.equal(canCreateDocument(verifiedCompany, {
    category: "customer_payment_confirmation", companyId: "company-1", leadId: "lead-1"
  }), false, "customer payment confirmation is outside the OBEKTIKA workflow");
  assert.equal(canReadDocument(verifiedCompany, {
    category: "customer_payment_confirmation", companyId: "company-1", partnerId: "partner-1",
    leadId: "lead-1", audience: "assigned_parties_and_admin"
  }), true, "historical records remain readable for audit");
  assert.equal(canCreateDocument(verifiedCompany, {
    category: "partner_company_contract", companyId: "company-2", leadId: "lead-1"
  }), false);
});

test("verified company can upload its own platform agreement without a lead", () => {
  assert.equal(canCreateDocument(verifiedCompany, {
    category: "platform_company_contract", companyId: "company-1", leadId: null
  }), true);
  assert.equal(canCreateDocument(pendingCompany, {
    category: "platform_company_contract", companyId: "company-1", leadId: null
  }), false);
  assert.equal(canCreateDocument({ ...verifiedCompany, companyId: "company-2" }, {
    category: "platform_company_contract", companyId: "company-1", leadId: null
  }), false);
  assert.equal(canCreateDocument(verifiedCompany, {
    category: "platform_company_contract", companyId: "company-1", leadId: "lead-1"
  }), false);
});

test("partner and company read only documents explicitly shared with their role and own scope", () => {
  const partnerFile = {
    category: "partner_source_material", partnerId: "partner-1", leadId: "lead-1",
    audience: "partner_and_admin"
  };
  const sharedDealFile = {
    category: "company_estimate", partnerId: "partner-1", companyId: "company-1",
    leadId: "lead-1", audience: "assigned_parties_and_admin"
  };
  const partnerSourceSharedFile = {
    category: "partner_source_material", partnerId: "partner-1", companyId: "company-1",
    leadId: "lead-1", audience: "assigned_parties_and_admin"
  };
  assert.equal(canReadDocument(partner, partnerFile), true);
  assert.equal(canReadDocument(partner, sharedDealFile), true);
  assert.equal(canReadDocument(partner, partnerSourceSharedFile), true);
  assert.equal(canReadDocument(verifiedCompany, partnerSourceSharedFile), true,
    "assigned company must be able to read partner source material explicitly shared with assigned parties");
  assert.equal(canReadDocument({ ...verifiedCompany, companyId: "company-2" }, partnerSourceSharedFile), false);
  assert.equal(canReadDocument({ ...partner, partnerId: "partner-2" }, sharedDealFile), false);
  assert.equal(canReadDocument(verifiedCompany, sharedDealFile), true);
  assert.equal(canReadDocument({ ...verifiedCompany, companyId: "company-2" }, sharedDealFile), false);
  assert.equal(canReadDocument(pendingCompany, sharedDealFile), false);
});

test("verified company can read its own platform agreement without a lead scope", () => {
  const agreement = {
    category: "platform_company_contract", companyId: "company-1",
    leadId: null, audience: "company_and_admin"
  };
  assert.equal(canReadDocument(verifiedCompany, agreement), true);
  assert.equal(canReadDocument(pendingCompany, agreement), false);
  assert.equal(canReadDocument({ ...verifiedCompany, companyId: "company-2" }, agreement), false);
  assert.equal(canReadDocument(verifiedCompany, { ...agreement, audience: "admin_only" }), false);
});

test("company verification files remain visible to their own pending company and admin only", () => {
  const verificationFile = {
    category: "company_registration", companyId: "company-1",
    audience: "company_and_admin"
  };
  assert.equal(canReadDocument(pendingCompany, verificationFile), true);
  assert.equal(canReadDocument(verifiedCompany, verificationFile), true);
  assert.equal(canReadDocument({ ...pendingCompany, companyId: "company-2" }, verificationFile), false);
  assert.equal(canReadDocument(partner, verificationFile), false);
  assert.equal(canReadDocument(admin, verificationFile), true);
  assert.equal(canReadDocument(pendingCompany, { ...verificationFile, audience: "admin_only" }), false);
});

test("administrator access block prevents partner and company downloads but preserves admin investigation access",()=>{
 const blocked={category:"company_estimate",partnerId:"partner-1",companyId:"company-1",
   leadId:"lead-1",audience:"assigned_parties_and_admin",accessBlockedAt:"2026-12-11T12:00:00.000Z"};
 assert.equal(canReadDocument(partner,blocked),false);
 assert.equal(canReadDocument(verifiedCompany,blocked),false);
 assert.equal(canReadDocument(admin,blocked),true);
 assert.equal(canReadDocument(partner,{...blocked,accessBlockedAt:null}),true);
});

test("admin-only, deleted and unknown-audience documents are never disclosed to non-admins", () => {
  const base = { category: "company_estimate", partnerId: "partner-1", companyId: "company-1" };
  assert.equal(canReadDocument(partner, { ...base, audience: "admin_only" }), false);
  assert.equal(canReadDocument(partner, { ...base, audience: "partner_and_admin", deletedAt: "2026-12-11" }), false);
  assert.equal(canReadDocument(partner, { ...base, audience: "public" }), false);
  assert.equal(canReadDocument(partner, { ...base, audience: "partner_and_admin" }), false,
    "lead-scoped partner documents must always reference a lead");
});

test("only administrator can review a clean or unscanned pending version", () => {
  const document = { documentId: "doc-1" };
  const version = { scanStatus: "clean", reviewStatus: "pending_review" };
  const unscannedVersion = { scanStatus: "not_scanned", reviewStatus: "pending_review" };
  assert.equal(canReviewDocument(admin, document), true);
  assert.equal(canReviewDocument(partner, document), false);
  assert.equal(canSetVersionReviewStatus(admin, version, "approved"), true);
  assert.equal(canSetVersionReviewStatus(admin, unscannedVersion, "approved"), true);
  assert.equal(canSetVersionReviewStatus(admin, { ...version, scanStatus: "pending" }, "approved"), false);
  assert.equal(canSetVersionReviewStatus(admin, { ...version, reviewStatus: "approved" }, "rejected"), false);
  assert.equal(canSetVersionReviewStatus(partner, unscannedVersion, "approved"), false);
});
