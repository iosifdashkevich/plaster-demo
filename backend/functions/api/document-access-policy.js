/**
 * Provider-neutral document access policy for OBEKTIKA.
 *
 * This module deliberately does not issue upload/download URLs or expose object keys.
 * A storage adapter and authenticated API route must call these predicates before
 * creating an upload intent, returning metadata, or granting a short-lived download.
 */
export const DOCUMENT_CATEGORIES = Object.freeze([
  "partner_source_material",
  "company_estimate",
  "customer_company_contract",
  "platform_company_contract",
  "partner_company_contract",
  "platform_company_contract",
  "customer_payment_confirmation",
  "acceptance_act",
  "company_registration",
  "representative_authority",
  "platform_company_contract"
]);

export const DOCUMENT_AUDIENCES = Object.freeze([
  "admin_only",
  "partner_and_admin",
  "company_and_admin",
  "assigned_parties_and_admin"
]);

const PROFILE_CATEGORIES = new Set(["company_registration", "representative_authority"]);
const PARTNER_UPLOAD_CATEGORIES = new Set(["partner_source_material"]);
const COMPANY_UPLOAD_CATEGORIES = new Set([
  "company_estimate",
  "customer_company_contract",
  "partner_company_contract",
  "platform_company_contract",
  "customer_payment_confirmation",
  "acceptance_act",
  "company_registration",
  "representative_authority"
]);

function isAdmin(actor) {
  return actor?.role === "admin" && typeof actor.userId === "string" && actor.userId.length > 0;
}

function isCompanyVerified(actor) {
  return actor?.role === "company" &&
    actor.companyStatus === "active" &&
    actor.representativeVerificationStatus === "verified";
}

function isAssignedCompany(actor, document) {
  return isCompanyVerified(actor) &&
    typeof actor.companyId === "string" &&
    actor.companyId === document.companyId;
}

function isOwningPartner(actor, document) {
  return actor?.role === "partner" &&
    typeof actor.partnerId === "string" &&
    actor.partnerId === document.partnerId;
}

/**
 * Profile verification files are the only company documents available before
 * representative approval. They remain private to that company and administrators.
 */
export function canCreateDocument(actor, input) {
  if (isAdmin(actor)) return DOCUMENT_CATEGORIES.includes(input?.category);

  if (actor?.role === "partner") {
    return PARTNER_UPLOAD_CATEGORIES.has(input?.category) &&
      typeof actor.partnerId === "string" &&
      actor.partnerId.length > 0 &&
      typeof input?.leadId === "string" &&
      input.leadId.length > 0 &&
      input.partnerId === actor.partnerId &&
      input.companyId == null;
  }

  if (actor?.role === "company") {
    if (!COMPANY_UPLOAD_CATEGORIES.has(input?.category) ||
        typeof actor.companyId !== "string" ||
        input?.companyId !== actor.companyId) return false;

    if (PROFILE_CATEGORIES.has(input.category)) {
      return input.leadId == null;
    }

    if (input.category === "platform_company_contract") {
      return isCompanyVerified(actor) && input.leadId == null;
    }

    return isCompanyVerified(actor) &&
      typeof input?.leadId === "string" &&
      input.leadId.length > 0;
  }

  return false;
}

/**
 * The caller must load the document through a tenant-scoped repository query;
 * this predicate is a second authorization layer, not a replacement for scoping.
 */
export function canReadDocument(actor, document) {
  if (!actor || !document || document.deletedAt) return false;
  if (isAdmin(actor)) return true;
  if (document.accessBlockedAt) return false;

  if (document.audience === "admin_only") return false;

  if (actor.role === "company") {
    if (PROFILE_CATEGORIES.has(document.category) && document.companyId === actor.companyId) {
      return actor.companyStatus === "active" && document.audience === "company_and_admin";
    }
    if (document.category === "platform_company_contract" &&
        document.companyId === actor.companyId && document.leadId == null) {
      return actor.companyStatus === "active" &&
        actor.representativeVerificationStatus === "verified" &&
        document.audience === "company_and_admin";
    }
    if (!isAssignedCompany(actor, document) || typeof document.leadId !== "string") return false;
    return document.audience === "company_and_admin" ||
      document.audience === "assigned_parties_and_admin";
  }

  if (isOwningPartner(actor, document) && typeof document.leadId === "string") {
    return document.audience === "partner_and_admin" ||
      document.audience === "assigned_parties_and_admin";
  }

  return false;
}

export function canReviewDocument(actor, document) {
  return isAdmin(actor) && Boolean(document) && !document.deletedAt;
}

/**
 * A review is bound to an immutable version. Replacing a file creates a new
 * version and must not carry the previous version's approval forward.
 */
export function canSetVersionReviewStatus(actor, version, nextStatus) {
  return isAdmin(actor) &&
    version?.scanStatus === "clean" &&
    ["approved", "rejected"].includes(nextStatus) &&
    version.reviewStatus === "pending_review";
}

export function isDocumentCategory(value) {
  return DOCUMENT_CATEGORIES.includes(value);
}

export function isDocumentAudience(value) {
  return DOCUMENT_AUDIENCES.includes(value);
}
