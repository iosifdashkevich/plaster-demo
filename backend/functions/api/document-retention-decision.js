const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const REASON_CODES = new Set([
  "retain_business_need",
  "retain_evidence_preservation",
  "legal_review_required",
  "retention_elapsed_no_hold"
]);
const DISPOSITIONS = new Set(["retain", "legal_review", "approve_erasure_review"]);

function validDate(value) {
  if (value == null || value === "") return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isFinite(date.getTime()) ? date : null;
}

/**
 * Validate a separate administrator's disposition after retention eligibility.
 * This is an audit decision only: it never authorizes or performs object deletion.
 */
export function evaluateRetentionDisposition({ eligibility, policy, decision, now = new Date() } = {}) {
  const currentTime = validDate(now);
  if (!currentTime) return { accepted: false, reason: "INVALID_CLOCK", deletionAuthorized: false };
  if (eligibility?.eligibleForAdminReview !== true || eligibility?.deletionAuthorized !== false) {
    return { accepted: false, reason: "RETENTION_REVIEW_NOT_ELIGIBLE", deletionAuthorized: false };
  }
  if (!policy || policy.enabled !== true || !String(policy.version || "").trim()) {
    return { accepted: false, reason: "APPROVED_POLICY_VERSION_REQUIRED", deletionAuthorized: false };
  }
  if (!decision || typeof decision !== "object") {
    return { accepted: false, reason: "DECISION_REQUIRED", deletionAuthorized: false };
  }
  const actor = String(decision.actorSubject || "").trim();
  const approver = String(policy.approvedBy || "").trim();
  if (!actor || !approver || actor === approver) {
    return { accepted: false, reason: "INDEPENDENT_ADMIN_REQUIRED", deletionAuthorized: false };
  }
  const decidedAt = validDate(decision.decidedAt);
  if (!decidedAt || decidedAt.getTime() > currentTime.getTime()) {
    return { accepted: false, reason: "DECISION_TIMESTAMP_INVALID", deletionAuthorized: false };
  }
  if (decision.legalHold !== false) {
    return { accepted: false, reason: "LEGAL_HOLD_OR_HOLD_STATUS_UNKNOWN", deletionAuthorized: false };
  }
  if (!UUID_PATTERN.test(String(decision.auditEventId || ""))) {
    return { accepted: false, reason: "AUDIT_REFERENCE_REQUIRED", deletionAuthorized: false };
  }
  const disposition = String(decision.disposition || "");
  if (!DISPOSITIONS.has(disposition)) {
    return { accepted: false, reason: "DISPOSITION_INVALID", deletionAuthorized: false };
  }
  const reasonCode = String(decision.reasonCode || "");
  if (!REASON_CODES.has(reasonCode)) {
    return { accepted: false, reason: "REASON_CODE_INVALID", deletionAuthorized: false };
  }
  if (disposition === "retain" && !reasonCode.startsWith("retain_")) {
    return { accepted: false, reason: "REASON_DISPOSITION_MISMATCH", deletionAuthorized: false };
  }
  if (disposition === "legal_review" && reasonCode !== "legal_review_required") {
    return { accepted: false, reason: "REASON_DISPOSITION_MISMATCH", deletionAuthorized: false };
  }
  if (disposition === "approve_erasure_review" && reasonCode !== "retention_elapsed_no_hold") {
    return { accepted: false, reason: "REASON_DISPOSITION_MISMATCH", deletionAuthorized: false };
  }

  return {
    accepted: true,
    deletionAuthorized: false,
    requiresSeparateErasureAuthorization: disposition === "approve_erasure_review",
    disposition,
    reasonCode,
    decidedAt: decidedAt.toISOString(),
    actorSubject: actor,
    policyVersion: String(policy.version).trim(),
    auditEventId: decision.auditEventId
  };
}
