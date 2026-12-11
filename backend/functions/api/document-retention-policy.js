const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_RETENTION_DAYS = 36500;

function validDate(value) {
  if (value == null || value === "") return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isFinite(date.getTime()) ? date : null;
}

function validDuration(value) {
  return Number.isSafeInteger(value) && value >= 1 && value <= MAX_RETENTION_DAYS;
}

/**
 * Evaluate whether a rejected document has reached the point where an
 * administrator may review its retention disposition.
 *
 * This function never authorizes or performs deletion. An explicit approved
 * policy, a known terminal-state timestamp, and an explicit no-hold signal
 * are all required. Missing information always fails closed.
 */
export function evaluateDocumentRetention({ document, policy, now = new Date() } = {}) {
  const currentTime = validDate(now);
  if (!currentTime) return { eligibleForAdminReview: false, reason: "INVALID_CLOCK" };
  if (!document || typeof document !== "object") return { eligibleForAdminReview: false, reason: "DOCUMENT_REQUIRED" };
  if (!policy || policy.enabled !== true) return { eligibleForAdminReview: false, reason: "RETENTION_POLICY_DISABLED" };
  if (!validDate(policy.approvedAt) || !String(policy.approvedBy || "").trim()) {
    return { eligibleForAdminReview: false, reason: "RETENTION_POLICY_NOT_APPROVED" };
  }
  if (validDate(policy.approvedAt).getTime() > currentTime.getTime()) {
    return { eligibleForAdminReview: false, reason: "RETENTION_POLICY_APPROVAL_IN_FUTURE" };
  }
  if (document.legalHold !== false) return { eligibleForAdminReview: false, reason: "LEGAL_HOLD_OR_HOLD_STATUS_UNKNOWN" };
  const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  if (!uuidPattern.test(String(document.documentId || "")) || !uuidPattern.test(String(document.versionId || ""))) {
    return { eligibleForAdminReview: false, reason: "DOCUMENT_IDENTITY_INVALID" };
  }
  if (document.uploadStatus !== "quarantined") {
    return { eligibleForAdminReview: false, reason: "DOCUMENT_NOT_IN_QUARANTINE" };
  }
  if (document.storageKey !== `quarantine/${document.documentId}/${document.versionId}`) {
    return { eligibleForAdminReview: false, reason: "DOCUMENT_STORAGE_KEY_MISMATCH" };
  }
  if (!/^[0-9a-f]{64}$/.test(String(document.sha256Hex || ""))) {
    return { eligibleForAdminReview: false, reason: "DOCUMENT_DIGEST_INVALID" };
  }

  let retentionClass;
  let anchorValue;
  if (document.scanStatus === "rejected") {
    retentionClass = "infected";
    anchorValue = document.scanCompletedAt;
  } else if (document.reviewStatus === "rejected") {
    retentionClass = "rejected";
    anchorValue = document.reviewedAt;
  } else {
    return { eligibleForAdminReview: false, reason: "DOCUMENT_NOT_TERMINALLY_REJECTED" };
  }

  const durationDays = policy.durationsDays?.[retentionClass];
  if (!validDuration(durationDays)) {
    return { eligibleForAdminReview: false, reason: "RETENTION_DURATION_NOT_APPROVED", retentionClass };
  }
  const anchor = validDate(anchorValue);
  if (!anchor) return { eligibleForAdminReview: false, reason: "RETENTION_ANCHOR_MISSING", retentionClass };
  const retentionUntil = new Date(anchor.getTime() + durationDays * DAY_MS);
  if (retentionUntil.getTime() > currentTime.getTime()) {
    return {
      eligibleForAdminReview: false,
      reason: "RETENTION_PERIOD_ACTIVE",
      retentionClass,
      retentionUntil: retentionUntil.toISOString()
    };
  }

  return {
    eligibleForAdminReview: true,
    deletionAuthorized: false,
    requiresSeparateAdminDecision: true,
    reason: "RETENTION_PERIOD_ELAPSED_REVIEW_REQUIRED",
    retentionClass,
    retentionUntil: retentionUntil.toISOString(),
    policyApprovedAt: validDate(policy.approvedAt).toISOString(),
    policyApprovedBy: String(policy.approvedBy).trim()
  };
}
