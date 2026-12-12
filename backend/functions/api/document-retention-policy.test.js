import test from "node:test";
import assert from "node:assert/strict";
import { evaluateDocumentRetention } from "./document-retention-policy.js";

const policy = {
  enabled: true,
  approvedAt: "2026-01-01T00:00:00.000Z",
  approvedBy: "admin:policy-approval",
  durationsDays: { infected: 30, rejected: 90 }
};
const base = {
  documentId: "11111111-1111-4111-8111-111111111111",
  versionId: "22222222-2222-4222-8222-222222222222",
  storageKey: "quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
  sha256Hex: "a".repeat(64),
  uploadStatus: "quarantined",
  scanStatus: "clean",
  reviewStatus: "rejected",
  reviewedAt: "2026-01-01T00:00:00.000Z",
  scanCompletedAt: "2026-01-01T00:00:00.000Z",
  legalHold: false
};

test("does not evaluate retention while policy is disabled or unapproved", () => {
  assert.equal(evaluateDocumentRetention({ document: base, policy: { ...policy, enabled: false }, now: "2026-12-01" }).reason, "RETENTION_POLICY_DISABLED");
  assert.equal(evaluateDocumentRetention({ document: base, policy: { ...policy, approvedBy: "" }, now: "2026-12-01" }).reason, "RETENTION_POLICY_NOT_APPROVED");
});

test("unknown or active legal hold always blocks retention review", () => {
  assert.equal(evaluateDocumentRetention({ document: { ...base, legalHold: undefined }, policy, now: "2026-12-01" }).reason, "LEGAL_HOLD_OR_HOLD_STATUS_UNKNOWN");
  assert.equal(evaluateDocumentRetention({ document: { ...base, legalHold: true }, policy, now: "2026-12-01" }).reason, "LEGAL_HOLD_OR_HOLD_STATUS_UNKNOWN");
});

test("infected objects use scan completion as the retention anchor", () => {
  const result = evaluateDocumentRetention({
    document: { ...base, scanStatus: "rejected", reviewStatus: "pending_review", scanCompletedAt: "2026-01-01T00:00:00.000Z" },
    policy,
    now: "2026-02-01T00:00:00.000Z"
  });
  assert.equal(result.eligibleForAdminReview, true);
  assert.equal(result.retentionClass, "infected");
  assert.equal(result.retentionUntil, "2026-01-31T00:00:00.000Z");
  assert.equal(result.deletionAuthorized, false);
  assert.equal(result.requiresSeparateAdminDecision, true);
});

test("review-rejected objects use administrator review time as the retention anchor", () => {
  const result = evaluateDocumentRetention({ document: base, policy, now: "2026-04-02T00:00:00.000Z" });
  assert.equal(result.eligibleForAdminReview, true);
  assert.equal(result.retentionClass, "rejected");
  assert.equal(result.retentionUntil, "2026-04-01T00:00:00.000Z");
});

test("retention period must elapse and no default duration is assumed", () => {
  assert.equal(evaluateDocumentRetention({ document: base, policy, now: "2026-03-01T00:00:00.000Z" }).reason, "RETENTION_PERIOD_ACTIVE");
  assert.equal(evaluateDocumentRetention({ document: base, policy: { ...policy, durationsDays: {} }, now: "2026-12-01" }).reason, "RETENTION_DURATION_NOT_APPROVED");
});

test("future policy approval, missing anchor and invalid clock fail closed", () => {
  assert.equal(evaluateDocumentRetention({ document: base, policy: { ...policy, approvedAt: "2027-01-01" }, now: "2026-12-01" }).reason, "RETENTION_POLICY_APPROVAL_IN_FUTURE");
  assert.equal(evaluateDocumentRetention({ document: { ...base, reviewedAt: null }, policy, now: "2026-12-01" }).reason, "RETENTION_ANCHOR_MISSING");
  assert.equal(evaluateDocumentRetention({ document: base, policy, now: "not-a-date" }).reason, "INVALID_CLOCK");
});

test("non-rejected documents are never retention candidates", () => {
  assert.equal(evaluateDocumentRetention({ document: { ...base, reviewStatus: "approved" }, policy, now: "2026-12-01" }).reason, "DOCUMENT_NOT_TERMINALLY_REJECTED");
});

test("retention review requires exact quarantined object identity and scan digest", () => {
  assert.equal(evaluateDocumentRetention({ document: { ...base, uploadStatus: "available" }, policy, now: "2026-12-01" }).reason, "DOCUMENT_NOT_IN_QUARANTINE");
  assert.equal(evaluateDocumentRetention({ document: { ...base, storageKey: "documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222" }, policy, now: "2026-12-01" }).reason, "DOCUMENT_STORAGE_KEY_MISMATCH");
  assert.equal(evaluateDocumentRetention({ document: { ...base, sha256Hex: null }, policy, now: "2026-12-01" }).reason, "DOCUMENT_DIGEST_INVALID");
  assert.equal(evaluateDocumentRetention({ document: { ...base, versionId: "not-a-uuid" }, policy, now: "2026-12-01" }).reason, "DOCUMENT_IDENTITY_INVALID");
});
