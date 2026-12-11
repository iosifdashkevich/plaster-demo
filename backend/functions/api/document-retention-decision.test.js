import test from "node:test";
import assert from "node:assert/strict";
import { evaluateRetentionDisposition } from "./document-retention-decision.js";

const eligibility = { eligibleForAdminReview: true, deletionAuthorized: false };
const policy = { enabled: true, version: "2026-12-11.1", approvedBy: "admin:policy-owner" };
const decision = {
  actorSubject: "admin:reviewer",
  decidedAt: "2026-12-10T10:00:00.000Z",
  legalHold: false,
  auditEventId: "33333333-3333-4333-8333-333333333333",
  disposition: "approve_erasure_review",
  reasonCode: "retention_elapsed_no_hold"
};

test("records an independent administrator disposition without authorizing deletion", () => {
  const result = evaluateRetentionDisposition({ eligibility, policy, decision, now: "2026-12-11T11:00:00.000Z" });
  assert.equal(result.accepted, true);
  assert.equal(result.disposition, "approve_erasure_review");
  assert.equal(result.requiresSeparateErasureAuthorization, true);
  assert.equal(result.deletionAuthorized, false);
});

test("rejects a decision when retention eligibility has not been established", () => {
  assert.equal(evaluateRetentionDisposition({ eligibility: { eligibleForAdminReview: false }, policy, decision }).reason, "RETENTION_REVIEW_NOT_ELIGIBLE");
});

test("requires a versioned enabled policy and an independent administrator", () => {
  assert.equal(evaluateRetentionDisposition({ eligibility, policy: { ...policy, version: "" }, decision }).reason, "APPROVED_POLICY_VERSION_REQUIRED");
  assert.equal(evaluateRetentionDisposition({ eligibility, policy, decision: { ...decision, actorSubject: policy.approvedBy } }).reason, "INDEPENDENT_ADMIN_REQUIRED");
});

test("unknown legal hold, future decision time, and missing audit reference fail closed", () => {
  assert.equal(evaluateRetentionDisposition({ eligibility, policy, decision: { ...decision, legalHold: undefined } }).reason, "LEGAL_HOLD_OR_HOLD_STATUS_UNKNOWN");
  assert.equal(evaluateRetentionDisposition({ eligibility, policy, decision: { ...decision, decidedAt: "2027-01-01T00:00:00.000Z" }, now: "2026-12-11T12:00:00.000Z" }).reason, "DECISION_TIMESTAMP_INVALID");
  assert.equal(evaluateRetentionDisposition({ eligibility, policy, decision: { ...decision, auditEventId: null } }).reason, "AUDIT_REFERENCE_REQUIRED");
});

test("disposition and reason code must agree", () => {
  assert.equal(evaluateRetentionDisposition({ eligibility, policy, decision: { ...decision, disposition: "retain", reasonCode: "retention_elapsed_no_hold" } }).reason, "REASON_DISPOSITION_MISMATCH");
  assert.equal(evaluateRetentionDisposition({ eligibility, policy, decision: { ...decision, disposition: "erase_now" } }).reason, "DISPOSITION_INVALID");
  assert.equal(evaluateRetentionDisposition({ eligibility, policy, decision: { ...decision, reasonCode: "free_text" } }).reason, "REASON_CODE_INVALID");
});

test("retain and legal review are recorded as non-destructive dispositions", () => {
  const retained = evaluateRetentionDisposition({ eligibility, policy, decision: { ...decision, disposition: "retain", reasonCode: "retain_business_need" } });
  const legal = evaluateRetentionDisposition({ eligibility, policy, decision: { ...decision, disposition: "legal_review", reasonCode: "legal_review_required" } });
  assert.equal(retained.accepted, true);
  assert.equal(retained.deletionAuthorized, false);
  assert.equal(legal.accepted, true);
  assert.equal(legal.deletionAuthorized, false);
});

test("invalid clock fails closed", () => {
  assert.equal(evaluateRetentionDisposition({ eligibility, policy, decision, now: "invalid" }).reason, "INVALID_CLOCK");
});
