const transitions = Object.freeze({
  submitted: new Set(["duplicate_check", "rejected", "needs_info"]),
  duplicate_check: new Set(["approved", "duplicate", "rejected", "needs_info"]),
  needs_info: new Set(["duplicate_check", "rejected"]),
  // Assignment and every post-transfer operational status are owned by the
  // dedicated company-assignment/company-workflow endpoints, never admin review.
  approved: new Set(),
  transferred: new Set(),
  in_progress: new Set(),
  contract: new Set(),
  paid: new Set(),
  reward_due: new Set(),
  reward_paid: new Set(),
  duplicate: new Set(),
  rejected: new Set(),
  closed: new Set()
});
export function isValidLeadTransition(previousStatus, nextStatus) {
  return typeof previousStatus === "string" && transitions[previousStatus]?.has(nextStatus) === true;
}
export function leadAllowedPreviousStatuses(nextStatus) {
  return Object.entries(transitions).filter(([, targets]) => targets.has(nextStatus)).map(([status]) => status);
}
