const transitions = Object.freeze({
  submitted: new Set(["duplicate_check", "rejected", "needs_info"]),
  duplicate_check: new Set(["approved", "duplicate", "rejected", "needs_info"]),
  needs_info: new Set(["duplicate_check", "rejected"]),
  approved: new Set(["transferred"]),
  transferred: new Set(["in_progress", "rejected"]),
  in_progress: new Set(["contract", "closed"]),
  contract: new Set(["paid", "closed"]),
  paid: new Set(["reward_due"]),
  reward_due: new Set(["reward_paid"]),
  duplicate: new Set(),
  rejected: new Set(),
  reward_paid: new Set(),
  closed: new Set()
});
export function isValidLeadTransition(previousStatus, nextStatus) {
  return typeof previousStatus === "string" && transitions[previousStatus]?.has(nextStatus) === true;
}
export function leadAllowedPreviousStatuses(nextStatus) {
  return Object.entries(transitions).filter(([, targets]) => targets.has(nextStatus)).map(([status]) => status);
}
