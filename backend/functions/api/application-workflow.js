const transitions = Object.freeze({
  pending_review: new Set(["approved", "rejected", "needs_info"]),
  needs_info: new Set(["pending_review", "approved", "rejected"]),
  approved: new Set(),
  rejected: new Set()
});

/**
 * A transition is valid only when the repository returns the state it read
 * inside the same transaction that applied the review.
 */
export function isValidApplicationTransition(previousStatus, nextStatus) {
  return typeof previousStatus === "string" && transitions[previousStatus]?.has(nextStatus) === true;
}

export function applicationTransitionTargets(status) {
  return [...(transitions[status] || [])];
}

export function applicationAllowedPreviousStatuses(nextStatus) {
  return Object.entries(transitions)
    .filter(([, targets]) => targets.has(nextStatus))
    .map(([status]) => status);
}
