import test from "node:test";
import assert from "node:assert/strict";
import { isValidLeadTransition, leadAllowedPreviousStatuses } from "./lead-workflow.js";

test("admin review workflow ends before company assignment and operational processing", () => {
  assert.equal(isValidLeadTransition("submitted", "duplicate_check"), true);
  assert.equal(isValidLeadTransition("duplicate_check", "approved"), true);
  assert.equal(isValidLeadTransition("approved", "transferred"), false);
  for (const status of ["transferred", "in_progress", "contract", "paid", "reward_due", "reward_paid", "closed"]) {
    assert.equal(isValidLeadTransition("contract", status), false, status + " is not an admin-review transition");
    assert.deepEqual(leadAllowedPreviousStatuses(status), [], status + " is controlled by its dedicated workflow");
  }
  assert.equal(isValidLeadTransition("submitted", "reward_paid"), false);
  assert.equal(isValidLeadTransition("reward_paid", "approved"), false);
  assert.deepEqual(leadAllowedPreviousStatuses("approved"), ["duplicate_check"]);
});
