import test from "node:test";
import assert from "node:assert/strict";
import { isValidLeadTransition, leadAllowedPreviousStatuses } from "./lead-workflow.js";

test("lead workflow allows only defined progression and terminal states", () => {
  assert.equal(isValidLeadTransition("submitted", "duplicate_check"), true);
  assert.equal(isValidLeadTransition("duplicate_check", "approved"), true);
  assert.equal(isValidLeadTransition("approved", "transferred"), true);
  assert.equal(isValidLeadTransition("submitted", "reward_paid"), false);
  assert.equal(isValidLeadTransition("reward_paid", "approved"), false);
  assert.deepEqual(leadAllowedPreviousStatuses("approved"), ["duplicate_check"]);
});
