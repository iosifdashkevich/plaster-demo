import test from "node:test";
import assert from "node:assert/strict";
import { isValidApplicationTransition, applicationTransitionTargets } from "./application-workflow.js";

test("pending applications can be approved, rejected, or returned for information", () => {
  assert.deepEqual(applicationTransitionTargets("pending_review"), ["approved", "rejected", "needs_info"]);
});

test("applications returned for information can be resubmitted or decided", () => {
  assert.equal(isValidApplicationTransition("needs_info", "pending_review"), true);
  assert.equal(isValidApplicationTransition("needs_info", "approved"), true);
  assert.equal(isValidApplicationTransition("needs_info", "rejected"), true);
});

test("terminal decisions cannot be silently changed", () => {
  assert.equal(isValidApplicationTransition("approved", "rejected"), false);
  assert.equal(isValidApplicationTransition("rejected", "approved"), false);
  assert.equal(isValidApplicationTransition("pending_review", "paid"), false);
  assert.equal(isValidApplicationTransition(null, "approved"), false);
});
