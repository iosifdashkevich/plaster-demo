import test from "node:test";
import assert from "node:assert/strict";
import { createPartnerInvitation, validateInvitationActivation, invitationUrl } from "./partner-invitations.js";

test("partner invite is random, hash-only persistence and expires in 72 hours", () => {
  const security = { hashOpaque: token => "hash:" + token };
  const now = Date.parse("2026-12-08T00:00:00.000Z");
  const invite = createPartnerInvitation(security, now);
  assert.notEqual(invite.token, invite.tokenHash);
  assert.match(invite.token, /^[A-Za-z0-9_-]{40,60}$/);
  assert.equal(Date.parse(invite.expiresAt) - now, 72 * 60 * 60 * 1000);
  assert.equal(invitationUrl("https://example.test/partner.html", invite.token).includes("#activate"), true);
});

test("activation validates token, minimum password length and matching confirmation", () => {
  const token = "A".repeat(43);
  assert.equal(validateInvitationActivation({ token, password: "long-password-123", confirmPassword: "long-password-123" }), null);
  assert.equal(validateInvitationActivation({ token, password: "short", confirmPassword: "short" }), "PASSWORD_POLICY");
  assert.equal(validateInvitationActivation({ token, password: "long-password-123", confirmPassword: "different-password" }), "PASSWORD_MISMATCH");
  assert.equal(validateInvitationActivation({ token: "bad", password: "long-password-123", confirmPassword: "long-password-123" }), "INVALID_INVITATION");
});
