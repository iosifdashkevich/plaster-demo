import test from "node:test";
import assert from "node:assert/strict";
import { createEmailAuthService, VERIFY_TTL_MS, RESET_TTL_MS } from "./email-auth.js";

const security = {
  contactHash: value => "email-hash:" + value,
  hashOpaque: value => "token-hash:" + value,
  encrypt: value => "cipher:" + value
};

function setup({ account = { userId: "user-1", emailHash: "email-hash:person@example.com", emailVerifiedAt: null } } = {}) {
  const calls = { tokens: [], pending: [], sent: [], failed: [], completed: [] };
  const repository = {
    createAuthEmailToken: async record => { calls.tokens.push(record); return { tokenId: "token-1", outboxId: "outbox-1" }; },
    markAuthEmailOutboxSent: async (...args) => { calls.sent.push(args); return true; },
    markAuthEmailOutboxFailed: async (...args) => { calls.failed.push(args); return true; },
    setPendingAccountEmail: async (...args) => { calls.pending.push(args); return { updated: true }; },
    getAccountByEmailHash: async hash => account && (hash === account.emailHash || hash === "email-hash:person@example.com") ? account : null,
    consumeAuthEmailToken: async (...args) => { calls.completed.push(args); return { verified: true }; }
  };
  const mailer = { send: async message => { calls.sentMessage = message; return { messageId: "provider-123" }; } };
  const service = createEmailAuthService({ repository, security, mailer, publicUrl: "https://obektika.ru", now: () => Date.parse("2026-12-11T09:00:00.000Z") });
  return { service, repository, calls };
}

test("verification email stores only a token hash and encrypted outbox payload", async () => {
  const { service, calls } = setup();
  const result = await service.sendVerification({ userId: "user-1", email: "Person@Example.com" });
  assert.deepEqual(result, { queued: true });
  assert.equal(calls.tokens.length, 1);
  const record = calls.tokens[0];
  assert.equal(record.purpose, "verify_email");
  assert.equal(record.emailHash, "email-hash:person@example.com");
  assert.match(record.tokenHash, /^token-hash:/);
  assert.match(record.recipientCipher, /^cipher:/);
  assert.match(record.subjectCipher, /^cipher:/);
  assert.match(record.textCipher, /^cipher:/);
  assert.equal(record.expiresAt, new Date(Date.parse(record.createdAt) + VERIFY_TTL_MS).toISOString());
  assert.equal(calls.sentMessage.to, "person@example.com");
  assert.match(calls.sentMessage.text, /account\.html\?action=verify/);
  assert.equal(calls.sent[0][0], "outbox-1");
});

test("email change keeps the current login until the new email is verified", async () => {
  const { service, calls } = setup();
  await service.requestEmailChange({ userId: "user-legacy", email: "New@Example.com" });
  assert.deepEqual(calls.pending[0], ["user-legacy", "email-hash:new@example.com", "cipher:new@example.com"]);
  assert.equal(calls.tokens[0].emailHash, "email-hash:new@example.com");
  assert.equal(calls.tokens[0].purpose, "verify_email");
});

test("password reset is sent only to a verified account and uses a short-lived token", async () => {
  const { service, calls } = setup({ account: { userId: "user-1", emailHash: "email-hash:person@example.com", emailVerifiedAt: "2026-12-01T00:00:00.000Z" } });
  await service.requestPasswordReset("person@example.com");
  assert.equal(calls.tokens.length, 1);
  assert.equal(calls.tokens[0].purpose, "password_reset");
  assert.equal(calls.tokens[0].expiresAt, new Date(Date.parse(calls.tokens[0].createdAt) + RESET_TTL_MS).toISOString());
  assert.ok(calls.sentMessage.text.includes("\\n\\nСсылка действует 30 минут"), "reset email must render readable paragraph breaks");
});

test("password reset request does not reveal unknown or unverified accounts", async () => {
  const { service, calls } = setup({ account: null });
  assert.deepEqual(await service.requestPasswordReset("unknown@example.com"), { accepted: true });
  assert.equal(calls.tokens.length, 0);
});

test("verification and password reset delegate only hashed one-time tokens", async () => {
  const { service, calls } = setup();
  const raw = "A".repeat(43);
  await service.verifyEmail(raw);
  assert.equal(calls.completed[0][0], "token-hash:" + raw);
  assert.equal(calls.completed[0][1], "verify_email");
  await service.resetPassword(raw, "New-Secure-Password#2026", "New-Secure-Password#2026");
  assert.equal(calls.completed[1][0], "token-hash:" + raw);
  assert.equal(calls.completed[1][1], "password_reset");
  assert.match(calls.completed[1][3], /^scrypt\$/);
});


test("public resend and password reset requests stay generic when the provider fails", async () => {
  const calls = { failed: 0 };
  const repository = {
    getAccountByEmailHash: async () => ({ userId: "user-1", emailHash: "email-hash:person@example.com", emailVerifiedAt: "2026-12-01T00:00:00.000Z" }),
    createAuthEmailToken: async () => ({ outboxId: "outbox-1" }),
    markAuthEmailOutboxFailed: async () => { calls.failed += 1; }
  };
  const service = createEmailAuthService({
    repository, security, publicUrl: "https://obektika.ru",
    mailer: { send: async () => { throw new Error("NOTISEND_REQUEST_FAILED"); } }
  });
  assert.deepEqual(await service.requestPasswordReset("person@example.com"), { accepted: true });
  assert.equal(calls.failed, 1);
});
