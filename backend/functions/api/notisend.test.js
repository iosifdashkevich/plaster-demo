import test from "node:test";
import assert from "node:assert/strict";
import { createNotiSendMailer, NOTISEND_MESSAGES_URL } from "./notisend.js";

const config = {
  apiToken: "test-token",
  fromEmail: "security@obektika.ru",
  fromName: "OBEKTIKA",
  payment: "subscriber"
};

test("NotiSend sends a transactional email using explicit billing mode and backend bearer token", async () => {
  let request;
  const mailer = createNotiSendMailer({
    ...config,
    fetchImpl: async (url, options) => {
      request = { url, options };
      return { ok: true, status: 200, json: async () => ({ id: 123, status: "queued" }) };
    }
  });
  const result = await mailer.send({
    to: "person@example.com",
    subject: "Подтверждение email",
    text: "Откройте ссылку для подтверждения."
  });
  assert.deepEqual(result, { messageId: "123", status: "queued" });
  assert.equal(request.url, NOTISEND_MESSAGES_URL);
  assert.equal(request.options.method, "POST");
  assert.equal(request.options.headers.authorization, "Bearer test-token");
  assert.deepEqual(JSON.parse(request.options.body), {
    from_email: "security@obektika.ru",
    from_name: "OBEKTIKA",
    to: "person@example.com",
    subject: "Подтверждение email",
    payment: "subscriber",
    text: "Откройте ссылку для подтверждения."
  });
});

test("NotiSend refuses implicit provider billing defaults", () => {
  assert.throws(() => createNotiSendMailer({ ...config, payment: undefined }), /NOTISEND_PAYMENT_MODE_INVALID/);
  assert.throws(() => createNotiSendMailer({ ...config, payment: "unknown" }), /NOTISEND_PAYMENT_MODE_INVALID/);
});

test("NotiSend validates recipient and requires text or HTML", async () => {
  const mailer = createNotiSendMailer({ ...config, fetchImpl: async () => { throw new Error("must not send"); } });
  await assert.rejects(mailer.send({ to: "bad-address", subject: "Test", text: "Body" }), /NOTISEND_RECIPIENT_INVALID/);
  await assert.rejects(mailer.send({ to: "person@example.com", subject: "Test" }), /NOTISEND_MESSAGE_BODY_REQUIRED/);
});

test("NotiSend exposes safe provider errors without leaking request content", async () => {
  const mailer = createNotiSendMailer({
    ...config,
    fetchImpl: async () => ({ ok: false, status: 429, json: async () => ({ error: "rate_limit" }) })
  });
  await assert.rejects(
    mailer.send({ to: "person@example.com", subject: "Secret subject", text: "Secret body" }),
    error => error.message === "NOTISEND_REQUEST_FAILED" && error.status === 429 && error.providerCode === "rate_limit"
  );
});

test("NotiSend does not retry ambiguous network failures", async () => {
  let calls = 0;
  const mailer = createNotiSendMailer({
    ...config,
    fetchImpl: async () => { calls += 1; throw new Error("timeout"); }
  });
  await assert.rejects(
    mailer.send({ to: "person@example.com", subject: "Reset", text: "One-time link" }),
    /NOTISEND_NETWORK_ERROR/
  );
  assert.equal(calls, 1);
});
