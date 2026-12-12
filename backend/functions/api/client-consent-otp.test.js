import test from "node:test";
import assert from "node:assert/strict";
import { createClientConsentOtpService } from "./client-consent-otp.js";

const security = {
  contactHash: () => "opaque-email-hash",
  hashOpaque: () => "opaque-code-hash"
};

test("client consent OTP stores only keyed hashes and emails a six-digit code", async () => {
  let saved, message;
  const service = createClientConsentOtpService({
    repository: {
      createConsentOtpChallenge: async value => { saved = value; return { created: true }; },
      invalidateConsentOtpChallenge: async () => ({ invalidated: true })
    },
    security,
    mailer: { send: async value => { message = value; } },
    clock: () => new Date("2026-12-12T10:00:00.000Z"),
    randomInt: () => 12345
  });
  const result = await service.issue({
    requestId: "request-1", purpose: "client_processing", email: " Person@Example.Test "
  });
  assert.deepEqual(result, { accepted: true });
  assert.equal(saved.emailHash, "opaque-email-hash");
  assert.equal(saved.codeHash, "opaque-code-hash");
  assert.equal(saved.expiresAt, "2026-12-12T10:10:00.000Z");
  assert.equal(message.to, "person@example.test");
  assert.match(message.text, /012345/);
  assert.equal(JSON.stringify(saved).includes("012345"), false);
  assert.equal(JSON.stringify(saved).includes("person@example.test"), false);
  assert.equal(service.maxAttempts, 5);
  assert.equal(service.maxResends, 3);
  assert.deepEqual(await service.issue({requestId:"request-2",purpose:"client_processing",email:"valid.person@example.test"}),{accepted:true});
});

test("OTP issue is anti-enumerating and never sends for invalid purpose or email", async () => {
  let writes = 0, sends = 0;
  const service = createClientConsentOtpService({
    repository: {
      createConsentOtpChallenge: async () => { writes++; return { created: true }; },
      invalidateConsentOtpChallenge: async () => ({ invalidated: true })
    },
    security,
    mailer: { send: async () => { sends++; } }
  });
  assert.deepEqual(await service.issue({ requestId: "request-1", purpose: "unknown", email: "a@b.test" }), { accepted: true });
  assert.deepEqual(await service.issue({ requestId: "request-1", purpose: "client_processing", email: "bad" }), { accepted: true });
  assert.equal(writes, 0);
  assert.equal(sends, 0);
});

test("company transfer challenge requires and preserves exact lead and company binding", async () => {
  let saved, sends=0;
  const service = createClientConsentOtpService({
    repository: { createConsentOtpChallenge: async value => (saved=value,{created:true}) },
    security,
    mailer: { send: async () => { sends++; } },
    randomInt: () => 123456
  });
  await service.issue({ requestId:"request-1",purpose:"company_transfer",email:"stored@example.test",leadId:"lead-1" });
  assert.equal(saved,undefined);
  assert.equal(sends,0);
  await service.issue({ requestId:"request-1",purpose:"company_transfer",email:"stored@example.test",leadId:"lead-1",companyId:"company-1" });
  assert.equal(saved.purpose,"company_transfer");
  assert.equal(saved.leadId,"lead-1");
  assert.equal(saved.companyId,"company-1");
  assert.equal(saved.emailHash,"opaque-email-hash");
  assert.equal(sends,1);
});

test("failed or ambiguous NotiSend delivery invalidates the challenge", async () => {
  let invalidated;
  const service = createClientConsentOtpService({
    repository: {
      createConsentOtpChallenge: async () => ({ created: true }),
      invalidateConsentOtpChallenge: async value => { invalidated = value; return { invalidated: true }; }
    },
    security,
    mailer: { send: async () => { throw new Error("provider unavailable"); } },
    clock: () => new Date("2026-12-12T10:00:00.000Z"),
    randomInt: () => 7
  });
  const result = await service.issue({
    requestId: "request-1", purpose: "company_transfer", email: "a@b.test",
    leadId: "lead-1", companyId: "company-1"
  });
  assert.deepEqual(result, { accepted: true });
  assert.ok(invalidated.challengeId);
  assert.equal(invalidated.invalidatedAt, "2026-12-12T10:00:00.000Z");
});
