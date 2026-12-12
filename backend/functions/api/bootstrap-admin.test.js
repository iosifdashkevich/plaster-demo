import test from "node:test";
import assert from "node:assert/strict";
import { bootstrapAdmin, createBootstrapEmailConfiguration } from "./bootstrap-admin.js";
import { createSecurity, verifyPassword } from "./security.js";

function fakePool({ adminExists = false, emailConflict = false, applicationConflict = false } = {}) {
  const calls = [];
  const client = {
    async query(sql, params = []) {
      calls.push({ sql: String(sql), params });
      if (String(sql).includes("select user_id from users where login_hash")) return { rowCount: emailConflict ? 1 : 0, rows: emailConflict ? [{ user_id: "existing-user" }] : [] };
      if (String(sql).includes("select application_id from partner_applications")) return { rowCount: applicationConflict ? 1 : 0, rows: applicationConflict ? [{ application_id: "reserved-application" }] : [] };
      if (String(sql).includes("select 1 from users where role='admin'")) {
        return { rowCount: adminExists ? 1 : 0, rows: adminExists ? [{ "?column?": 1 }] : [] };
      }
      if (String(sql).includes("returning user_id")) return { rowCount: 1, rows: [{ user_id: "admin-test-id" }] };
      return { rowCount: 1, rows: [] };
    },
    release() { calls.push({ sql: "release", params: [] }); }
  };
  return { calls, pool: { async connect() { return client; } } };
}

function security() {
  return createSecurity({
    encryptionKey: Buffer.alloc(32, 1).toString("base64"),
    hmacKey: Buffer.alloc(32, 2).toString("base64")
  });
}

test("creates first admin with encrypted email and scrypt password, atomically audited", async () => {
  const { pool, calls } = fakePool();
  const sec = security();
  const result = await bootstrapAdmin({ pool, security: sec, email: " OWNER@EXAMPLE.COM ", phone: "+7 (999) 123-45-67", password: "very-long-test-password-123" });
  assert.deepEqual(result, { created: true, userId: "admin-test-id" });
  assert.equal(calls[0].sql, "begin");
  assert.match(calls[1].sql, /pg_advisory_xact_lock/);
  const insert = calls.find(call => call.sql.includes("returning user_id"));
  assert.equal(sec.decrypt(insert.params[1]), "owner@example.com");
  assert.equal(sec.decrypt(insert.params[2]), "+79991234567");
  assert.equal(insert.params[0], sec.contactHash("owner@example.com"));
  assert.match(insert.params[3], /^scrypt\$/);
  assert.equal(await verifyPassword("very-long-test-password-123", insert.params[3]), true);
  assert.ok(calls.some(call => call.sql.includes("insert into audit_log")));
  assert.equal(calls.at(-2).sql, "commit");
  assert.equal(calls.at(-1).sql, "release");
});

test("does not create another admin when one already exists", async () => {
  const { pool, calls } = fakePool({ adminExists: true });
  const result = await bootstrapAdmin({ pool, security: security(), email: "owner@example.com", phone: "+79991234567", password: "very-long-test-password-123" });
  assert.deepEqual(result, { created: false, reason: "ADMIN_ALREADY_EXISTS" });
  assert.ok(!calls.some(call => call.sql.includes("returning user_id")));
  assert.equal(calls.at(-2).sql, "rollback");
});

test("rejects weak passwords and malformed email before opening a transaction", async () => {
  const { pool, calls } = fakePool();
  await assert.rejects(bootstrapAdmin({ pool, security: security(), email: "not-an-email", phone: "+79991234567", password: "short" }));
  assert.equal(calls.length, 0);
});


test("requires a valid admin phone before opening a transaction", async () => {
  const { pool, calls } = fakePool();
  await assert.rejects(bootstrapAdmin({ pool, security: security(), email: "owner@example.com", phone: "invalid", password: "very-long-test-password-123" }), /VALID_ADMIN_PHONE_REQUIRED/);
  assert.equal(calls.length, 0);
});


test("CLI admin bootstrap refuses an email reserved by another account or partner application", async () => {
  const accountConflict = fakePool({ emailConflict: true });
  await assert.rejects(bootstrapAdmin({ pool: accountConflict.pool, security: security(), email: "owner@example.com", phone: "+79991234567", password: "very-long-test-password-123" }), /ADMIN_EMAIL_ALREADY_IN_USE/);
  assert.ok(accountConflict.calls.some(call => call.sql === "rollback"));
  const applicationConflict = fakePool({ applicationConflict: true });
  await assert.rejects(bootstrapAdmin({ pool: applicationConflict.pool, security: security(), email: "owner@example.com", phone: "+79991234567", password: "very-long-test-password-123" }), /ADMIN_EMAIL_RESERVED_BY_PARTNER_APPLICATION/);
  assert.ok(applicationConflict.calls.some(call => call.sql === "rollback"));
});


test("bootstrap email configuration validates provider and public HTTPS URL before account creation", () => {
  const base = {
    NOTISEND_API_TOKEN: "test-token",
    NOTISEND_FROM_EMAIL: "security@obektika.ru",
    NOTISEND_PAYMENT_MODE: "credit",
    APP_PUBLIC_URL: "https://obektika.ru"
  };
  const configured = createBootstrapEmailConfiguration(base);
  assert.equal(typeof configured.mailer.send, "function");
  assert.equal(configured.publicUrl, "https://obektika.ru");
  assert.throws(() => createBootstrapEmailConfiguration({ ...base, NOTISEND_API_TOKEN: "" }), /NOTISEND_API_TOKEN_INVALID/);
  assert.throws(() => createBootstrapEmailConfiguration({ ...base, NOTISEND_PAYMENT_MODE: "unknown" }), /NOTISEND_PAYMENT_MODE_INVALID/);
  assert.throws(() => createBootstrapEmailConfiguration({ ...base, APP_PUBLIC_URL: "http://obektika.ru" }), /BOOTSTRAP_PUBLIC_URL_INVALID/);
});
