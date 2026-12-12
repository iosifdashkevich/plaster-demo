import test from "node:test";
import assert from "node:assert/strict";
import { createPostgresAuthStores } from "./postgres-auth-store.js";

function fakePool(responder) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      return responder(sql, params);
    }
  };
}
const security = { contactHash: value => "hash:" + value };

test("user lookup returns only auth fields and partner activation status", async () => {
  const pool = fakePool(sql => ({
    rowCount: 1,
    rows: [{ user_id: "u1", password_hash: "scrypt$...", role: "partner", partner_id: "p1",
      active: true, token_version: "0", status: "active" }]
  }));
  const { users } = createPostgresAuthStores({ pool, security });
  const user = await users.findByEmailHash("contact-hash");
  assert.equal(pool.calls[0].params[0], "contact-hash");
  assert.deepEqual(user, { userId: "u1", passwordHash: "scrypt$...", role: "partner",
    partnerId: "p1", active: true, tokenVersion: 0, status: "active", loginHash: undefined, emailHash: undefined, emailVerifiedAt: undefined });
  assert.match(pool.calls[0].sql, /left join partners/);
  assert.match(pool.calls[0].sql, /where u\.login_hash=\$1/i);
  assert.doesNotMatch(pool.calls[0].sql, /where u\.email_hash=\$1/i);
});

test("getById reflects blocked partner status so sessions are rejected", async () => {
  const pool = fakePool(() => ({ rowCount: 1, rows: [{ user_id: "u1", password_hash: "x", role: "partner",
    partner_id: "p1", active: true, token_version: 3, status: "blocked" }] }));
  const { users } = createPostgresAuthStores({ pool, security });
  assert.equal((await users.getById("u1")).status, "blocked");
});

test("session store persists hash only and revokes session", async () => {
  const pool = fakePool((sql) => {
    if (sql.startsWith("select session_hash")) return { rowCount: 1, rows: [{
      session_hash: "sha-hash", user_id: "u1", created_at: "2026-12-08T00:00:00Z",
      expires_at: "2026-12-08T08:00:00Z", revoked_at: null, token_version: "0"
    }] };
    return { rowCount: 1, rows: [{ session_hash: "sha-hash" }] };
  });
  const { sessions } = createPostgresAuthStores({ pool, security });
  await sessions.create({ sessionHash: "sha-hash", userId: "u1", createdAt: "now",
    expiresAt: "later", tokenVersion: 0 });
  assert.equal(pool.calls[0].params[0], "sha-hash");
  const session = await sessions.getByHash("sha-hash");
  assert.equal(session.revoked, false);
  assert.equal(session.tokenVersion, 0);
  assert.equal(await sessions.revoke("sha-hash"), true);
  assert.match(pool.calls[2].sql, /revoked_at=now\(\)/);
});

test("store requires database and contact hash dependencies", () => {
  assert.throws(() => createPostgresAuthStores({ pool: {}, security }), /AUTH_STORE_DEPENDENCIES_REQUIRED/);
});
