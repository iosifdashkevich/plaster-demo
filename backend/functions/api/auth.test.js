import test from "node:test";
import assert from "node:assert/strict";
import { createAuthService } from "./auth.js";
import { hashPassword } from "./security.js";

const tokenHeader = token => ({ headers: { authorization: "Bearer " + token } });

test("login creates opaque session and role-based auth resolves principal", async () => {
  const passwordHash = await hashPassword("AnotherStrongPassword#2026");
  const user = { userId: "u-1", role: "partner", partnerId: "p-1", status: "active", active: true, tokenVersion: 3, passwordHash };
  let savedSession;
  let revoked = false;
  const users = { findByEmailHash: async hash => hash === "email-hash" ? user : null, getById: async id => id === "u-1" ? user : null };
  const sessions = {
    create: async row => (savedSession = row),
    getByHash: async hash => hash === savedSession?.sessionHash ? savedSession : null,
    revoke: async hash => { if (hash !== savedSession?.sessionHash) return false; savedSession.revoked = true; revoked = true; return true; }
  };
  const service = createAuthService({ users, sessions, security: { contactHash: () => "email-hash" }, now: () => 1_800_000_000_000 });
  const result = await service.login("partner@example.com", "AnotherStrongPassword#2026");
  assert.ok(result.token);
  assert.notEqual(result.token, savedSession.sessionHash);
  assert.equal(result.user.role, "partner");
  assert.equal(savedSession.tokenVersion, 3);
  assert.equal((await service.requirePartner(tokenHeader(result.token))).partnerId, "p-1");
  assert.equal(await service.requireAdmin(tokenHeader(result.token)), null);
  assert.equal(await service.logout(tokenHeader(result.token)), true);
  assert.equal(revoked, true);
  assert.equal(await service.authenticate(tokenHeader(result.token)), null);
});

test("login does not disclose whether account or password was wrong", async () => {
  const service = createAuthService({
    users: { findByEmailHash: async () => null, getById: async () => null },
    sessions: { create: async () => {}, getByHash: async () => null, revoke: async () => false },
    security: { contactHash: () => "no-user" }
  });
  assert.equal(await service.login("notfound@example.com", "AnyPassword123!"), null);
});

test("revoked and token-version-invalid sessions are rejected", async () => {
  const tokenHash = "stored-hash";
  const user = { userId: "u", role: "admin", active: true, tokenVersion: 8 };
  const session = { sessionHash: tokenHash, userId: "u", expiresAt: new Date(Date.now() + 60_000).toISOString(), revoked: false, tokenVersion: 7 };
  const service = createAuthService({
    users: { findByEmailHash: async () => user, getById: async () => user },
    sessions: { create: async () => {}, getByHash: async () => session, revoke: async () => true },
    security: { contactHash: () => "hash" }
  });
  const crypto = await import("node:crypto");
  const { hashSessionToken } = await import("./security.js");
  // Use a real opaque bearer token, then supply a session lookup fixture.
  const bearer = crypto.randomBytes(32).toString("base64url");
  session.sessionHash = hashSessionToken(bearer);
  assert.equal(await service.authenticate(tokenHeader(bearer)), null);
});
