import test from "node:test";
import assert from "node:assert/strict";
import { createAuthService } from "./auth.js";
import { hashPassword } from "./security.js";

const tokenHeader = token => ({ headers: { authorization: "Bearer " + token } });

test("login creates opaque session and role-based auth resolves principal", async () => {
  const passwordHash = await hashPassword("AnotherStrongPassword#2026");
  const user = { userId: "u-1", role: "partner", partnerId: "p-1", status: "active", active: true, tokenVersion: 3,
    loginHash: "email-hash", emailHash: "email-hash", emailVerifiedAt: "2026-12-01T00:00:00.000Z", passwordHash };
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
  const user = { userId: "u", role: "admin", active: true, tokenVersion: 8,
    loginHash: "admin-email-hash", emailHash: "admin-email-hash", emailVerifiedAt: "2026-12-01T00:00:00.000Z" };
  const session = { sessionHash: tokenHash, userId: "u", expiresAt: new Date(Date.now() + 60_000).toISOString(), revoked: false, tokenVersion: 7 };
  const service = createAuthService({
    users: { findByEmailHash: async () => user, getById: async () => user },
    sessions: { create: async () => {}, getByHash: async () => session, revoke: async () => true },
    security: { contactHash: () => "hash" }
  });
  const crypto = await import("node:crypto");
  const { hashSessionToken } = await import("./security.js");
  const bearer = crypto.randomBytes(32).toString("base64url");
  session.sessionHash = hashSessionToken(bearer);
  assert.equal(await service.authenticate(tokenHeader(bearer)), null);
});

test("unknown and inactive accounts fail closed without creating sessions", async () => {
  let createdSessions = 0;
  const inactivePasswordHash = await hashPassword("InactiveAccountPassword#2026");
  const users = {
    findByEmailHash: async hash => hash === "inactive@example.com" ? {
      userId: "u-inactive", role: "partner", partnerId: "p-inactive",
      active: false, tokenVersion: 1, passwordHash: inactivePasswordHash
    } : null,
    getById: async () => null
  };
  const sessions = {
    create: async () => { createdSessions += 1; },
    getByHash: async () => null,
    revoke: async () => false
  };
  const service = createAuthService({ users, sessions, security: { contactHash: value => value } });
  assert.equal(await service.login("unknown@example.com", "AnyPassword123!"), null);
  assert.equal(await service.login("inactive@example.com", "InactiveAccountPassword#2026"), null);
  assert.equal(await service.login("+79990000000", "InactiveAccountPassword#2026"), null);
  assert.equal(createdSessions, 0);
});

test("email-based accounts cannot start new sessions before verification; existing sessions remain active", async () => {
  const passwordHash = await hashPassword("UnverifiedAccountPassword#2026");
  let createdSessions = 0;
  const user = {
    userId: "u-unverified", role: "admin", active: true, tokenVersion: 0,
    loginHash: "same-email-hash", emailHash: "same-email-hash",
    emailVerifiedAt: null, passwordHash
  };
  const sessions = {
    create: async () => { createdSessions += 1; },
    getByHash: async () => ({ sessionHash: "session", userId: user.userId,
      expiresAt: new Date(Date.now() + 60_000).toISOString(), revoked: false, tokenVersion: 0 }),
    revoke: async () => true
  };
  const service = createAuthService({
    users: { findByEmailHash: async () => user, getById: async () => user },
    sessions, security: { contactHash: () => "same-email-hash" }
  });
  assert.deepEqual(await service.login("admin@example.com", "UnverifiedAccountPassword#2026"), { verificationRequired: true });
  assert.equal(createdSessions, 0);
  const crypto = await import("node:crypto");
  const { hashSessionToken } = await import("./security.js");
  const bearer = crypto.randomBytes(32).toString("base64url");
  sessions.getByHash = async () => ({ sessionHash: hashSessionToken(bearer), userId: user.userId,
    expiresAt: new Date(Date.now() + 60_000).toISOString(), revoked: false, tokenVersion: 0 });
  assert.equal((await service.authenticate(tokenHeader(bearer))).userId, user.userId,
    "an already-issued session remains usable to complete email verification");
});

test("legacy partner phone login is rejected until an email identity is verified", async () => {
  const passwordHash = await hashPassword("LegacyPartnerPassword#2026");
  const user = {
    userId: "u-legacy", role: "partner", partnerId: "p-legacy", status: "active",
    active: true, tokenVersion: 0, loginHash: "phone-login-hash",
    emailHash: null, emailVerifiedAt: null, passwordHash
  };
  let created = false;
  const service = createAuthService({
    users: { findByEmailHash: async () => user, getById: async () => user },
    sessions: { create: async () => { created = true; }, getByHash: async () => null, revoke: async () => false },
    security: { contactHash: () => "phone-login-hash" }
  });
  assert.equal(await service.login("+79990000000", "LegacyPartnerPassword#2026"), null);
  assert.equal(created, false);
  assert.equal(await service.login("legacy@example.com", "LegacyPartnerPassword#2026"), null);
  assert.equal(created, false);
  const crypto = await import("node:crypto");
  const { hashSessionToken } = await import("./security.js");
  const bearer = crypto.randomBytes(32).toString("base64url");
  const serviceWithExistingSession = createAuthService({
    users: { findByEmailHash: async () => user, getById: async () => user },
    sessions: { create: async () => {}, getByHash: async () => ({ sessionHash: hashSessionToken(bearer), userId: user.userId,
      expiresAt: new Date(Date.now() + 60_000).toISOString(), revoked: false, tokenVersion: 0 }), revoke: async () => false },
    security: { contactHash: () => "phone-login-hash" }
  });
  assert.equal((await serviceWithExistingSession.authenticate(tokenHeader(bearer))).userId, user.userId,
    "existing sessions can be used to add and verify an email without permitting new phone logins");
});
