import { verifyPassword, createOpaqueSessionToken, hashSessionToken } from "./security.js";

const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// Fixed dummy scrypt hash keeps password-verification cost similar for unknown,
// inactive, and malformed accounts without creating a real credential.
const DUMMY_PASSWORD_HASH = "scrypt$b2Jla3Rpa2EtYXV0aC1kdW1teS1zYWx0$VkRzVEMSrm9FmrzBGrt7ekYT2mg5-zIxDQgvNMi1T3I8TVuN9oLDIp3p5jYsSLFmmTsZ2tlWk7MSfx4FCGNpKQ";

function bearer(event) {
  const headers = event?.headers || {};
  const value = headers.authorization || headers.Authorization || "";
  const match = /^Bearer\s+([A-Za-z0-9_-]{32,})$/i.exec(String(value));
  return match?.[1] || null;
}

/**
 * Repositories are backed by the configured persistent PostgreSQL stores. No in-memory session/user fallback exists.
 * users.findByEmailHash(emailHash), users.getById(id)
 * sessions.create(record), sessions.getByHash(hash), sessions.revoke(hash)
 */
export function createAuthService({ users, sessions, security, now = () => Date.now() }) {
  if (!users || !sessions || !security?.contactHash) throw new Error("AUTH_DEPENDENCIES_REQUIRED");

  async function login(identifier, password) {
    const normalized = String(identifier ?? "").trim().toLowerCase();
    // Email is the only login identifier for every role. Phone numbers remain
    // mandatory contact data, but are never accepted as credentials.
    if (!EMAIL_RE.test(normalized) || normalized.length > 180 || typeof password !== "string" || password.length > 256) return null;
    const user = await users.findByEmailHash(security.contactHash(normalized));
    // Always perform one scrypt verification so account existence/active state does
    // not create a cheap timing distinction from an incorrect password.
    const passwordMatches = await verifyPassword(password, user?.passwordHash || DUMMY_PASSWORD_HASH);
    if (!user || !user.active || (["partner","company"].includes(user.role) && user.status !== "active") || !user.passwordHash || !passwordMatches) return null;
    // The verified email must be the exact identifier stored for login. Legacy
    // phone-only accounts are deliberately denied until their email identity is migrated.
    if (!user.emailHash || user.loginHash !== user.emailHash) return null;
    if (!user.emailVerifiedAt) return { verificationRequired: true };

    const token = createOpaqueSessionToken();
    const tokenHash = hashSessionToken(token);
    const createdAt = new Date(now()).toISOString();
    const expiresAt = new Date(now() + SESSION_TTL_MS).toISOString();
    await sessions.create({
      sessionHash: tokenHash, userId: user.userId, createdAt, expiresAt,
      revoked: false, tokenVersion: user.tokenVersion
    });
    return { token, expiresAt, user: { userId: user.userId, role: user.role, partnerId: user.partnerId ?? null, companyId: user.companyId ?? null } };
  }

  async function authenticate(event) {
    const token = bearer(event);
    if (!token) return null;
    const session = await sessions.getByHash(hashSessionToken(token));
    if (!session || session.revoked || Date.parse(session.expiresAt) <= now()) return null;
    const user = await users.getById(session.userId);
    if (!user || !user.active || (["partner","company"].includes(user.role) && user.status !== "active") || user.tokenVersion !== session.tokenVersion) return null;
    // Existing sessions are allowed to finish the email-migration step. New
    // sessions are still blocked in login() until the email is verified.
    // Once an email identity exists, it must remain the account's login identifier.
    if (user.emailHash && user.loginHash !== user.emailHash) return null;
    return { userId: user.userId, role: user.role, partnerId: user.partnerId ?? null, companyId: user.companyId ?? null, status: user.status ?? (user.active ? "active" : "inactive") };
  }

  async function requireRole(event, allowedRoles) {
    const principal = await authenticate(event);
    if (!principal || !allowedRoles.includes(principal.role)) return null;
    return principal;
  }

  async function requirePartner(event) {
    const principal = await requireRole(event, ["partner"]);
    if (!principal?.partnerId || principal.status !== "active") return null;
    return principal;
  }

  async function requireAdmin(event) {
    return requireRole(event, ["admin"]);
  }

  async function logout(event) {
    const token = bearer(event);
    if (!token) return false;
    return sessions.revoke(hashSessionToken(token));
  }

  return { login, authenticate, requireRole, requirePartner, requireAdmin, logout };
}

export { SESSION_TTL_MS };
