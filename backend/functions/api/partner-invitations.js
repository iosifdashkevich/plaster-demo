import crypto from "node:crypto";

export const PARTNER_INVITATION_TTL_MS = 72 * 60 * 60 * 1000;

export function createPartnerInvitation(security, now = Date.now()) {
  const token = crypto.randomBytes(32).toString("base64url");
  return { token, tokenHash: security.hashOpaque(token), expiresAt: new Date(now + PARTNER_INVITATION_TTL_MS).toISOString() };
}

export function validateInvitationActivation({ token, password, confirmPassword }) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{40,60}$/.test(token)) return "INVALID_INVITATION";
  if (typeof password !== "string" || password.length < 12 || password.length > 256) return "PASSWORD_POLICY";
  if (password !== confirmPassword) return "PASSWORD_MISMATCH";
  return null;
}

export function invitationUrl(baseUrl, token) {
  const url = new URL(baseUrl);
  url.searchParams.set("invite", token);
  url.hash = "activate";
  return url.toString();
}
