import crypto from "node:crypto";
import { hashPassword } from "./security.js";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VERIFY_TTL_MS = 24 * 60 * 60 * 1000;
const RESET_TTL_MS = 30 * 60 * 1000;

function normalizeEmail(value) {
  const email = String(value ?? "").trim().toLowerCase();
  return EMAIL_RE.test(email) && email.length <= 180 ? email : "";
}

export function createEmailAuthService({ repository, security, mailer, publicUrl = "https://iosifdashkevich.github.io/plaster-demo", now = () => Date.now() } = {}) {
  if (!repository || typeof security?.contactHash !== "function" || typeof security?.encrypt !== "function")
    throw new Error("EMAIL_AUTH_DEPENDENCIES_REQUIRED");
  const baseUrl = String(publicUrl).replace(/\/$/, "");
  const ready = Boolean(mailer && typeof mailer.send === "function" && baseUrl.startsWith("https://"));

  async function deliver({ userId, email, emailHash, purpose }) {
    if (!ready) throw new Error("EMAIL_DELIVERY_NOT_CONFIGURED");
    const token = crypto.randomBytes(32).toString("base64url");
    const createdAt = new Date(now()).toISOString();
    const ttl = purpose === "verify_email" ? VERIFY_TTL_MS : RESET_TTL_MS;
    const expiresAt = new Date(now() + ttl).toISOString();
    const action = purpose === "verify_email" ? "verify" : "reset";
    const subject = purpose === "verify_email" ? "Подтверждение email — OBEKTIKA" : "Восстановление пароля — OBEKTIKA";
    const link = baseUrl + "/account.html?action=" + action + "#token=" + encodeURIComponent(token);
    const text = purpose === "verify_email"
      ? "Подтвердите адрес электронной почты OBEKTIKA, открыв ссылку: " + link + "\n\nСсылка действует 24 часа. Если вы не создавали аккаунт и не запрашивали подтверждение, проигнорируйте письмо."
      : "Для установки нового пароля OBEKTIKA откройте ссылку: " + link + "\n\nСсылка действует 30 минут. Если вы не запрашивали восстановление, проигнорируйте письмо.";
    const queued = await repository.createAuthEmailToken({
      userId, emailHash, tokenHash: security.hashOpaque(token), purpose, createdAt, expiresAt,
      recipientCipher: security.encrypt(email), subjectCipher: security.encrypt(subject),
      textCipher: security.encrypt(text), htmlCipher: null
    });
    if (queued.notFound || queued.emailMismatch) throw new Error("EMAIL_AUTH_ACCOUNT_STATE_INVALID");
    let sent;
    try {
      sent = await mailer.send({ to: email, subject, text });
    } catch (error) {
      if (queued.outboxId) await repository.markAuthEmailOutboxFailed?.(queued.outboxId, error?.message || "EMAIL_DELIVERY_FAILED");
      throw new Error("EMAIL_DELIVERY_FAILED");
    }
    if (queued.outboxId) await repository.markAuthEmailOutboxSent?.(queued.outboxId, sent.messageId, new Date(now()).toISOString());
    return { queued: true };
  }

  async function sendVerification({ userId, email }) {
    const normalized = normalizeEmail(email);
    if (!normalized) throw new Error("EMAIL_INVALID");
    return deliver({ userId, email: normalized, emailHash: security.contactHash(normalized), purpose: "verify_email" });
  }

  async function requestEmailChange({ userId, email }) {
    if (!ready) throw new Error("EMAIL_DELIVERY_NOT_CONFIGURED");
    const normalized = normalizeEmail(email);
    if (!normalized) throw new Error("EMAIL_INVALID");
    const emailHash = security.contactHash(normalized);
    const result = await repository.setPendingAccountEmail(userId, emailHash, security.encrypt(normalized));
    if (result.conflict) return { conflict: true };
    if (result.notFound) return { notFound: true };
    await deliver({ userId, email: normalized, emailHash, purpose: "verify_email" });
    return { queued: true };
  }

  async function resendVerification(email) {
    if (!ready) throw new Error("EMAIL_DELIVERY_NOT_CONFIGURED");
    const normalized = normalizeEmail(email);
    if (!normalized) return { accepted: true };
    const account = await repository.getAccountByEmailHash(security.contactHash(normalized));
    if (account && !account.emailVerifiedAt) {
      try { await deliver({ userId: account.userId, email: normalized, emailHash: account.emailHash, purpose: "verify_email" }); }
      catch { /* Keep public responses independent of account existence and provider outcome. */ }
    }
    return { accepted: true };
  }

  async function requestPasswordReset(email) {
    if (!ready) throw new Error("EMAIL_DELIVERY_NOT_CONFIGURED");
    const normalized = normalizeEmail(email);
    if (!normalized) return { accepted: true };
    const account = await repository.getAccountByEmailHash(security.contactHash(normalized));
    if (account?.emailVerifiedAt) {
      try { await deliver({ userId: account.userId, email: normalized, emailHash: account.emailHash, purpose: "password_reset" }); }
      catch { /* Keep public responses independent of account existence and provider outcome. */ }
    }
    return { accepted: true };
  }

  async function verifyEmail(token) {
    const supplied = typeof token === "string" ? token.trim() : "";
    if (!/^[A-Za-z0-9_-]{40,100}$/.test(supplied)) return { invalid: true };
    return repository.consumeAuthEmailToken(security.hashOpaque(supplied), "verify_email", new Date(now()).toISOString());
  }

  async function resetPassword(token, password, confirmPassword) {
    const supplied = typeof token === "string" ? token.trim() : "";
    if (!/^[A-Za-z0-9_-]{40,100}$/.test(supplied)) return { invalid: true };
    if (typeof password !== "string" || password.length < 12 || password.length > 256 || password !== confirmPassword)
      return { validationError: true };
    const passwordHash = await hashPassword(password);
    return repository.consumeAuthEmailToken(security.hashOpaque(supplied), "password_reset", new Date(now()).toISOString(), passwordHash);
  }

  return Object.freeze({ ready, sendVerification, requestEmailChange, resendVerification, requestPasswordReset, verifyEmail, resetPassword });
}

export { VERIFY_TTL_MS, RESET_TTL_MS };
