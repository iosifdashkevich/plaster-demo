import crypto from "node:crypto";

const OTP_TTL_MS = 10 * 60 * 1000;
const MAX_ATTEMPTS = 5;
const MAX_RESENDS = 3;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function normalizeEmail(value) {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

function validPurpose(purpose) {
  return purpose === "client_processing" || purpose === "company_transfer";
}

/**
 * Orchestrates client-consent email OTP delivery.
 *
 * The repository is responsible for serializing challenge creation/resends and,
 * critically, consuming a valid challenge in the SAME transaction that persists
 * the consent record. This service never accepts a caller-provided verified flag.
 */
export function createClientConsentOtpService({ repository, security, mailer, clock = () => new Date(), randomInt = crypto.randomInt } = {}) {
  if (!repository || typeof security?.contactHash !== "function" || typeof security?.hashOpaque !== "function")
    throw new Error("CLIENT_CONSENT_OTP_DEPENDENCIES_REQUIRED");

  async function issue({ requestId, purpose, email, leadId = null, companyId = null } = {}) {
    const normalizedEmail = normalizeEmail(email);
    if (!requestId || !validPurpose(purpose) || !EMAIL_RE.test(normalizedEmail))
      return { accepted: true };
    if (purpose === "client_processing" && (leadId || companyId)) return { accepted: true };
    if (purpose === "company_transfer" && (!leadId || !companyId)) return { accepted: true };
    if (!mailer || typeof mailer.send !== "function" ||
        typeof repository.createConsentOtpChallenge !== "function" ||
        typeof repository.invalidateConsentOtpChallenge !== "function") return { accepted: true };

    const challengeId = crypto.randomUUID();
    const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
    const emailHash = security.contactHash(normalizedEmail);
    const codeHash = security.hashOpaque([
      "obektika", "client-consent-otp", "v1", challengeId, purpose, code
    ].join(":"));
    const createdAt = clock();
    const expiresAt = new Date(createdAt.getTime() + OTP_TTL_MS);

    const created = await repository.createConsentOtpChallenge({
      challengeId, requestId, purpose, leadId, companyId, emailHash, codeHash,
      createdAt: createdAt.toISOString(), expiresAt: expiresAt.toISOString(),
      maxResends: MAX_RESENDS
    });
    if (!created?.created) return { accepted: true };

    try {
      await mailer.send({
        to: normalizedEmail,
        subject: "Код подтверждения согласия — OBEKTIKA",
        text: `Код подтверждения: ${code}. Он действует 10 минут. Никому не сообщайте этот код.`
      });
    } catch {
      // A failed/ambiguous delivery must not leave a usable code behind.
      await repository.invalidateConsentOtpChallenge({ challengeId, invalidatedAt: clock().toISOString() });
    }
    return { accepted: true };
  }

  return Object.freeze({ ready: Boolean(mailer && typeof mailer.send === "function"), issue, ttlSeconds: OTP_TTL_MS / 1000, maxAttempts: MAX_ATTEMPTS, maxResends: MAX_RESENDS });
}
