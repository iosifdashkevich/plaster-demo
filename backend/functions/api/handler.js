const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" };
const MAX_BODY_BYTES = 16_384;
const LEAD_CONSENT_VERSION = "partner-referral-consent-v3";
const BUSINESS_TIME_ZONE = "Europe/Moscow";
const ALLOWED_ORIGINS = new Set([
  "https://iosifdashkevich.github.io",
  "https://obektika.ru",
  "https://www.obektika.ru",
  "https://partner.obektika.ru",
  "https://company.obektika.ru",
  "https://admin.obektika.ru"
]);

function response(statusCode, body, origin) {
  const headers = { ...JSON_HEADERS };
  if (ALLOWED_ORIGINS.has(origin)) {
    headers["access-control-allow-origin"] = origin;
    headers["vary"] = "Origin";
  }
  return { statusCode, headers, body: JSON.stringify(body) };
}
function readBody(event) {
  let raw = event?.body ?? "";
  if (event?.isBase64Encoded && typeof raw === "string") raw = Buffer.from(raw, "base64").toString("utf8");
  if (typeof raw !== "string" || Buffer.byteLength(raw, "utf8") > MAX_BODY_BYTES) throw new Error("BODY_TOO_LARGE");
  try { return JSON.parse(raw || "{}"); } catch { throw new Error("INVALID_JSON"); }
}
function cleanString(value, max) {
  if (typeof value !== "string") return "";
  return value.trim().replace(/[\u0000-\u001f\u007f]/g, "").slice(0, max);
}
export function currentDateInTimeZone(date = new Date(), timeZone = BUSINESS_TIME_ZONE) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone, year: "numeric", month: "2-digit", day: "2-digit"
  }).formatToParts(date);
  const values = Object.fromEntries(parts.map(part => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}`;
}

function validPhone(value) {
  const digits = String(value ?? "").replace(/\D/g, "");
  return digits.length >= 10 && digits.length <= 15;
}
function validConsent(body) {
  return body.consent === true && cleanString(body.consentVersion, 40).length > 0;
}
const PARTNER_APPLICATION_RECEIPT_TTL_MS = 30 * 60 * 1000;
function safeTextEqual(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function signPartnerApplicationConsentReceipt(payload, security) {
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signature = security.hashOpaque("obektika-partner-application-consent:v1:" + encoded);
  return encoded + "." + signature;
}
function verifyPartnerApplicationConsentReceipt(token, security, now = Date.now()) {
  if (typeof token !== "string" || token.length > 4096) return null;
  const parts = token.split(".");
  if (parts.length !== 2 || !/^[A-Za-z0-9_-]+$/.test(parts[0]) || !/^[0-9a-f]{64}$/.test(parts[1])) return null;
  const expected = security.hashOpaque("obektika-partner-application-consent:v1:" + parts[0]);
  if (!safeTextEqual(parts[1], expected)) return null;
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")); } catch { return null; }
  if (!payload || payload.v !== 1 || typeof payload.version !== "string" ||
      !/^[0-9a-f]{64}$/.test(payload.templateSha256 || "") ||
      !/^[0-9a-f]{64}$/.test(payload.textSha256 || "") ||
      !/^[0-9a-f]{64}$/.test(payload.nameHash || "") ||
      !/^[0-9a-f]{64}$/.test(payload.emailHash || "") ||
      !/^[0-9a-f]{64}$/.test(payload.nonce || "") ||
      !Number.isSafeInteger(payload.issuedAt) ||
      payload.issuedAt > now + 30_000 || now - payload.issuedAt > PARTNER_APPLICATION_RECEIPT_TTL_MS) return null;
  return payload;
}

function profileVerificationPending(upload) { return false; }
function requestId(event) {
  return cleanString(event?.headers?.["x-request-id"] || event?.headers?.["X-Request-Id"], 80) || crypto.randomUUID();
}
import crypto from "node:crypto";
import { isValidApplicationTransition, applicationAllowedPreviousStatuses } from "./application-workflow.js";
import { isValidLeadTransition, leadAllowedPreviousStatuses } from "./lead-workflow.js";
import { hashPassword } from "./security.js";
import { validateInvitationActivation, invitationUrl } from "./partner-invitations.js";
import { isValidInn, normalizeInn, lookupEgrulByInn } from "./egrul.js";
import { canCreateDocument, canReadDocument } from "./document-access-policy.js";

/**
 * Dependencies are injected so the function fails closed until the PostgreSQL repository
 * and persistent authentication implementation are configured. Never substitute localStorage.
 */
export function createHandler({ repository = null, auth = null, limiter = null, security = null, emailAuth = null, clientConsentOtp = null, storage = null, scanner = null, bootstrapSecret = "", personalDataIntakeEnabled = false, lookupCompanyByInn = inn => lookupEgrulByInn(inn) } = {}) {
  return async function handler(event = {}) {
    const method = String(event.httpMethod || event.requestContext?.http?.method || "GET").toUpperCase();
    const path = String(event.path || event.rawPath || event.requestContext?.http?.path || "/").replace(/\/+$/, "") || "/";
    const origin = event.headers?.origin || event.headers?.Origin || "";
    if (method === "OPTIONS") {
      if (!ALLOWED_ORIGINS.has(origin)) return response(403, { error: "ORIGIN_NOT_ALLOWED" });
      return { statusCode: 204, headers: { ...JSON_HEADERS, "access-control-allow-origin": origin, "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS", "access-control-allow-headers": "content-type,authorization", "access-control-max-age": "600", vary: "Origin" }, body: "" };
    }
    if (origin && !ALLOWED_ORIGINS.has(origin)) return response(403, { error: "ORIGIN_NOT_ALLOWED" });
    if (method === "GET" && path === "/health") {
      const ready = repository?.ready === true && typeof repository.healthCheck === "function" && await repository.healthCheck();
      const storageEnabled = storage?.enabled === true;
      const scannerEnabled = scanner?.enabled === true;
      return response(ready ? 200 : 503, {
        status: ready ? "ready" : "not_ready",
        capabilities: {
          documentStorage: storageEnabled,
          malwareScanning: scannerEnabled,
          documentUploads: storageEnabled,
          documentAutomaticRelease: storageEnabled && scannerEnabled
        }
      }, origin);
    }
    if (!repository?.ready || typeof repository.insertApplication !== "function" || typeof repository.insertLead !== "function" || typeof security?.encrypt !== "function" || typeof security?.contactHash !== "function" || typeof security?.hashOpaque !== "function") {
      return response(503, { error: "SERVICE_NOT_CONFIGURED", message: "Backend storage is not connected. Do not submit real personal data yet." }, origin);
    }
    const ip = cleanString(event.requestContext?.identity?.sourceIp || event.requestContext?.http?.sourceIp, 64) || "unknown";
    if (limiter && !(await limiter.allow(ip, path))) return response(429, { error: "RATE_LIMITED" }, origin);
    if (!personalDataIntakeEnabled && method === "POST" && ["/partner-applications", "/partner-application-consent/accept", "/partner-leads", "/partner/consent-requests", "/consent/otp/request", "/consent/confirm", "/admin/companies"].includes(path)) {
      return response(503, { error: "PERSONAL_DATA_INTAKE_DISABLED", message: "Приём новых заявок временно закрыт до подтверждения юридической и инфраструктурной готовности обработки персональных данных." }, origin);
    }

    try {
      const requireVerifiedCompany = async () => {
        const principal = await auth?.requireRole?.(event, ["company"]);
        if (!principal?.companyId || principal.status !== "active")
          return { error: response(401, { error: "COMPANY_AUTH_REQUIRED" }, origin) };
        if (typeof repository.getCompanyProfile !== "function")
          return { error: response(503, { error: "COMPANY_PROFILE_REPOSITORY_NOT_CONFIGURED" }, origin) };
        let profile;
        try { profile = await repository.getCompanyProfile(principal.companyId); }
        catch (error) {
          if (error?.code === "42703")
            return { error: response(503, { error: "COMPANY_PROFILE_MIGRATION_REQUIRED" }, origin) };
          throw error;
        }
        if (!profile) return { error: response(404, { error: "COMPANY_NOT_FOUND" }, origin) };
        if (profile.status !== "active")
          return { error: response(403, { error: "COMPANY_INACTIVE" }, origin) };
        const verificationStatus = profile.representativeVerificationStatus || "unverified";
        if (verificationStatus !== "verified")
          return { error: response(403, {
            error: "COMPANY_REPRESENTATIVE_NOT_VERIFIED",
            verificationStatus,
            message: "Доступ к клиентским заявкам откроется после подтверждения полномочий представителя администратором OBEKTIKA."
          }, origin) };
        return { principal };
      };
      if (method === "POST" && path === "/admin/bootstrap") {
        if (!emailAuth?.ready) return response(503, { error: "EMAIL_DELIVERY_NOT_CONFIGURED" }, origin);
        if (typeof bootstrapSecret !== "string" || bootstrapSecret.length < 32)
          return response(503, { error: "ADMIN_BOOTSTRAP_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        const supplied = typeof body.bootstrapToken === "string" ? body.bootstrapToken : "";
        if (supplied.length < 32 || supplied.length > 256)
          return response(401, { error: "BOOTSTRAP_TOKEN_INVALID" }, origin);
        const expectedHash = Buffer.from(security.hashOpaque(bootstrapSecret), "hex");
        const suppliedHash = Buffer.from(security.hashOpaque(supplied), "hex");
        if (expectedHash.length !== suppliedHash.length || !crypto.timingSafeEqual(expectedHash, suppliedHash))
          return response(401, { error: "BOOTSTRAP_TOKEN_INVALID" }, origin);
        const email = cleanString(body.email, 180).toLowerCase();
        const phone = cleanString(body.phone, 40);
        const password = typeof body.password === "string" ? body.password : "";
        const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !validPhone(phone) || password.length < 12 || password.length > 256)
          return response(400, { error: "VALIDATION_FAILED" }, origin);
        if (typeof repository.bootstrapAdmin !== "function")
          return response(503, { error: "ADMIN_BOOTSTRAP_NOT_CONFIGURED" }, origin);
        const result = await repository.bootstrapAdmin({
          emailHash: security.contactHash(email), emailCipher: security.encrypt(email), phoneCipher: security.encrypt(phone),
          passwordHash: await hashPassword(password), createdAt: new Date().toISOString()
        });
        if (result.alreadyExists) return response(409, { error: "ADMIN_ALREADY_EXISTS" }, origin);
        if (result.emailConflict) return response(409, { error: "ACCOUNT_EMAIL_ALREADY_EXISTS" }, origin);
        let verificationEmailSent = false;
        if (emailAuth && result.userId) {
          try { await emailAuth.sendVerification({ userId: result.userId, email }); verificationEmailSent = true; }
          catch { verificationEmailSent = false; }
        }
        return response(201, { status: "admin_created", emailVerificationRequired: Boolean(emailAuth), verificationEmailSent,
          message: "Administrator created. Verify the email address before signing in." }, origin);
      }
      if (method === "POST" && path === "/partner-activation") {
        if (!emailAuth?.ready) return response(503, { error: "EMAIL_DELIVERY_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        const token = cleanString(body.token, 100);
        const password = typeof body.password === "string" ? body.password : "";
        const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";
        const validation = validateInvitationActivation({ token, password, confirmPassword });
        if (validation) return response(400, { error: validation }, origin);
        if (typeof repository.activateInvitation !== "function") return response(503, { error: "PARTNER_ACTIVATION_NOT_CONFIGURED" }, origin);
        const result = await repository.activateInvitation(security.hashOpaque(token), await hashPassword(password), new Date().toISOString());
        if (result.invalid) return response(400, { error: "INVITATION_INVALID_OR_EXPIRED" }, origin);
        if (result.emailConflict) return response(409, { error: "ACCOUNT_EMAIL_ALREADY_REGISTERED" }, origin);
        let verificationEmailSent = false;
        if (emailAuth && result.userId) {
          try { await emailAuth.sendVerification({ userId: result.userId, email: result.email }); verificationEmailSent = true; }
          catch { verificationEmailSent = false; }
        }
        return response(201, { status: "activated", login: result.email, contactPhone: result.contact, referralCode: result.referralCode,
          emailVerificationRequired: Boolean(result.userId), verificationEmailSent }, origin);
      }
      if (method === "POST" && (path === "/auth/login" || path === "/admin/login")) {
        const body = readBody(event);
        const identifier = cleanString(body.email || body.identifier, 180);
        const password = typeof body.password === "string" ? body.password : "";
        if (!identifier || !password || password.length > 256 || typeof auth?.login !== "function") {
          return response(400, { error: "VALIDATION_FAILED" }, origin);
        }
        const result = await auth.login(identifier, password);
        if (!result) return response(401, { error: "INVALID_CREDENTIALS" }, origin);
        if (result.verificationRequired) return response(403, { error: "EMAIL_VERIFICATION_REQUIRED" }, origin);
        return response(200, result, origin);
      }
      if (method === "POST" && (path === "/auth/logout" || path === "/admin/logout")) {
        if (typeof auth?.logout !== "function" || !(await auth.logout(event))) {
          return response(401, { error: "SESSION_INVALID" }, origin);
        }
        return response(200, { status: "logged_out" }, origin);
      }

      if (method === "POST" && path === "/auth/email/verification/resend") {
        if (!emailAuth?.ready) return response(503, { error: "EMAIL_DELIVERY_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        await emailAuth.resendVerification(cleanString(body.email, 180));
        return response(202, { status: "accepted", message: "Если аккаунт требует подтверждения, письмо будет отправлено." }, origin);
      }
      if (method === "POST" && path === "/auth/password/forgot") {
        if (!emailAuth?.ready) return response(503, { error: "EMAIL_DELIVERY_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        await emailAuth.requestPasswordReset(cleanString(body.email, 180));
        return response(202, { status: "accepted", message: "Если адрес зарегистрирован и подтверждён, инструкции будут отправлены." }, origin);
      }
      if (method === "POST" && path === "/auth/email/verify") {
        if (!emailAuth) return response(503, { error: "EMAIL_AUTH_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        const result = await emailAuth.verifyEmail(cleanString(body.token, 120));
        if (result?.conflict) return response(409, { error: "EMAIL_ALREADY_IN_USE" }, origin);
        if (!result?.verified) return response(400, { error: "EMAIL_TOKEN_INVALID_OR_EXPIRED" }, origin);
        return response(200, { status: "email_verified" }, origin);
      }
      if (method === "POST" && path === "/auth/password/reset") {
        if (!emailAuth) return response(503, { error: "EMAIL_AUTH_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        const result = await emailAuth.resetPassword(body.token, body.password, body.confirmPassword);
        if (result?.validationError) return response(400, { error: "PASSWORD_VALIDATION_FAILED" }, origin);
        if (!result?.passwordReset) return response(400, { error: "PASSWORD_TOKEN_INVALID_OR_EXPIRED" }, origin);
        return response(200, { status: "password_reset" }, origin);
      }
      if (method === "POST" && path === "/auth/email/change") {
        if (!emailAuth?.ready) return response(503, { error: "EMAIL_DELIVERY_NOT_CONFIGURED" }, origin);
        const principal = await auth?.authenticate?.(event);
        if (!principal) return response(401, { error: "AUTH_REQUIRED" }, origin);
        const body = readBody(event);
        const result = await emailAuth.requestEmailChange({ userId: principal.userId, email: cleanString(body.email, 180) });
        if (result.conflict) return response(409, { error: "EMAIL_ALREADY_IN_USE" }, origin);
        if (result.notFound) return response(404, { error: "ACCOUNT_NOT_FOUND" }, origin);
        return response(202, { status: "verification_sent" }, origin);
      }


      if (path === "/admin/company-lookup" && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        const inn = normalizeInn(cleanString(event.queryStringParameters?.inn, 12));
        if (!isValidInn(inn)) return response(400, { error: "INVALID_INN" }, origin);
        try {
          const company = await lookupCompanyByInn(inn);
          return response(200, { company }, origin);
        } catch (error) {
          const allowed = new Set(["INVALID_INN","EGRUL_PROVIDER_NOT_CONFIGURED","EGRUL_PROVIDER_UNAVAILABLE","EGRUL_PROVIDER_ERROR","EGRUL_RESPONSE_TOO_LARGE","EGRUL_INVALID_RESPONSE","EGRUL_COMPANY_NOT_FOUND"]);
          const code = allowed.has(error?.message) ? error.message : "EGRUL_LOOKUP_FAILED";
          return response(error?.statusCode || 502, { error: code }, origin);
        }
      }
      const companyProfileRoute = /^\/admin\/companies\/([0-9a-f-]{36})\/profile$/.exec(path);
      if (companyProfileRoute && method === "PATCH") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        const body = readBody(event);
        const inn = normalizeInn(cleanString(body.inn, 12));
        const companyPhone = cleanString(body.phone, 40);
        if (companyPhone && !validPhone(companyPhone)) return response(400, { error: "INVALID_COMPANY_PHONE" }, origin);
        const representativeName = cleanString(body.representativeName, 160);
        const representativePosition = cleanString(body.representativePosition, 120);
        if (!isValidInn(inn)) return response(400, { error: "INVALID_INN" }, origin);
        if (representativeName.length < 2) return response(400, { error: "REPRESENTATIVE_NAME_REQUIRED" }, origin);
        let registry;
        try { registry = await lookupCompanyByInn(inn); }
        catch (error) {
          const allowed = new Set(["EGRUL_PROVIDER_NOT_CONFIGURED","EGRUL_PROVIDER_UNAVAILABLE","EGRUL_PROVIDER_ERROR","EGRUL_INVALID_RESPONSE","EGRUL_COMPANY_NOT_FOUND"]);
          const code = allowed.has(error?.message) ? error.message : "EGRUL_LOOKUP_FAILED";
          return response(error?.statusCode || 502, { error: code }, origin);
        }
        if (registry.inn !== inn) return response(502, { error: "EGRUL_INN_MISMATCH" }, origin);
        try {
          const result = await repository.updateCompanyProfile({ companyId: companyProfileRoute[1], actorSubject: principal.userId,
            updatedAt: new Date().toISOString(), companyProfile: {
              inn: registry.inn, ogrn: registry.ogrn, kpp: registry.kpp,
              fullNameCipher: registry.fullName ? security.encrypt(registry.fullName) : null,
              legalAddressCipher: registry.legalAddress ? security.encrypt(registry.legalAddress) : null,
              registryStatus: registry.registryStatus, registrationDate: registry.registrationDate,
              okved: registry.okved, registryCheckedAt: registry.registryCheckedAt, registrySource: registry.registrySource,
              companyPhoneCipher: security.encrypt(companyPhone),
              representativeNameCipher: security.encrypt(representativeName),
              representativePositionCipher: representativePosition ? security.encrypt(representativePosition) : null
            }});
          if (!result) return response(404, { error: "COMPANY_NOT_FOUND" }, origin);
          if (result.innConflict) return response(409, { error: "COMPANY_INN_ALREADY_REGISTERED" }, origin);
          return response(200, { companyId: result.companyId, inn, representativeVerificationStatus: "pending" }, origin);
        } catch (error) {
          if (error?.code === "42703") return response(503, { error: "COMPANY_PROFILE_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
      }
      const companyPrivacyPolicy = /^\/admin\/companies\/([0-9a-f-]{36})\/privacy-policy$/.exec(path);
      if(companyPrivacyPolicy && method==="PATCH"){
        const principal=await auth?.requireAdmin?.(event);
        if(!principal)return response(401,{error:"ADMIN_AUTH_REQUIRED"},origin);
        const privacyPolicyUrl=cleanString(readBody(event).privacyPolicyUrl,500);
        let parsed;
        try{parsed=new URL(privacyPolicyUrl);}catch{}
        if(!parsed || parsed.protocol!=="https:" || parsed.username || parsed.password || parsed.hash)
          return response(400,{error:"COMPANY_PRIVACY_POLICY_URL_REQUIRED"},origin);
        if(typeof repository.updateCompanyPrivacyPolicyUrl!=="function")
          return response(503,{error:"COMPANY_PRIVACY_POLICY_REPOSITORY_NOT_CONFIGURED"},origin);
        try{
          const result=await repository.updateCompanyPrivacyPolicyUrl({
            companyId:companyPrivacyPolicy[1],privacyPolicyUrl:parsed.toString(),
            actorSubject:principal.userId,updatedAt:new Date().toISOString()
          });
          if(!result)return response(404,{error:"COMPANY_NOT_FOUND"},origin);
          return response(200,result,origin);
        }catch(error){
          if(error?.code==="42703")return response(503,{error:"COMPANY_PROFILE_MIGRATION_REQUIRED"},origin);
          throw error;
        }
      }
      const representativeVerification = /^\/admin\/companies\/([0-9a-f-]{36})\/representative-verification$/.exec(path);
      if (representativeVerification && method === "PATCH") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        const body = readBody(event);
        const status = cleanString(body.status, 20);
        const note = cleanString(body.note, 1000);
        if (!["verified","rejected"].includes(status) || note.length < 3)
          return response(400, { error: "VERIFICATION_DECISION_AND_NOTE_REQUIRED" }, origin);
        try {
          const result = await repository.updateCompanyRepresentativeVerification({
            companyId: representativeVerification[1], status, noteCipher: security.encrypt(note),
            actorSubject: principal.userId, verifiedAt: new Date().toISOString()
          });
          if (!result) return response(404, { error: "COMPANY_NOT_FOUND" }, origin);
          return response(200, result, origin);
        } catch (error) {
          if (error?.code === "42703") return response(503, { error: "COMPANY_PROFILE_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
      }
      const companyArchiveRoute = /^\/admin\/companies\/([0-9a-f-]{36})$/.exec(path);
      if (companyArchiveRoute && method === "DELETE") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.setCompanyStatus !== "function") return response(503, { error: "COMPANY_STATUS_NOT_CONFIGURED" }, origin);
        const result = await repository.setCompanyStatus({ companyId: companyArchiveRoute[1], status: "paused",
          actorSubject: principal.userId, updatedAt: new Date().toISOString() });
        if (!result) return response(404, { error: "COMPANY_NOT_FOUND" }, origin);
        return response(200, { companyId: result.companyId, status: result.status, archived: true }, origin);
      }
      const companyStatusRoute = /^\/admin\/companies\/([0-9a-f-]{36})\/status$/.exec(path);
      if (companyStatusRoute && method === "PATCH") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.setCompanyStatus !== "function") return response(503, { error: "COMPANY_STATUS_NOT_CONFIGURED" }, origin);
        const status = cleanString(readBody(event).status, 20);
        if (status !== "active") return response(400, { error: "INVALID_COMPANY_STATUS" }, origin);
        const result = await repository.setCompanyStatus({ companyId: companyStatusRoute[1], status,
          actorSubject: principal.userId, updatedAt: new Date().toISOString() });
        if (!result) return response(404, { error: "COMPANY_NOT_FOUND" }, origin);
        return response(200, { companyId: result.companyId, status: result.status, restored: true }, origin);
      }
      if (path === "/admin/companies" && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        const companies = await repository.listCompanies({ limit: 100, offset: 0 });
        return response(200, { companies }, origin);
      }
      if (path === "/admin/companies" && method === "POST") {
        if (!emailAuth?.ready) return response(503, { error: "EMAIL_DELIVERY_NOT_CONFIGURED" }, origin);
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        const body = readBody(event);
        const inn = normalizeInn(cleanString(body.inn, 12));
        const email = cleanString(body.email, 180).toLowerCase();
        const companyPhone = cleanString(body.phone, 40);
        const password = typeof body.password === "string" ? body.password : "";
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !validPhone(companyPhone) || password.length < 12 || password.length > 256)
          return response(400, { error: "VALIDATION_FAILED" }, origin);
        let name = cleanString(body.name, 160);
        let companyProfile = null;
        if (inn) {
          if (!isValidInn(inn)) return response(400, { error: "INVALID_INN" }, origin);
          const representativeName = cleanString(body.representativeName, 160);
          const representativePosition = cleanString(body.representativePosition, 120);
          if (representativeName.length < 2) return response(400, { error: "REPRESENTATIVE_NAME_REQUIRED" }, origin);
          let registry;
          try { registry = await lookupCompanyByInn(inn); }
          catch (error) {
            const allowed = new Set(["EGRUL_PROVIDER_NOT_CONFIGURED","EGRUL_PROVIDER_UNAVAILABLE","EGRUL_PROVIDER_ERROR","EGRUL_INVALID_RESPONSE","EGRUL_COMPANY_NOT_FOUND"]);
            const code = allowed.has(error?.message) ? error.message : "EGRUL_LOOKUP_FAILED";
            return response(error?.statusCode || 502, { error: code }, origin);
          }
          if (registry.inn !== inn) return response(502, { error: "EGRUL_INN_MISMATCH" }, origin);
          name = registry.shortName || registry.fullName;
          companyProfile = {
            inn: registry.inn, ogrn: registry.ogrn, kpp: registry.kpp,
            fullNameCipher: registry.fullName ? security.encrypt(registry.fullName) : null,
            legalAddressCipher: registry.legalAddress ? security.encrypt(registry.legalAddress) : null,
            registryStatus: registry.registryStatus, registrationDate: registry.registrationDate,
            okved: registry.okved, registryCheckedAt: registry.registryCheckedAt, registrySource: registry.registrySource,
            representativeNameCipher: security.encrypt(representativeName),
            representativePositionCipher: representativePosition ? security.encrypt(representativePosition) : null
          };
        }
        if (name.length < 2) return response(400, { error: "VALIDATION_FAILED" }, origin);
        const companyId = crypto.randomUUID();
        let result;
        try {
          result = await repository.createCompany({ companyId, nameCipher: security.encrypt(name),
          contactCipher: security.encrypt(email), contactHash: security.contactHash(email), companyPhoneCipher: companyPhone ? security.encrypt(companyPhone) : null,
            passwordHash: await hashPassword(password), createdAt: new Date().toISOString(), actorSubject: principal.userId, companyProfile });
        } catch (error) {
          if (companyProfile && error?.code === "42703") return response(503, { error: "COMPANY_PROFILE_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
        if (result.conflict) return response(409, { error: "ACCOUNT_EMAIL_ALREADY_EXISTS" }, origin);
        if (result.innConflict) return response(409, { error: "COMPANY_INN_ALREADY_REGISTERED" }, origin);
        let verificationEmailSent = false;
        if (emailAuth?.ready) {
          try { await emailAuth.sendVerification({ userId: result.userId, email }); verificationEmailSent = true; }
          catch { verificationEmailSent = false; }
        }
        return response(201, { companyId: result.companyId, status: "active",
          emailVerificationRequired: Boolean(emailAuth), verificationEmailSent,
          inn: companyProfile?.inn || null, representativeVerificationStatus: companyProfile ? "pending" : "unverified" }, origin);
      }
      if (path === "/admin/applications" && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.listApplications !== "function") return response(503, { error: "ADMIN_REPOSITORY_NOT_CONFIGURED" }, origin);
        const query = event.queryStringParameters || {};
        const status = cleanString(query.status, 40);
        const allowedFilters = ["pending_review", "approved", "rejected", "needs_info"];
        if (status && !allowedFilters.includes(status)) return response(400, { error: "INVALID_STATUS_FILTER" }, origin);
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 25, 1), 100);
        const offset = Math.max(Number.parseInt(query.offset, 10) || 0, 0);
        const result = await repository.listApplications({ status: status || null, limit, offset });
        // Defense in depth: never expose ciphertext, HMAC lookup keys, or internal DB fields.
        const applications = (result.items || []).map(item => ({
          applicationId: item.applicationId,
          dataUnavailable: Boolean(item.dataUnavailable),
          name: item.name,
          contact: item.contact,
          city: item.city,
          role: item.role,
          company: item.company ?? null,
          comment: item.comment ?? null,
          status: item.status,
          createdAt: item.createdAt,
          consentAt: item.consentAt,
          consentVersion: item.consentVersion,
          hasConsentEvidence: item.hasConsentEvidence===true
        }));
        return response(200, { applications, total: result.total ?? null, limit, offset }, origin);
      }
      const invitationReissue = /^\/admin\/applications\/([0-9a-f-]{36})\/invitation$/.exec(path);
      if (invitationReissue && method === "POST") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.reissueInvitation !== "function") return response(503, { error: "PARTNER_ACTIVATION_NOT_CONFIGURED" }, origin);
        const invitation = await repository.reissueInvitation(invitationReissue[1], { reviewerSubject: principal.userId, reviewedAt: new Date().toISOString() });
        if (!invitation) return response(404, { error: "APPLICATION_NOT_FOUND" }, origin);
        if (invitation.consentMissing) return response(409,{error:"PARTNER_APPLICATION_CONSENT_REQUIRED"},origin);
        if (invitation.conflict) return response(409, { error: invitation.reason || "APPLICATION_NOT_APPROVED", currentStatus: invitation.currentStatus }, origin);
        const link = invitationUrl("https://partner.obektika.ru/partner.html", invitation.token);
        return response(200, { invitation: { partnerName: invitation.partnerName, contact: invitation.contact, expiresAt: invitation.expiresAt, link } }, origin);
      }
      const applicationReview = /^\/admin\/applications\/([0-9a-f-]{36})$/.exec(path);
      if (applicationReview && method === "PATCH") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.reviewApplication !== "function") return response(503, { error: "ADMIN_REPOSITORY_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        const status = cleanString(body.status, 30);
        const note = cleanString(body.note, 1000);
        if (!["approved", "rejected", "needs_info"].includes(status)) return response(400, { error: "INVALID_STATUS" }, origin);
        const result = await repository.reviewApplication(applicationReview[1], {
          status, note, reviewerSubject: principal.userId, reviewedAt: new Date().toISOString(), allowedPreviousStatuses: applicationAllowedPreviousStatuses(status)
        });
        if (!result) return response(404, { error: "APPLICATION_NOT_FOUND" }, origin);
        if (result.consentMissing) return response(409,{error:"PARTNER_APPLICATION_CONSENT_REQUIRED"},origin);
        if (result.conflict) return response(409, { error: result.reason || "APPLICATION_STATUS_CONFLICT", currentStatus: result.currentStatus ?? null }, origin);
        if (!isValidApplicationTransition(result.previousStatus, result.status)) {
          return response(409, { error: "INVALID_APPLICATION_TRANSITION", currentStatus: result.previousStatus ?? null }, origin);
        }
        const invitationLink = result.invitation ? invitationUrl("https://partner.obektika.ru/partner.html", result.invitation.token) : null;
        return response(200, { applicationId: result.applicationId, status: result.status, invitation: result.invitation ? { partnerName: result.invitation.partnerName, contact: result.invitation.contact, expiresAt: result.invitation.expiresAt, link: invitationLink } : null }, origin);
      }
      if (path === "/admin/verified-payments" && method === "GET") {
        const principal=await auth?.requireAdmin?.(event);
        if(!principal)return response(401,{error:"ADMIN_AUTH_REQUIRED"},origin);
        const query=event.queryStringParameters||{};
        const limit=Math.min(Math.max(Number.parseInt(query.limit,10)||25,1),100);
        const offset=Math.max(Number.parseInt(query.offset,10)||0,0);
        const result=await repository.listAdminVerifiedPayments({limit,offset});
        return response(200,{payments:result.items,total:result.total,limit,offset},origin);
      }
      if (path === "/admin/verified-payments" && method === "POST") {
        const principal=await auth?.requireAdmin?.(event);
        if(!principal)return response(401,{error:"ADMIN_AUTH_REQUIRED"},origin);
        return response(410,{error:"LEGACY_CUSTOMER_PAYMENT_FLOW_DISABLED",
          message:"OBEKTIKA не принимает и не подтверждает клиентские платежи. Компания перечисляет комиссионный пул напрямую платформе."},origin);
      }
      if (path === "/admin/company-reports" && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        const query = event.queryStringParameters || {};
        const reviewStatus = cleanString(query.status, 30);
        if (reviewStatus && !["pending_review","confirmed","disputed"].includes(reviewStatus))
          return response(400, { error: "INVALID_REPORT_STATUS" }, origin);
        const limit = Math.min(Math.max(Number.parseInt(query.limit,10)||25,1),100);
        const offset = Math.max(Number.parseInt(query.offset,10)||0,0);
        const result = await repository.listAdminCompanyDealReports({limit,offset,reviewStatus:reviewStatus||null});
        return response(200,{reports:result.items,total:result.total,limit,offset},origin);
      }
      const companyReportReview = /^\/admin\/company-reports\/([0-9a-f-]{36})$/.exec(path);
      if (companyReportReview && method === "PATCH") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.reviewCompanyDealReport !== "function") return response(503, { error: "ADMIN_REPORT_REVIEW_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        const status = cleanString(body.status, 30);
        const note = cleanString(body.note, 1000);
        if (!["confirmed","disputed"].includes(status)) return response(400, { error: "INVALID_REPORT_REVIEW_STATUS" }, origin);
        if (status === "disputed" && note.length < 3) return response(400, { error: "DISPUTE_REASON_REQUIRED" }, origin);
        const result = await repository.reviewCompanyDealReport(companyReportReview[1], {
          status, note, reviewerSubject: principal.userId, reviewedAt: new Date().toISOString()
        });
        if (!result) return response(404, { error: "COMPANY_REPORT_NOT_FOUND" }, origin);
        if (result.conflict) return response(409, { error: "REPORT_ALREADY_REVIEWED", currentStatus: result.currentStatus }, origin);
        return response(200, { reportId: result.reportId, reviewStatus: result.status, reviewedAt: result.reviewedAt,
          message: status === "confirmed" ? "Company deal report reviewed; approved contract estimate remains the commission base." : "Report disputed." }, origin);
      }
      if (path === "/admin/overview" && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.getAdminOverview !== "function") return response(503, { error: "ADMIN_OVERVIEW_NOT_CONFIGURED" }, origin);
        return response(200, await repository.getAdminOverview(), origin);
      }

      if (path === "/admin/partners" && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.listAdminPartners !== "function") return response(503, { error: "ADMIN_PARTNER_DIRECTORY_NOT_CONFIGURED" }, origin);
        const query = event.queryStringParameters || {};
        const status = cleanString(query.status || "active", 20);
        if (!["active","archived"].includes(status)) return response(400, { error: "INVALID_PARTNER_STATUS_FILTER" }, origin);
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 100, 1), 100);
        const offset = Math.max(Number.parseInt(query.offset, 10) || 0, 0);
        const result = await repository.listAdminPartners({ limit, offset, status });
        return response(200, { partners: result.items, total: result.total, limit, offset, status }, origin);
      }
      const partnerArchiveRoute = new RegExp("^/admin/partners/([0-9a-f-]{36})$").exec(path);
            if (partnerArchiveRoute && method === "DELETE") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.setPartnerStatus !== "function") return response(503, { error: "PARTNER_STATUS_NOT_CONFIGURED" }, origin);
        const result = await repository.setPartnerStatus({ partnerId: partnerArchiveRoute[1], status: "archived",
          actorSubject: principal.userId, updatedAt: new Date().toISOString() });
        if (!result) return response(404, { error: "PARTNER_NOT_FOUND" }, origin);
        return response(200, { partnerId: result.partnerId, status: result.status, archived: true }, origin);
      }
      const partnerStatusRoute = new RegExp("^/admin/partners/([0-9a-f-]{36})/status$").exec(path);
            if (partnerStatusRoute && method === "PATCH") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.setPartnerStatus !== "function") return response(503, { error: "PARTNER_STATUS_NOT_CONFIGURED" }, origin);
        const status = cleanString(readBody(event).status, 20);
        if (status !== "active") return response(400, { error: "INVALID_PARTNER_STATUS" }, origin);
        const result = await repository.setPartnerStatus({ partnerId: partnerStatusRoute[1], status,
          actorSubject: principal.userId, updatedAt: new Date().toISOString() });
        if (!result) return response(404, { error: "PARTNER_NOT_FOUND" }, origin);
        return response(200, { partnerId: result.partnerId, status: result.status, restored: true }, origin);
      }
      const partnerLeadsRoute = /^\/admin\/partners\/([0-9a-f-]{36})\/leads$/.exec(path);
      if (partnerLeadsRoute && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.listAdminPartnerLeads !== "function") return response(503, { error: "ADMIN_PARTNER_CLIENTS_NOT_CONFIGURED" }, origin);
        const query = event.queryStringParameters || {};
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 100, 1), 100);
        const offset = Math.max(Number.parseInt(query.offset, 10) || 0, 0);
        const result = await repository.listAdminPartnerLeads(partnerLeadsRoute[1], { limit, offset });
        if (!result) return response(404, { error: "PARTNER_NOT_FOUND" }, origin);
        return response(200, { partner: result.partner, leads: result.items, total: result.total, limit, offset }, origin);
      }

      if (path === "/admin/leads" && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.listAdminLeads !== "function") return response(503, { error: "ADMIN_LEAD_REPOSITORY_NOT_CONFIGURED" }, origin);
        const query = event.queryStringParameters || {};
        const status = cleanString(query.status, 40);
        const q = cleanString(query.q, 80);
        if (q && q.length < 2) return response(400, { error: "LEAD_SEARCH_TOO_SHORT" }, origin);
        const allowedFilters = ["submitted", "duplicate_check", "approved", "duplicate", "rejected", "needs_info", "transferred", "in_progress", "contract", "paid", "reward_due", "reward_paid", "closed"];
        if (status && !allowedFilters.includes(status)) return response(400, { error: "INVALID_LEAD_STATUS_FILTER" }, origin);
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 25, 1), 100);
        const offset = Math.max(Number.parseInt(query.offset, 10) || 0, 0);
        const result = await repository.listAdminLeads({ status: status || null, q: q || null, limit, offset });
        const leads = (result.items || []).map(item => ({
          leadId: item.leadId, partnerId: item.partnerId, partnerName: item.partnerName ?? null,
          clientName: item.clientName ?? null, clientPhone: item.clientPhone ?? null,
          clientEmail: item.clientEmail ?? null, companyConsent: item.companyConsent ?? null,
          city: item.city ?? null, objectType: item.objectType ?? null,
          requestedService: item.requestedService ?? null, budgetAmount: item.budgetAmount ?? 0,
          status: item.status, consentAt: item.consentAt ?? null, consentVersion: item.consentVersion ?? null, internalNote: item.internalNote ?? null,
          createdAt: item.createdAt, updatedAt: item.updatedAt
        }));
        return response(200, { leads, total: result.total ?? null, limit, offset }, origin);
      }

      const leadEventsRoute = /^\/admin\/leads\/([0-9a-f-]{36})\/events$/.exec(path);
      if (leadEventsRoute && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.listAdminLeadEvents !== "function") return response(503, { error: "LEAD_EVENT_REPOSITORY_NOT_CONFIGURED" }, origin);
        const leadId = leadEventsRoute[1];
        const events = await repository.listAdminLeadEvents(leadId, { limit: 100 });
        return response(200, { leadId, events }, origin);
      }

      const leadContractsRoute = /^\/admin\/leads\/([0-9a-f-]{36})\/contracts$/.exec(path);
      if (leadContractsRoute && method === "PUT") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.saveLeadContractClearance !== "function") return response(503, { error: "LEAD_CONTRACT_REPOSITORY_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        const platformNumber = cleanString(body.platformContractNumber, 100);
        const partnerNumber = cleanString(body.partnerContractNumber, 100);
        const platformDate = cleanString(body.platformContractDate, 10);
        const partnerDate = cleanString(body.partnerContractDate, 10);
        const dateParts = new Intl.DateTimeFormat("en-US", { timeZone: BUSINESS_TIME_ZONE, year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(new Date());
        const dateValues = Object.fromEntries(dateParts.map(part => [part.type, part.value]));
        const today = `${dateValues.year}-${dateValues.month}-${dateValues.day}`;
        const validDate = value => {
          if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || value > today) return false;
          const parsed = new Date(value + "T00:00:00Z");
          return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
        };
        if (!platformNumber || !partnerNumber || !validDate(platformDate) || !validDate(partnerDate))
          return response(400, { error: "CONTRACTS_REQUIRED", message: "Укажите номера и фактические даты обоих подписанных договоров. Дата не может быть позже сегодняшнего дня." }, origin);
        const result = await repository.saveLeadContractClearance(leadContractsRoute[1], {
          platformContractNumber: platformNumber, platformContractDate: platformDate,
          partnerContractNumber: partnerNumber, partnerContractDate: partnerDate,
          actorSubject: principal.userId, recordedAt: new Date().toISOString()
        });
        if (!result) return response(404, { error: "LEAD_NOT_FOUND" }, origin);
        if (result.conflict) return response(409, { error: "CONTRACTS_CANNOT_BE_CHANGED_AFTER_TRANSFER" }, origin);
        return response(200, result, origin);
      }

      const companyConsentRequest = /^\/admin\/leads\/([0-9a-f-]{36})\/company-consent-request$/.exec(path);
      if (companyConsentRequest && method === "POST") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (!personalDataIntakeEnabled) return response(503, { error: "PERSONAL_DATA_INTAKE_DISABLED" }, origin);
        if (typeof repository.createConsentRequest !== "function")
          return response(503,{error:"CONSENT_REGISTRY_NOT_CONFIGURED"},origin);
        const body=readBody(event);
        const companyId=cleanString(body.companyId,36);
        if(!/^[0-9a-f-]{36}$/i.test(companyId))
          return response(400,{error:"INVALID_COMPANY_ID"},origin);
        const now=new Date();
        const token=crypto.randomBytes(32).toString("base64url");
        const result=await repository.createConsentRequest({
          requestId:crypto.randomUUID(),tokenHash:security.hashOpaque(token),purpose:"company_transfer",
          leadId:companyConsentRequest[1],companyId,
          actorSubject:principal.userId||"admin",createdAt:now.toISOString(),
          expiresAt:new Date(now.getTime()+24*60*60*1000).toISOString()
        });
        if(result.leadNotFound)return response(404,{error:"LEAD_NOT_FOUND"},origin);
        if(result.leadConflict)return response(409,{error:"LEAD_NO_LONGER_ELIGIBLE"},origin);
        if(result.clientConsentMissing)return response(409,{error:"CLIENT_PROCESSING_CONSENT_REQUIRED"},origin);
        if(result.clientEmailMissing)return response(409,{error:"CLIENT_EMAIL_REQUIRED_FOR_TRANSFER"},origin);
        if(result.leadDetailsMissing)return response(409,{error:"LEAD_DETAILS_REQUIRED"},origin);
        if(result.companyInactive)return response(409,{error:"COMPANY_NOT_ACTIVE"},origin);
        if(result.representativeUnverified)return response(409,{error:"COMPANY_REPRESENTATIVE_NOT_VERIFIED"},origin);
        if(result.contractsMissing)return response(409,{error:"LEAD_CONTRACTS_REQUIRED"},origin);
        if(result.commissionTermsMissing)return response(409,{error:"COMMISSION_TERMS_REQUIRED"},origin);
        if(result.companyProfileIncomplete)return response(409,{error:"COMPANY_PRIVACY_POLICY_URL_REQUIRED"},origin);
        if(result.companyConsentAlreadyActive)return response(409,{error:"CLIENT_COMPANY_TRANSFER_CONSENT_ALREADY_ACTIVE"},origin);
        if(result.templateMissing)return response(503,{error:"CONSENT_TEMPLATE_NOT_CONFIGURED"},origin);
        return response(201,{requestId:result.requestId,purpose:result.purpose,version:result.version,expiresAt:result.expiresAt,
          consentUrl:"https://obektika.ru/consent.html#t="+encodeURIComponent(token)},origin);
      }

      const companyAssignment = /^\/admin\/leads\/([0-9a-f-]{36})\/company$/.exec(path);
      if (companyAssignment && method === "PATCH") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (!personalDataIntakeEnabled) return response(503,{error:"PERSONAL_DATA_INTAKE_DISABLED"},origin);
        if (typeof repository.assignLeadToCompany !== "function") return response(503,{error:"COMPANY_ASSIGNMENT_NOT_CONFIGURED"},origin);
        const body=readBody(event);
        const companyId=cleanString(body.companyId,36);
        if(!/^[0-9a-f-]{36}$/i.test(companyId))return response(400,{error:"INVALID_COMPANY_ID"},origin);
        const result=await repository.assignLeadToCompany(companyAssignment[1],companyId,{
          actorSubject:principal.userId,assignedAt:new Date().toISOString()
        });
        if(!result)return response(404,{error:"LEAD_NOT_FOUND"},origin);
        if(result.invalidCompany)return response(404,{error:"COMPANY_NOT_FOUND"},origin);
        if(result.representativeUnverified)return response(409,{error:"COMPANY_REPRESENTATIVE_NOT_VERIFIED"},origin);
        if(result.consentInvalid)return response(409,{error:"CLIENT_PROCESSING_CONSENT_REQUIRED"},origin);
        if(result.companyConsentMissing)return response(409,{error:"CLIENT_COMPANY_TRANSFER_CONSENT_REQUIRED"},origin);
        if(result.companyConsentIdentityUnverified)return response(409,{error:"CLIENT_IDENTITY_VERIFICATION_REQUIRED"},origin);
        if(result.companyConsentMismatch)return response(409,{error:"CLIENT_COMPANY_CONSENT_RECIPIENT_MISMATCH"},origin);
        if(result.leadDetailsChanged)return response(409,{error:"LEAD_DETAILS_CHANGED"},origin);
        if(result.contractsMissing)return response(409,{error:"LEAD_CONTRACTS_REQUIRED"},origin);
        if(result.commissionTermsMissing)return response(409,{error:"COMMISSION_TERMS_REQUIRED"},origin);
        if(result.conflict)return response(409,{error:"LEAD_STATUS_CONFLICT",currentStatus:result.currentStatus||null},origin);
        return response(200,{leadId:result.leadId,companyId:result.companyId,status:result.status},origin);
      }
      const leadReview = /^\/admin\/leads\/([0-9a-f-]{36})$/.exec(path);
      if (leadReview && method === "PATCH") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.reviewLead !== "function") return response(503, { error: "ADMIN_LEAD_REPOSITORY_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        const status = cleanString(body.status, 30);
        const note = cleanString(body.note, 1000);
        if (leadAllowedPreviousStatuses(status).length === 0) return response(400, { error: "INVALID_LEAD_STATUS" }, origin);
        const result = await repository.reviewLead(leadReview[1], {
          status, note, reviewerSubject: principal.userId, reviewedAt: new Date().toISOString(),
          allowedPreviousStatuses: leadAllowedPreviousStatuses(status)
        });
        if (!result) return response(404, { error: "LEAD_NOT_FOUND" }, origin);
        if (result.conflict) return response(409, { error: "LEAD_STATUS_CONFLICT", currentStatus: result.currentStatus ?? null, reason: result.reason ?? null }, origin);
        if (!isValidLeadTransition(result.previousStatus, result.status)) return response(409, { error: "INVALID_LEAD_TRANSITION", currentStatus: result.previousStatus ?? null }, origin);
        return response(200, { leadId: result.leadId, status: result.status }, origin);
      }

      if (method === "GET" && path === "/company/profile") {
        const principal = await auth?.requireRole?.(event, ["company"]);
        if (!principal?.companyId || principal.status !== "active") return response(401, { error: "COMPANY_AUTH_REQUIRED" }, origin);
        try {
          const profile = await repository.getCompanyProfile(principal.companyId);
          if (!profile) return response(404, { error: "COMPANY_NOT_FOUND" }, origin);
          return response(200, { profile }, origin);
        } catch (error) {
          if (error?.code === "42703") return response(503, { error: "COMPANY_PROFILE_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
      }
      const companyLeadEventsRoute = /^\/company\/leads\/([0-9a-f-]{36})\/events$/.exec(path);
      if (companyLeadEventsRoute && method === "GET") {
        const access = await requireVerifiedCompany();
        if (access.error) return access.error;
        if (typeof repository.listCompanyLeadEvents !== "function") return response(503, { error: "COMPANY_EVENT_REPOSITORY_NOT_CONFIGURED" }, origin);
        const events = await repository.listCompanyLeadEvents(access.principal.companyId, companyLeadEventsRoute[1], { limit: 100 });
        return response(200, { leadId: companyLeadEventsRoute[1], events }, origin);
      }
      if (method === "GET" && path === "/company/leads") {
        const access = await requireVerifiedCompany();
        if (access.error) return access.error;
        const principal = access.principal;
        const query = event.queryStringParameters || {};
        const status = cleanString(query.status, 40);
        const allowed = ["transferred", "in_progress", "contract", "paid", "rejected", "closed"];
        if (status && !allowed.includes(status)) return response(400, { error: "INVALID_STATUS_FILTER" }, origin);
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 25, 1), 100);
        const offset = Math.max(Number.parseInt(query.offset, 10) || 0, 0);
        const result = await repository.listCompanyLeads(principal.companyId, { status: status || null, limit, offset });
        return response(200, { leads: result.items, total: result.total, limit, offset }, origin);
      }
      if (method === "GET" && path === "/company/reports") {
        const access = await requireVerifiedCompany();
        if (access.error) return access.error;
        const principal = access.principal;
        if (typeof repository.listCompanyDealReports !== "function") return response(503, { error: "COMPANY_REPORT_REPOSITORY_NOT_CONFIGURED" }, origin);
        const query = event.queryStringParameters || {};
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 25, 1), 100);
        const offset = Math.max(Number.parseInt(query.offset, 10) || 0, 0);
        const result = await repository.listCompanyDealReports(principal.companyId, { limit, offset });
        return response(200, { reports: result.items, total: result.total, limit, offset }, origin);
      }
      const companyReport = new RegExp("^/company/leads/([0-9a-f-]{36})/report$").exec(path);
      if (companyReport && method === "POST") {
        const access = await requireVerifiedCompany();
        if (access.error) return access.error;
        const principal = access.principal;
        const body = readBody(event);
        const legacyEstimateSupplied=body.estimateAmount!==undefined&&body.estimateAmount!==null&&body.estimateAmount!=="";
        const legacyContractSupplied=body.contractAmount!==undefined&&body.contractAmount!==null&&body.contractAmount!=="";
        if(legacyEstimateSupplied!==legacyContractSupplied)
          return response(400,{error:"INVALID_DEAL_REPORT"},origin);
        const rawAmount = body.contractEstimateAmount ?? (legacyEstimateSupplied?body.estimateAmount:undefined);
        let contractAmount = null;
        if (rawAmount !== undefined && rawAmount !== null && rawAmount !== "") {
          const raw=String(rawAmount).trim();
          if (!/^(?:\d+(?:\.\d{1,2})?|\.\d{1,2})$/.test(raw))
            return response(400,{error:"INVALID_DEAL_REPORT"},origin);
          contractAmount=Number(raw);
          if(!Number.isFinite(contractAmount)||contractAmount<=0||contractAmount>999999999999)
            return response(400,{error:"INVALID_DEAL_REPORT"},origin);
        }
        if(legacyEstimateSupplied&&Number(body.contractAmount)!==contractAmount)
          return response(400,{error:"INVALID_DEAL_REPORT"},origin);
        const contactedAt=body.contactedAt?new Date(body.contactedAt):null;
        const note=cleanString(body.note,1000);
        if((body.contactedAt&&(!contactedAt||Number.isNaN(contactedAt.getTime())))||
           (contractAmount===null&&!contactedAt&&!note))
          return response(400,{error:"INVALID_DEAL_REPORT"},origin);
        const result=await repository.insertCompanyDealReport(companyReport[1],principal.companyId,{
          contactedAt:contactedAt?contactedAt.toISOString():null,
          estimateAmount:contractAmount,contractAmount,
          paymentAmount:null,paymentDate:null,
          noteCipher:note?security.encrypt(note):null
        },{actorSubject:principal.userId,createdAt:new Date().toISOString()});
        if(!result)return response(404,{error:"ASSIGNED_LEAD_NOT_FOUND"},origin);
        if(result.conflict)return response(409,{error:result.reason||"LEAD_STATUS_CONFLICT",currentStatus:result.currentStatus},origin);
        return response(201,result,origin);
      }
      const companyLead = /^\/company\/leads\/([0-9a-f-]{36})$/.exec(path);
      if (companyLead && method === "PATCH") {
        const access = await requireVerifiedCompany();
        if (access.error) return access.error;
        const principal = access.principal;
        const body = readBody(event);
        const status = cleanString(body.status, 30);
        const note = cleanString(body.note, 1000);
        if (!["in_progress", "contract", "paid", "closed", "rejected"].includes(status) || (["rejected", "closed"].includes(status) && note.length < 3))
          return response(400, { error: "INVALID_COMPANY_DECISION" }, origin);
        if (status === "paid" && body.workCompleted !== true)
          return response(400, { error: "WORK_COMPLETION_CONFIRMATION_REQUIRED", message: "Подтвердите завершение работ на объекте." }, origin);
        const result = await repository.updateCompanyLead(companyLead[1], principal.companyId,
          { status, note, workCompleted: body.workCompleted === true, actorSubject: principal.userId, updatedAt: new Date().toISOString() });
        if (!result) return response(404, { error: "ASSIGNED_LEAD_NOT_FOUND" }, origin);
        if (result.conflict) return response(409, { error: "LEAD_STATUS_CONFLICT", currentStatus: result.currentStatus }, origin);
        return response(200, { leadId: result.leadId, status: result.status }, origin);
      }
      if(method==="POST" && path==="/partner-application-consent/preview"){
        if(typeof repository.getPartnerApplicationConsentTemplate!=="function")
          return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED"},origin);
        let template;
        try{template=await repository.getPartnerApplicationConsentTemplate();}
        catch(error){if(error?.code==="42P01"||error?.code==="42703")return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED"},origin);throw error;}
        if(!template)return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED",
          message:"Отдельное согласие партнёра пока не утверждено и не активировано."},origin);
        return response(200,{version:template.version,templateSha256:template.templateSha256,textTemplate:template.textTemplate},origin);
      }
      if(method==="POST" && path==="/partner-application-consent/accept"){
        if(!personalDataIntakeEnabled)
          return response(503,{error:"PERSONAL_DATA_INTAKE_DISABLED",message:"Фиксация согласия и приём заявок отключены до завершения правовых и инфраструктурных проверок."},origin);
        const body=readBody(event);
        const name=cleanString(body.name,120);
        const email=cleanString(body.email,180).toLowerCase();
        if(body.confirmed!==true || name.length<2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
          return response(400,{error:"PARTNER_APPLICATION_CONSENT_CONFIRMATION_INVALID"},origin);
        if(typeof repository.getPartnerApplicationConsentTemplate!=="function")
          return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED"},origin);
        let template;
        try{template=await repository.getPartnerApplicationConsentTemplate();}
        catch(error){if(error?.code==="42P01"||error?.code==="42703")return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED"},origin);throw error;}
        if(!template)return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED",
          message:"Отдельное согласие партнёра пока не утверждено и не активировано."},origin);
        if(cleanString(body.version,80)!==template.version ||
           cleanString(body.templateSha256,64)!==template.templateSha256)
          return response(409,{error:"PARTNER_APPLICATION_CONSENT_VERSION_MISMATCH"},origin);
        const textSnapshot=template.textTemplate.replaceAll("{{SUBJECT_NAME}}",name).replaceAll("{{SUBJECT_EMAIL}}",email);
        if(/\{\{[A-Z_]+\}\}/.test(textSnapshot))
          return response(503,{error:"PARTNER_APPLICATION_CONSENT_TEMPLATE_INVALID"},origin);
        const issuedAt=Date.now();
        const payload={v:1,version:template.version,templateSha256:template.templateSha256,
          textSha256:crypto.createHash("sha256").update(textSnapshot,"utf8").digest("hex"),
          nameHash:security.hashOpaque("obektika-partner-applicant-name:v1:"+name),emailHash:security.contactHash(email),
          issuedAt,nonce:crypto.randomBytes(32).toString("hex")};
        const receiptToken=signPartnerApplicationConsentReceipt(payload,security);
        return response(200,{receiptToken,grantedAt:new Date(issuedAt).toISOString(),
          version:template.version,templateSha256:template.templateSha256},origin);
      }

      if (method === "POST" && path === "/partner-applications") {
        const body = readBody(event);
        const name = cleanString(body.name, 120);
        const contact = cleanString(body.contact, 120);
        const email = cleanString(body.email, 180).toLowerCase();
        const city = cleanString(body.city, 100);
        const role = cleanString(body.role, 60);
        const company = cleanString(body.company,160);
        const comment = cleanString(body.comment,500);
        if (name.length < 2 || !validPhone(contact) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
            city.length < 2 || role.length < 2)
          return response(400, { error: "VALIDATION_FAILED", fields: ["name", "contact", "email", "city", "role"] }, origin);
        if(!personalDataIntakeEnabled)
          return response(503,{error:"PERSONAL_DATA_INTAKE_DISABLED",message:"Приём заявок партнёров отключён до завершения правовых и инфраструктурных проверок."},origin);
        if(typeof repository.getPartnerApplicationConsentTemplate!=="function" ||
           typeof repository.insertApplication!=="function")
          return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED"},origin);
        let template;
        try{template=await repository.getPartnerApplicationConsentTemplate();}
        catch(error){if(error?.code==="42P01"||error?.code==="42703")return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED"},origin);throw error;}
        if(!template)return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED",
          message:"Отдельное согласие партнёра пока не утверждено и не активировано."},origin);
        const receipt=verifyPartnerApplicationConsentReceipt(body.consentReceipt,security);
        if(!receipt)
          return response(409,{error:"PARTNER_APPLICATION_CONSENT_RECEIPT_INVALID_OR_EXPIRED",
            message:"Срок подтверждения истёк или подтверждение недействительно. Прочитайте и примите согласие заново."},origin);
        if(receipt.version!==template.version || receipt.templateSha256!==template.templateSha256 ||
           receipt.nameHash!==security.hashOpaque("obektika-partner-applicant-name:v1:"+name) || receipt.emailHash!==security.contactHash(email))
          return response(409,{error:"PARTNER_APPLICATION_CONSENT_RECEIPT_MISMATCH",
            message:"Данные заявителя или редакция согласия изменились. Подтвердите согласие заново."},origin);
        const textSnapshot=template.textTemplate.replaceAll("{{SUBJECT_NAME}}",name).replaceAll("{{SUBJECT_EMAIL}}",email);
        if(/\{\{[A-Z_]+\}\}/.test(textSnapshot))
          return response(503,{error:"PARTNER_APPLICATION_CONSENT_TEMPLATE_INVALID"},origin);
        const textSha256=crypto.createHash("sha256").update(textSnapshot,"utf8").digest("hex");
        if(receipt.textSha256!==textSha256)
          return response(409,{error:"PARTNER_APPLICATION_CONSENT_RECEIPT_MISMATCH"},origin);
        const consentAt=new Date(receipt.issuedAt).toISOString();
        const result=await repository.insertApplication({
          applicationId:crypto.randomUUID(),
          name,nameCipher:security.encrypt(name),
          contactCipher:security.encrypt(contact),contactHash:security.contactHash(contact),
          email,emailCipher:security.encrypt(email),emailHash:security.contactHash(email),
          city,role,companyCipher:company?security.encrypt(company):null,
          commentCipher:comment?security.encrypt(comment):null,
          consentAt,consentVersion:template.version,consentTemplateSha256:template.templateSha256,
          consentTextSnapshot:textSnapshot,consentTextSha256:textSha256,
          consentTextSnapshotCipher:security.encrypt(textSnapshot),consentCaptureMethod:"server_signed_receipt",
          consentReceiptNonce:receipt.nonce,status:"pending_review",createdAt:consentAt
        });
        if(result?.consentTemplateUnavailable)return response(503,{error:"PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED"},origin);
        if(result?.consentTemplateMismatch)return response(409,{error:"PARTNER_APPLICATION_CONSENT_VERSION_MISMATCH"},origin);
        if(result?.consentEvidenceInvalid)return response(400,{error:"PARTNER_APPLICATION_CONSENT_EVIDENCE_INVALID"},origin);
        if(result?.consentReceiptConsumed)return response(409,{error:"PARTNER_APPLICATION_CONSENT_RECEIPT_ALREADY_USED"},origin);
        if(result?.conflict)return response(409,{error:"PARTNER_APPLICATION_ALREADY_EXISTS"},origin);
        return response(201,{applicationId:result.applicationId,message:"Заявка отправлена. После проверки администратор свяжется с вами."},origin);
      }

      if (path === "/admin/commission" && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.listAdminCommission !== "function") return response(503, { error: "COMMISSION_REPOSITORY_NOT_CONFIGURED" }, origin);
        return response(200, await repository.listAdminCommission(), origin);
      }
      if (path === "/admin/commission-settlements" && method === "GET") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.listAdminCommissionSettlements !== "function")
          return response(503, { error: "COMMISSION_SETTLEMENT_REPOSITORY_NOT_CONFIGURED" }, origin);
        return response(200, await repository.listAdminCommissionSettlements(), origin);
      }
      const companyCommissionReceiptRoute = /^\/admin\/leads\/([0-9a-f-]{36})\/commission-receipts$/.exec(path);
      if (companyCommissionReceiptRoute && method === "POST") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        const body = readBody(event);
        const amountRaw = String(body.amount ?? "").trim();
        const amount = Number(amountRaw);
        const amountHasKopekPrecision = /^(?:\d+(?:\.\d{1,2})?|\.\d{1,2})$/.test(amountRaw);
        const date = cleanString(body.paymentDate, 10);
        const reference = cleanString(body.reference, 100).trim();
        const dateValid = /^\d{4}-\d{2}-\d{2}$/.test(date) && date <= currentDateInTimeZone() &&
          !Number.isNaN(Date.parse(date)) && new Date(date+"T00:00:00Z").toISOString().slice(0,10) === date;
        if (!amountHasKopekPrecision || !Number.isFinite(amount) || amount <= 0 || amount > 999999999999 ||
            !dateValid || reference.length < 3)
          return response(400, { error: "INVALID_COMPANY_COMMISSION_RECEIPT" }, origin);
        if (typeof repository.recordCompanyCommissionReceipt !== "function")
          return response(503, { error: "COMMISSION_SETTLEMENT_REPOSITORY_NOT_CONFIGURED" }, origin);
        const result = await repository.recordCompanyCommissionReceipt({
          leadId: companyCommissionReceiptRoute[1], amount, paymentDate: date,
          referenceCipher: security.encrypt(reference),
          referenceHash: security.hashOpaque(reference.toLowerCase()),
          actorSubject: principal.userId, recordedAt: new Date().toISOString()
        });
        if (!result) return response(404, { error: "COMMISSION_TERMS_NOT_FOUND" }, origin);
        if (result.conflict) return response(409, { error: result.reason }, origin);
        return response(201, result, origin);
      }
      const partnerCommissionDistributionRoute = /^\/admin\/leads\/([0-9a-f-]{36})\/partner-distributions$/.exec(path);
      if (partnerCommissionDistributionRoute && method === "POST") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        const body = readBody(event);
        const amountRaw = String(body.amount ?? "").trim();
        const amount = Number(amountRaw);
        const amountHasKopekPrecision = /^(?:\d+(?:\.\d{1,2})?|\.\d{1,2})$/.test(amountRaw);
        const date = cleanString(body.paymentDate, 10);
        const reference = cleanString(body.reference, 100).trim();
        const dateValid = /^\d{4}-\d{2}-\d{2}$/.test(date) && date <= currentDateInTimeZone() &&
          !Number.isNaN(Date.parse(date)) && new Date(date+"T00:00:00Z").toISOString().slice(0,10) === date;
        if (!amountHasKopekPrecision || !Number.isFinite(amount) || amount <= 0 || amount > 999999999999 ||
            !dateValid || reference.length < 3)
          return response(400, { error: "INVALID_PARTNER_COMMISSION_DISTRIBUTION" }, origin);
        if (typeof repository.recordPartnerCommissionDistribution !== "function")
          return response(503, { error: "COMMISSION_SETTLEMENT_REPOSITORY_NOT_CONFIGURED" }, origin);
        const result = await repository.recordPartnerCommissionDistribution({
          leadId: partnerCommissionDistributionRoute[1], amount, paymentDate: date,
          referenceCipher: security.encrypt(reference),
          referenceHash: security.hashOpaque(reference.toLowerCase()),
          actorSubject: principal.userId, recordedAt: new Date().toISOString()
        });
        if (!result) return response(404, { error: "COMMISSION_TERMS_NOT_FOUND" }, origin);
        if (result.conflict) return response(409, { error: result.reason }, origin);
        return response(201, result, origin);
      }
      const commissionTermsRoute = /^\/admin\/leads\/([0-9a-f-]{36})\/commission$/.exec(path);
      if (commissionTermsRoute && method === "PUT") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.saveCommissionTerms !== "function")
          return response(503, { error: "COMMISSION_REPOSITORY_NOT_CONFIGURED" }, origin);
        const body = readBody(event);
        const estimateRaw=String(body.estimateAmount??"").trim();
        const poolRaw=String(body.totalPoolPercent??"").trim();
        const partnerRaw=String(body.partnerPercent??"").trim();
        const estimate=Number(estimateRaw),poolRate=Number(poolRaw),partnerRate=Number(partnerRaw);
        const companyId=cleanString(body.companyId,36);
        const amountHasKopekPrecision=value=>/^(?:\d+(?:\.\d{1,2})?|\.\d{1,2})$/.test(value);
        if(!amountHasKopekPrecision(estimateRaw)||!amountHasKopekPrecision(poolRaw)||!amountHasKopekPrecision(partnerRaw)||
          !Number.isFinite(estimate)||estimate<=0||estimate>999999999999||
          !Number.isFinite(poolRate)||poolRate<5||poolRate>8||
          !Number.isFinite(partnerRate)||partnerRate<1||partnerRate>3||partnerRate>=poolRate||
          !/^[0-9a-f-]{36}$/i.test(companyId))
          return response(400,{error:"INVALID_COMMISSION_TERMS"},origin);
        const result=await repository.saveCommissionTerms(commissionTermsRoute[1],{
          estimateAmount:estimate,totalPoolPercent:poolRate,partnerPercent:partnerRate,companyId,
          actorSubject:principal.userId,confirmedAt:new Date().toISOString()
        });
        if(!result)return response(404,{error:"LEAD_NOT_FOUND"},origin);
        if(result.conflict)return response(409,{error:result.reason||"COMMISSION_TERMS_CONFLICT"},origin);
        return response(200,{terms:result},origin);
      }
      const commissionMilestonesRoute = /^\/admin\/leads\/([0-9a-f-]{36})\/commission-milestones$/.exec(path);
      if (commissionMilestonesRoute && method === "PATCH") {
        const principal=await auth?.requireAdmin?.(event);
        if(!principal)return response(401,{error:"ADMIN_AUTH_REQUIRED"},origin);
        return response(410,{error:"LEGACY_COMMISSION_MILESTONES_DISABLED",
          message:"Новые выплаты учитываются в реестре поступлений комиссии от строительной компании и распределений партнёрам."},origin);
      }
      if (path === "/admin/commission-payments" && method === "POST") {
        const principal=await auth?.requireAdmin?.(event);
        if(!principal)return response(401,{error:"ADMIN_AUTH_REQUIRED"},origin);
        return response(410,{error:"LEGACY_COMMISSION_PAYOUT_FLOW_DISABLED",
          message:"Используйте новый реестр поступлений полного комиссионного пула и фактических выплат партнёрам."},origin);
      }
      if (path === "/partner/commission" && method === "GET") {
        const principal = await auth?.requirePartner?.(event);
        if (!principal?.partnerId || principal.status !== "active") return response(401, { error: "PARTNER_AUTH_REQUIRED" }, origin);
        if (typeof repository.getPartnerCommission !== "function") return response(503, { error: "COMMISSION_REPOSITORY_NOT_CONFIGURED" }, origin);
        return response(200, { commissions: await repository.getPartnerCommission(principal.partnerId) }, origin);
      }
      if (method === "GET" && path === "/partner/profile") {
        const principal = await auth?.requirePartner?.(event);
        if (!principal?.partnerId || principal.status !== "active") return response(401, { error: "PARTNER_AUTH_REQUIRED" }, origin);
        if (typeof repository.getPartnerProfile !== "function") return response(503, { error: "PARTNER_REPOSITORY_NOT_CONFIGURED" }, origin);
        const profile = await repository.getPartnerProfile(principal.partnerId);
        if (!profile || profile.status !== "active") return response(403, { error: "PARTNER_INACTIVE" }, origin);
        return response(200, { profile: {
          partnerId: profile.partnerId, name: profile.name, city: profile.city,
          role: profile.role, status: profile.status, referralCode: profile.referralCode,
          createdAt: profile.createdAt
        } }, origin);
      }
      if (method === "GET" && path === "/partner/overview") {
        const principal = await auth?.requirePartner?.(event);
        if (!principal?.partnerId || principal.status !== "active") return response(401, { error: "PARTNER_AUTH_REQUIRED" }, origin);
        if (typeof repository.getPartnerOverview !== "function") return response(503, { error: "PARTNER_REPOSITORY_NOT_CONFIGURED" }, origin);
        // Scope is derived from the authenticated session; query parameters are ignored.
        const overview = await repository.getPartnerOverview(principal.partnerId);
        return response(200, { overview }, origin);
      }
      const partnerLeadEventsRoute = /^\/partner\/leads\/([0-9a-f-]{36})\/events$/.exec(path);
      if (partnerLeadEventsRoute && method === "GET") {
        const principal = await auth?.requirePartner?.(event);
        if (!principal?.partnerId || principal.status !== "active") return response(401, { error: "PARTNER_AUTH_REQUIRED" }, origin);
        if (typeof repository.listPartnerLeadEvents !== "function") return response(503, { error: "PARTNER_EVENT_REPOSITORY_NOT_CONFIGURED" }, origin);
        const events = await repository.listPartnerLeadEvents(principal.partnerId, partnerLeadEventsRoute[1], { limit: 100 });
        return response(200, { leadId: partnerLeadEventsRoute[1], events }, origin);
      }
      if (method === "GET" && path === "/partner/leads") {
        const principal = await auth?.requirePartner?.(event);
        if (!principal?.partnerId || principal.status !== "active") return response(401, { error: "PARTNER_AUTH_REQUIRED" }, origin);
        if (typeof repository.listPartnerLeads !== "function") return response(503, { error: "PARTNER_REPOSITORY_NOT_CONFIGURED" }, origin);
        const query = event.queryStringParameters || {};
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 25, 1), 100);
        const offset = Math.max(Number.parseInt(query.offset, 10) || 0, 0);
        // partnerId comes only from the authenticated principal, never from browser query/body.
        const result = await repository.listPartnerLeads(principal.partnerId, { limit, offset });
        const leads = (result.items || []).map(item => ({
          leadId: item.leadId,
          city: item.city ?? null,
          objectType: item.objectType ?? null,
          requestedService: item.requestedService ?? null,
          budgetAmount: item.budgetAmount ?? 0,
          status: item.status,
          createdAt: item.createdAt,
          updatedAt: item.updatedAt
        }));
        return response(200, { leads, total: result.total ?? null, limit, offset }, origin);
      }
      if (method === "POST" && path === "/partner/consent-requests") {
        const principal = await auth?.requirePartner?.(event);
        if (!principal?.partnerId || principal.status !== "active")
          return response(401,{error:"PARTNER_AUTH_REQUIRED"},origin);
        if (!personalDataIntakeEnabled) return response(503,{error:"PERSONAL_DATA_INTAKE_DISABLED"},origin);
        if (typeof repository.createConsentRequest !== "function") return response(503,{error:"CONSENT_REGISTRY_NOT_CONFIGURED"},origin);
        const now = new Date();
        const token = crypto.randomBytes(32).toString("base64url");
        const result = await repository.createConsentRequest({
          requestId:crypto.randomUUID(),tokenHash:security.hashOpaque(token),purpose:"client_processing",
          partnerId:principal.partnerId,actorSubject:principal.userId||principal.partnerId,
          createdAt:now.toISOString(),expiresAt:new Date(now.getTime()+24*60*60*1000).toISOString()
        });
        if (result.partnerInactive) return response(403,{error:"PARTNER_INACTIVE"},origin);
        if (result.templateMissing) return response(503,{error:"CONSENT_TEMPLATE_NOT_CONFIGURED"},origin);
        return response(201,{requestId:result.requestId,purpose:result.purpose,version:result.version,expiresAt:result.expiresAt,
          consentUrl:"https://obektika.ru/consent.html#t="+encodeURIComponent(token)},origin);
      }

      if (method === "POST" && path === "/consent/preview") {
        if (typeof repository.getConsentRequest !== "function") return response(503,{error:"CONSENT_REGISTRY_NOT_CONFIGURED"},origin);
        const body=readBody(event);
        const token=cleanString(body.token,80);
        if(!/^[A-Za-z0-9_-]{43}$/.test(token))return response(400,{error:"CONSENT_TOKEN_INVALID"},origin);
        const request=await repository.getConsentRequest(security.hashOpaque(token));
        if(!request)return response(404,{error:"CONSENT_REQUEST_INVALID_OR_EXPIRED"},origin);
        return response(200,{purpose:request.purpose,version:request.version,templateSha256:request.templateSha256,
          textTemplate:request.textTemplate,companySnapshot:request.companySnapshot,expiresAt:request.expiresAt},origin);
      }

      if (method === "POST" && path === "/consent/otp/request") {
        if (!personalDataIntakeEnabled) return response(503,{error:"PERSONAL_DATA_INTAKE_DISABLED"},origin);
        if (!clientConsentOtp?.ready || typeof clientConsentOtp.issue !== "function" ||
            typeof repository.getConsentRequest !== "function")
          return response(503,{error:"CLIENT_EMAIL_OTP_NOT_CONFIGURED"},origin);
        const body=readBody(event);
        const token=cleanString(body.token,80);
        const email=cleanString(body.email,180).toLowerCase();
        const accepted={status:"accepted",message:"Если запрос действителен, код будет отправлен на email, указанный при подаче заявки."};
        if(!/^[A-Za-z0-9_-]{43}$/.test(token))return response(202,accepted,origin);
        const request=await repository.getConsentRequest(security.hashOpaque(token));
        if(request?.purpose==="client_processing" && request.requestId &&
           /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          await clientConsentOtp.issue({requestId:request.requestId,purpose:request.purpose,email});
        } else if(request?.purpose==="company_transfer" && request.requestId &&
                  typeof repository.getConsentTransferOtpTarget==="function") {
          const target=await repository.getConsentTransferOtpTarget(request.requestId);
          if(target)await clientConsentOtp.issue({requestId:request.requestId,purpose:request.purpose,
            email:target.email,leadId:target.leadId,companyId:target.companyId});
        }
        return response(202,accepted,origin);
      }

      if (method === "POST" && path === "/consent/confirm") {
        if (!personalDataIntakeEnabled) return response(503,{error:"PERSONAL_DATA_INTAKE_DISABLED"},origin);
        if (typeof repository.getConsentRequest !== "function" || typeof repository.confirmConsentRequest !== "function")
          return response(503,{error:"CONSENT_REGISTRY_NOT_CONFIGURED"},origin);
        const body=readBody(event);
        const token=cleanString(body.token,80);
        if (!/^[A-Za-z0-9_-]{43}$/.test(token) || body.consent!==true)
          return response(400,{error:"CLIENT_CONSENT_CONFIRMATION_REQUIRED"},origin);
        const request=await repository.getConsentRequest(security.hashOpaque(token));
        if(!request)return response(404,{error:"CONSENT_REQUEST_INVALID_OR_EXPIRED"},origin);
        if(cleanString(body.consentVersion,80)!==request.version || cleanString(body.templateSha256,64)!==request.templateSha256)
          return response(409,{error:"CONSENT_TEXT_VERSION_MISMATCH"},origin);
        const clientName=cleanString(body.clientName,120);
        const clientPhone=cleanString(body.clientPhone,40);
        const clientEmail=cleanString(body.clientEmail,180).toLowerCase();
        if(clientName.length<2 || !validPhone(clientPhone))return response(400,{error:"CLIENT_CONTACT_INVALID"},origin);
        if(request.purpose==="client_processing" && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clientEmail))
          return response(400,{error:"CLIENT_EMAIL_REQUIRED_OR_INVALID"},origin);
        const otpCode=cleanString(body.otpCode,6);
        if(!/^\d{6}$/.test(otpCode))
          return response(400,{error:"CLIENT_EMAIL_OTP_REQUIRED"},origin);
        const company=request.companySnapshot||{};
        const replacements={
          "{{SUBJECT_NAME}}":clientName,
          "{{COMPANY_NAME}}":cleanString(company.name,240),
          "{{COMPANY_INN}}":cleanString(company.inn,12),
          "{{COMPANY_ADDRESS}}":cleanString(company.address,400),
          "{{COMPANY_PRIVACY_URL}}":cleanString(company.privacyPolicyUrl,500),
          "{{LEAD_CITY}}":cleanString(company.lead?.city,100),
          "{{LEAD_OBJECT_TYPE}}":cleanString(company.lead?.objectType,80),
          "{{LEAD_SERVICE}}":cleanString(company.lead?.requestedService,160)
        };
        let textSnapshot=request.textTemplate;
        for(const [key,value] of Object.entries(replacements))textSnapshot=textSnapshot.split(key).join(value);
        if(/\{\{[A-Z_]+\}\}/.test(textSnapshot))return response(503,{error:"CONSENT_TEMPLATE_PLACEHOLDER_UNRESOLVED"},origin);
        const grantedAt=new Date().toISOString();
        const consentId=crypto.randomUUID();
        const revocationToken=crypto.randomBytes(32).toString("base64url");
        const result=await repository.confirmConsentRequest({
          tokenHash:security.hashOpaque(token),revocationTokenHash:security.hashOpaque(revocationToken),consentId,leadId:crypto.randomUUID(),
          textVersion:request.version,templateSha256:request.templateSha256,textSnapshot,textSnapshotCipher:security.encrypt(textSnapshot),
          textSha256:crypto.createHash("sha256").update(textSnapshot,"utf8").digest("hex"),
          grantedAt,clientName,clientPhone,phoneHash:security.contactHash(clientPhone),
          clientNameCipher:security.encrypt(clientName),
          clientPhoneCipher:security.encrypt(clientPhone),
          clientEmailCipher:request.purpose==="client_processing"?security.encrypt(clientEmail):null,
          otpCode,
          city:cleanString(body.city,100),objectType:cleanString(body.objectType,80),
          requestedService:cleanString(body.requestedService,160),
          budgetAmount:0
        });
        if(result.otpInvalid)return response(400,{error:"CLIENT_EMAIL_OTP_INVALID_OR_EXPIRED",message:"Код неверный, истёк или больше не действует. Запросите новый код."},origin);
        if(result.identityVerificationRequired)return response(503,{error:"CLIENT_EMAIL_OTP_NOT_CONFIGURED",message:"Независимая проверка email клиента не настроена."},origin);
        if(result.invalid||result.consumed)return response(409,{error:"CONSENT_REQUEST_ALREADY_USED_OR_INVALID"},origin);
        if(result.expired)return response(410,{error:"CONSENT_REQUEST_EXPIRED"},origin);
        if(result.templateChanged)return response(409,{error:"CONSENT_TEXT_VERSION_MISMATCH"},origin);
        if(result.textIntegrityError)return response(409,{error:"CONSENT_EVIDENCE_INTEGRITY_FAILED"},origin);
        if(result.intakeInvalid)return response(400,{error:"CLIENT_INTAKE_FIELDS_REQUIRED"},origin);
        if(result.subjectMismatch)return response(403,{error:"CLIENT_IDENTITY_MISMATCH"},origin);
        if(result.leadConflict)return response(409,{error:"LEAD_NO_LONGER_ELIGIBLE"},origin);
        if(result.clientConsentMissing)return response(409,{error:"CLIENT_PROCESSING_CONSENT_REQUIRED"},origin);
        if(result.companyInactive)return response(409,{error:"COMPANY_NOT_ACTIVE"},origin);
        if(result.companyProfileChanged)return response(409,{error:"COMPANY_PROFILE_CHANGED"},origin);
        if(result.leadDetailsChanged)return response(409,{error:"LEAD_DETAILS_CHANGED"},origin);
        if(result.companyConsentAlreadyActive)return response(409,{error:"CLIENT_COMPANY_TRANSFER_CONSENT_ALREADY_ACTIVE"},origin);
        if(result.consentRequestSuperseded)return response(409,{error:"CONSENT_REQUEST_SUPERSEDED"},origin);
        if(result.representativeUnverified)return response(409,{error:"COMPANY_REPRESENTATIVE_NOT_VERIFIED"},origin);
        return response(201,{consentId:result.consentId,leadId:result.leadId,purpose:result.purpose,status:result.status,
          revocationToken,
          message:request.purpose==="client_processing"?"Согласие сохранено. Заявка передана на проверку.":"Согласие на передачу этой компании сохранено. Администратор может завершить назначение компании."},origin);
      }

      if (method === "POST" && path === "/consent/record") {
        if (typeof repository.getConsentByRevocationToken !== "function") return response(503,{error:"CONSENT_REGISTRY_NOT_CONFIGURED"},origin);
        const body=readBody(event);
        const token=cleanString(body.revocationToken,80);
        if(!/^[A-Za-z0-9_-]{43}$/.test(token))return response(400,{error:"CONSENT_ACCESS_TOKEN_INVALID"},origin);
        const record=await repository.getConsentByRevocationToken(security.hashOpaque(token));
        if(!record)return response(404,{error:"CONSENT_RECORD_NOT_FOUND"},origin);
        if(record.integrityError)return response(409,{error:"CONSENT_EVIDENCE_INTEGRITY_FAILED",record},origin);
        return response(200,{record},origin);
      }

      if (method === "POST" && path === "/consent/revoke") {
        if (typeof repository.revokeConsent !== "function") return response(503,{error:"CONSENT_REGISTRY_NOT_CONFIGURED"},origin);
        const body=readBody(event);
        const token=cleanString(body.revocationToken,80);
        if(body.confirm!==true || !/^[A-Za-z0-9_-]{43}$/.test(token))
          return response(400,{error:"CONSENT_REVOCATION_CONFIRMATION_REQUIRED"},origin);
        const result=await repository.revokeConsent(security.hashOpaque(token),new Date().toISOString());
        if(result.invalid)return response(404,{error:"CONSENT_REVOCATION_TOKEN_INVALID"},origin);
        if(result.consumed)return response(409,{error:"CONSENT_REVOCATION_TOKEN_ALREADY_USED"},origin);
        if(result.alreadyRevoked)return response(200,{status:"already_revoked",consentId:result.consentId},origin);
        return response(200,{status:"revoked",consentId:result.consentId,purpose:result.purpose},origin);
      }

      const adminConsentRecords=/^\/admin\/leads\/([0-9a-f-]{36})\/consents$/.exec(path);
      if(adminConsentRecords && method==="GET") {
        const principal=await auth?.requireAdmin?.(event);
        if(!principal)return response(401,{error:"ADMIN_AUTH_REQUIRED"},origin);
        if(typeof repository.listLeadConsents!=="function")return response(503,{error:"CONSENT_REGISTRY_NOT_CONFIGURED"},origin);
        const records=await repository.listLeadConsents(adminConsentRecords[1]);
        return response(200,{leadId:adminConsentRecords[1],records},origin);
      }

      if (method === "POST" && path === "/partner-leads") {
        const principal = await auth?.requirePartner?.(event);
        if (!principal?.partnerId || principal.status !== "active")
          return response(401, { error: "PARTNER_AUTH_REQUIRED" }, origin);
        // Legacy direct partner intake remains disabled. Partners must use the client-origin
        // one-time consent link and may never submit client identifiers as an attestation.
        return response(503, {
          error: "CLIENT_CONSENT_FLOW_NOT_CONFIGURED",
          message: "Создание заявки временно недоступно: сначала клиент должен самостоятельно подтвердить согласие по защищённой одноразовой ссылке."
        }, origin);
      }

      // Upload intents require configured private storage. Antivirus may be unavailable,
      // but an unscanned file remains quarantined for explicit administrator review.
      // This endpoint never accepts file bytes or exposes private object keys.
      if (method === "POST" && path === "/documents/upload-intents") {
        const body = readBody(event);
        const category = cleanString(body.category, 48);
        const leadId = cleanString(body.leadId, 36) || null;
        const filename = cleanString(body.filename, 240).split(/[\/]/).pop().slice(0, 180);
        const contentType = cleanString(body.contentType, 80).toLowerCase();
        const contentLength = body.contentLength;
        const title = cleanString(body.title, 180) || null;
        const allowedTypes = new Set(["application/pdf","image/jpeg","image/png","image/webp"]);
        if (!filename || !allowedTypes.has(contentType) || !Number.isSafeInteger(contentLength) ||
            contentLength < 1 || contentLength > 15 * 1024 * 1024) {
          return response(400, { error: "DOCUMENT_UPLOAD_METADATA_INVALID" }, origin);
        }
        if (storage?.enabled !== true || typeof storage.createQuarantineUpload !== "function")
          return response(503, { error: "DOCUMENT_STORAGE_NOT_CONFIGURED" }, origin);
        if (typeof repository.createDocumentUploadIntent !== "function")
          return response(503, { error: "DOCUMENT_REGISTRY_NOT_CONFIGURED" }, origin);

        let actor, actorRole, partnerId = null, companyId = null, audience;
        if (category === "partner_source_material") {
          const principal = await auth?.requirePartner?.(event);
          if (!principal?.partnerId || !principal?.userId || principal.status !== "active")
            return response(401, { error: "PARTNER_AUTH_REQUIRED" }, origin);
          actor = { role: "partner", partnerId: principal.partnerId, userId: principal.userId };
          actorRole = "partner";
          partnerId = principal.partnerId;
          audience = "assigned_parties_and_admin";
        } else {
          const principal = await auth?.requireRole?.(event, ["company"]);
          if (!principal?.companyId || !principal?.userId || principal.status !== "active")
            return response(401, { error: "COMPANY_AUTH_REQUIRED" }, origin);
          if (typeof repository.getCompanyProfile !== "function")
            return response(503, { error: "COMPANY_PROFILE_REPOSITORY_NOT_CONFIGURED" }, origin);
          let profile;
          try { profile = await repository.getCompanyProfile(principal.companyId); }
          catch (error) {
            if (error?.code === "42703") return response(503, { error: "COMPANY_PROFILE_MIGRATION_REQUIRED" }, origin);
            throw error;
          }
          if (!profile) return response(404, { error: "COMPANY_NOT_FOUND" }, origin);
          if (profile.status !== "active") return response(403, { error: "COMPANY_INACTIVE" }, origin);
          companyId = principal.companyId;
          actor = { role: "company", companyId, companyStatus: profile.status,
            representativeVerificationStatus: profile.representativeVerificationStatus || "unverified",
            userId: principal.userId };
          actorRole = "company";
          audience = ["company_registration","representative_authority","platform_company_contract"].includes(category)
            ? "company_and_admin"
            : ["company_estimate","customer_company_contract","partner_company_contract","acceptance_act"].includes(category)
              ? "assigned_parties_and_admin" : "company_and_admin";
        }
        const policyInput = { category, leadId, partnerId, companyId };
        if (!canCreateDocument(actor, policyInput))
          return response(403, { error: "DOCUMENT_UPLOAD_FORBIDDEN" }, origin);

        const documentId = crypto.randomUUID(), versionId = crypto.randomUUID();
        const createdAt = new Date().toISOString();
        const storageIntent = await storage.createQuarantineUpload({
          documentId, versionId, contentType, contentLength, authorized: true
        });
        const uploadExpiresAt = storageIntent?.expiresAt;
        if (typeof uploadExpiresAt !== "string" || !Number.isFinite(Date.parse(uploadExpiresAt)))
          return response(503, { error: "DOCUMENT_UPLOAD_EXPIRY_INVALID" }, origin);
        let result;
        try {
          result = await repository.createDocumentUploadIntent({
            documentId, versionId, leadId, partnerId, companyId, category, audience, title,
            filename, contentType, contentLength, storageKey: storageIntent.objectKey,
            uploadExpiresAt, actorRole, actorUserId: actor.userId, createdAt
          });
        } catch (error) {
          if (error?.code === "42P01" || error?.code === "42703")
            return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
        if (result?.forbidden) return response(403, { error: "DOCUMENT_UPLOAD_FORBIDDEN" }, origin);
        if (result?.notFound) return response(404, { error: "DOCUMENT_LEAD_OR_COMPANY_NOT_FOUND" }, origin);
        if (!result?.created) return response(503, { error: "DOCUMENT_UPLOAD_INTENT_FAILED" }, origin);
        return response(201, {
          documentId, versionId, uploadUrl: storageIntent.uploadUrl,
          expiresAt: storageIntent.expiresAt, requiredHeaders: storageIntent.requiredHeaders,
          uploadStatus: "pending_upload"
        }, origin);
      }

      const completeUploadMatch = path.match(/^\/documents\/([0-9a-f-]{36})\/versions\/([0-9a-f-]{36})\/complete-upload$/i);
      if (method === "POST" && completeUploadMatch) {
        if (storage?.enabled !== true || typeof storage.inspectQuarantineObject !== "function")
          return response(503, { error: "DOCUMENT_STORAGE_NOT_CONFIGURED" }, origin);
        if (typeof repository.getDocumentUploadIntent !== "function" ||
            typeof repository.completeDocumentUpload !== "function")
          return response(503, { error: "DOCUMENT_REGISTRY_NOT_CONFIGURED" }, origin);

        const documentId = completeUploadMatch[1], versionId = completeUploadMatch[2];
        const partnerPrincipal = await auth?.requirePartner?.(event);
        let upload, actorRole, tenantId, userId, companyVerified = false;
        if (partnerPrincipal?.partnerId && partnerPrincipal?.userId && partnerPrincipal.status === "active") {
          actorRole = "partner"; tenantId = partnerPrincipal.partnerId; userId = partnerPrincipal.userId;
        } else {
          const principal = await auth?.requireRole?.(event, ["company"]);
          if (!principal?.companyId || !principal?.userId || principal.status !== "active")
            return response(401, { error: "DOCUMENT_UPLOAD_AUTH_REQUIRED" }, origin);
          let profile;
          try { profile = await repository.getCompanyProfile(principal.companyId); }
          catch (error) {
            if (error?.code === "42703") return response(503, { error: "COMPANY_PROFILE_MIGRATION_REQUIRED" }, origin);
            throw error;
          }
          if (!profile || profile.status !== "active") return response(403, { error: "COMPANY_INACTIVE" }, origin);
          actorRole = "company"; tenantId = principal.companyId; userId = principal.userId;
          companyVerified = profile.representativeVerificationStatus === "verified";
        }

        if(typeof repository.withDocumentPublicationLock!=="function")
          return response(503,{error:"DOCUMENT_VERSION_LOCK_NOT_CONFIGURED"},origin);
        const locked=await repository.withDocumentPublicationLock({documentId,versionId},async()=>{
          try { upload = await repository.getDocumentUploadIntent({ documentId, versionId, actorRole, tenantId, userId }); }
          catch (error) {
            if (error?.code === "42P01" || error?.code === "42703")
              return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
            throw error;
          }
          if (!upload) return response(404, { error: "DOCUMENT_UPLOAD_NOT_FOUND" }, origin);
          if (actorRole === "company" && upload.leadId && !companyVerified) {
            return response(403, { error: "COMPANY_REPRESENTATIVE_NOT_VERIFIED" }, origin);
          }
          let result;
          if (upload.uploadStatus === "pending_upload") {
            let object;
            try {
              object = await storage.inspectQuarantineObject({
                objectKey: upload.objectKey, expectedContentLength: upload.contentLength
              });
            } catch (error) {
              if (error?.code === "STORAGE_OBJECT_LENGTH_MISMATCH")
                return response(409, { error: "DOCUMENT_UPLOAD_LENGTH_MISMATCH" }, origin);
              return response(503, { error: "DOCUMENT_INSPECTION_UNAVAILABLE" }, origin);
            }
            if (object.contentLength !== upload.contentLength)
              return response(409, { error: "DOCUMENT_UPLOAD_LENGTH_MISMATCH" }, origin);
            if (object.contentType && object.contentType !== upload.contentType)
              return response(409, { error: "DOCUMENT_UPLOAD_CONTENT_TYPE_MISMATCH" }, origin);
            let evidence;
            if (scanner?.enabled === true && typeof scanner.scanQuarantineObject === "function") {
              let scan;
              try {
                scan = await scanner.scanQuarantineObject({
                  objectKey: upload.objectKey, expectedContentType: upload.contentType,
                  expectedContentLength: upload.contentLength
                });
              } catch {
                return response(503, { error: "DOCUMENT_INSPECTION_UNAVAILABLE" }, origin);
              }
              if (!scan || !["clean","infected","error"].includes(scan.status) ||
                  !/^[0-9a-f]{64}$/.test(scan.sha256Hex || "") ||
                  (scan.status !== "error" && !["application/pdf","image/jpeg","image/png","image/webp"].includes(scan.detectedContentType)) ||
                  (scan.status === "clean" && scan.detectedContentType !== upload.contentType))
                return response(503, { error: "DOCUMENT_SCAN_EVIDENCE_INVALID" }, origin);
              if (scan.status === "error") return response(503, { error: "DOCUMENT_SCAN_UNAVAILABLE" }, origin);
              evidence = {sha256Hex:scan.sha256Hex,scanStatus:scan.status === "clean" ? "clean" : "rejected",
                detectedContentType:scan.detectedContentType,completedAt:new Date().toISOString()};
            } else {
              if (typeof storage.hashQuarantineObject !== "function")
                return response(503, { error: "DOCUMENT_HASHING_NOT_CONFIGURED" }, origin);
              try {
                const hashed = await storage.hashQuarantineObject({
                  objectKey:upload.objectKey,expectedContentLength:upload.contentLength,authorized:true
                });
                if (!hashed || hashed.contentLength !== upload.contentLength ||
                    hashed.contentType !== upload.contentType || !/^[0-9a-f]{64}$/.test(hashed.sha256Hex || ""))
                  return response(503, { error: "DOCUMENT_HASH_EVIDENCE_INVALID" }, origin);
                evidence = {sha256Hex:hashed.sha256Hex,scanStatus:"not_scanned",
                  detectedContentType:hashed.contentType,completedAt:new Date().toISOString()};
              } catch {
                return response(503, { error: "DOCUMENT_HASHING_UNAVAILABLE" }, origin);
              }
            }
            try {
              result = await repository.completeDocumentUpload({
                documentId, versionId, actorSubject: userId, ...evidence
              });
            } catch (error) {
              if (error?.code === "42P01" || error?.code === "42703")
                return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
              throw error;
            }
            if (result?.notFound) return response(404, { error: "DOCUMENT_UPLOAD_NOT_FOUND" }, origin);
            if (result?.conflict) return response(409, { error: "DOCUMENT_UPLOAD_ALREADY_FINALIZED" }, origin);
            if (!result?.completed) return response(503, { error: "DOCUMENT_UPLOAD_FINALIZATION_FAILED" }, origin);
          } else if (["quarantined","available"].includes(upload.uploadStatus)) {
            result = {completed:true,alreadyCompleted:true,scanStatus:upload.scanStatus};
          } else {
            return response(409, { error: "DOCUMENT_UPLOAD_ALREADY_FINALIZED" }, origin);
          }

          if (result.scanStatus === "rejected")
            return response(422, { error: "DOCUMENT_UPLOAD_REJECTED" }, origin);
          if (result.scanStatus === "not_scanned") {
            return response(202, {
              documentId, versionId, uploadStatus: "quarantined",
              scanStatus: "not_scanned", reviewStatus: "pending_review",
              releaseMode: "manual_review"
            }, origin);
          }
          if (typeof repository.getDocumentPublicationIntent !== "function" ||
              typeof repository.markDocumentVersionAvailable !== "function" ||
              typeof storage.promoteQuarantinedObject !== "function")
            return response(503, { error: "DOCUMENT_AUTO_RELEASE_NOT_CONFIGURED" }, origin);

          let publication;
          try {
            publication = await repository.getDocumentPublicationIntent({documentId,versionId});
          } catch (error) {
            if (error?.code === "42P01" || error?.code === "42703")
              return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
            throw error;
          }
          if (publication?.notFound) return response(404, { error: "DOCUMENT_UPLOAD_NOT_FOUND" }, origin);
          if (publication?.notPublishable)
            return response(422, { error: "DOCUMENT_UPLOAD_REJECTED" }, origin);

          if (!publication.available) {
            try {
              await storage.promoteQuarantinedObject({
                sourceObjectKey:publication.sourceObjectKey,
                destinationObjectKey:publication.destinationObjectKey,
                authorized:true,scanStatus:publication.scanStatus,
                reviewStatus:"approved",expectedContentLength:publication.contentLength,
                expectedSha256Hex:publication.sha256Hex
              });
            } catch {
              return response(503, { error: "DOCUMENT_AUTO_RELEASE_COPY_FAILED" }, origin);
            }
            let marked;
            try {
              marked = await repository.markDocumentVersionAvailable({
                documentId,versionId,publishedStorageKey:publication.destinationObjectKey,
                actorSubject:"system:auto_upload",publishedAt:new Date().toISOString()
              });
            } catch (error) {
              if (error?.code === "42P01" || error?.code === "42703")
                return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
              throw error;
            }
            const discardUnpublishedCopy=async()=>{
              if(typeof repository.enqueueOrphanedPublishedObject!=="function")
                throw new Error("DOCUMENT_ORPHAN_CLEANUP_NOT_CONFIGURED");
              const queued=await repository.enqueueOrphanedPublishedObject({
                documentId,versionId,objectKey:publication.destinationObjectKey,
                actorSubject:"system:auto_upload",createdAt:new Date().toISOString()
              });
              if(queued?.queued===true) return true;
              if(queued?.alreadyCleaned===true) return false;
              throw new Error("DOCUMENT_ORPHAN_CLEANUP_QUEUE_FAILED");
            };
            if (marked?.consentRevoked) {
              let cleanupPending=true;
              try { cleanupPending=await discardUnpublishedCopy(); } catch {
                return response(503,{error:"DOCUMENT_ORPHAN_CLEANUP_FAILED",cleanupPending:true},origin);
              }
              return response(409,{error:"CLIENT_CONSENT_REVOKED",cleanupPending},origin);
            }
            if (marked?.notFound) {
              let cleanupPending=true;
              try { cleanupPending=await discardUnpublishedCopy(); } catch {
                return response(503,{error:"DOCUMENT_ORPHAN_CLEANUP_FAILED",cleanupPending:true},origin);
              }
              return response(404,{error:"DOCUMENT_UPLOAD_NOT_FOUND",cleanupPending},origin);
            }
            if (marked?.notPublishable || marked?.conflict || !marked?.published) {
              let cleanupPending=true;
              try { cleanupPending=await discardUnpublishedCopy(); } catch {
                return response(503,{error:"DOCUMENT_ORPHAN_CLEANUP_FAILED",cleanupPending:true},origin);
              }
              return response(marked?.notPublishable?422:marked?.conflict?409:503,{
                error:marked?.notPublishable?"DOCUMENT_UPLOAD_REJECTED":
                  marked?.conflict?"DOCUMENT_AUTO_RELEASE_STATE_CONFLICT":"DOCUMENT_AUTO_RELEASE_FAILED",
                cleanupPending
              },origin);
            }
          }

          // Defer S3 deletion until the cleanup job has verified bucket versioning is disabled.
          const cleanupPending = true;
          return response(200, {
            documentId,versionId,uploadStatus:"available",scanStatus:result.scanStatus,
            reviewStatus:"approved",releaseMode:"automatic",cleanupPending
          }, origin);
        });
        if(locked?.locked===false) return response(409,{error:"DOCUMENT_UPLOAD_OPERATION_IN_PROGRESS"},origin);
        return locked.result;
      }

      if (method === "GET" && path === "/partner/documents") {
        const principal = await auth?.requirePartner?.(event);
        if (!principal?.partnerId || principal.status !== "active")
          return response(401, { error: "PARTNER_AUTH_REQUIRED" }, origin);
        if (typeof repository.listPartnerDocuments !== "function")
          return response(503, { error: "DOCUMENT_REGISTRY_NOT_CONFIGURED" }, origin);
        const query = event.queryStringParameters || {};
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 25, 1), 100);
        const offset = Math.min(Math.max(Number.parseInt(query.offset, 10) || 0, 0), 1_000_000);
        let result;
        try { result = await repository.listPartnerDocuments(principal.partnerId, { limit, offset }); }
        catch (error) {
          if (error?.code === "42P01" || error?.code === "42703")
            return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
        const documents = result.items
          .filter(document => canReadDocument({ role: "partner", partnerId: principal.partnerId }, document))
          .map(({ partnerId, companyId, ...document }) => document);
        return response(200, { documents, total: result.total, limit, offset }, origin);
      }
      if (method === "GET" && path === "/company/documents") {
        const principal = await auth?.requireRole?.(event, ["company"]);
        if (!principal?.companyId || principal.status !== "active")
          return response(401, { error: "COMPANY_AUTH_REQUIRED" }, origin);
        if (typeof repository.listCompanyDocuments !== "function" || typeof repository.getCompanyProfile !== "function")
          return response(503, { error: "DOCUMENT_REGISTRY_NOT_CONFIGURED" }, origin);
        let profile;
        try { profile = await repository.getCompanyProfile(principal.companyId); }
        catch (error) {
          if (error?.code === "42703") return response(503, { error: "COMPANY_PROFILE_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
        if (!profile) return response(404, { error: "COMPANY_NOT_FOUND" }, origin);
        if (profile.status !== "active") return response(403, { error: "COMPANY_INACTIVE" }, origin);
        const includeLeadDocuments = (profile.representativeVerificationStatus || "unverified") === "verified";
        const query = event.queryStringParameters || {};
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 25, 1), 100);
        const offset = Math.min(Math.max(Number.parseInt(query.offset, 10) || 0, 0), 1_000_000);
        let result;
        try { result = await repository.listCompanyDocuments(principal.companyId, { includeLeadDocuments, limit, offset }); }
        catch (error) {
          if (error?.code === "42P01" || error?.code === "42703")
            return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
        const documents = result.items
          .filter(document => canReadDocument({
            role: "company", companyId: principal.companyId, companyStatus: profile.status,
            representativeVerificationStatus: profile.representativeVerificationStatus || "unverified"
          }, document))
          .map(({ partnerId, companyId, ...document }) => document);
        return response(200, { documents, total: result.total, limit, offset }, origin);
      }

      const documentAdminDownloadMatch = path.match(/^\/admin\/documents\/([0-9a-f-]{36})\/versions\/([0-9a-f-]{36})\/download$/i);
      const documentDownloadMatch = path.match(/^\/documents\/([0-9a-f-]{36})\/versions\/([0-9a-f-]{36})\/download$/i);
      if (method === "GET" && (documentAdminDownloadMatch || documentDownloadMatch)) {
        const match=documentAdminDownloadMatch||documentDownloadMatch;
        const documentId=match[1],versionId=match[2];
        let principal,actor,actorRole,partnerId=null,companyId=null;
        if (documentAdminDownloadMatch) {
          principal=await auth?.requireAdmin?.(event);
          if(!principal?.userId)return response(401,{error:"ADMIN_AUTH_REQUIRED"},origin);
          actor={role:"admin",userId:principal.userId};actorRole="admin";
        } else {
          principal=await auth?.requireRole?.(event,["partner","company"]);
          if(!principal?.userId)return response(401,{error:"AUTH_REQUIRED"},origin);
          actorRole=principal.role;
          if(actorRole==="partner") {
            if(!principal.partnerId||principal.status!=="active")return response(401,{error:"PARTNER_AUTH_REQUIRED"},origin);
            partnerId=principal.partnerId;actor={role:"partner",partnerId};
          } else if(actorRole==="company") {
            if(!principal.companyId||principal.status!=="active")return response(401,{error:"COMPANY_AUTH_REQUIRED"},origin);
            companyId=principal.companyId;
            if(typeof repository.getCompanyProfile!=="function")return response(503,{error:"COMPANY_PROFILE_NOT_CONFIGURED"},origin);
            const profile=await repository.getCompanyProfile(companyId);
            if(!profile)return response(404,{error:"COMPANY_NOT_FOUND"},origin);
            if(profile.status!=="active")return response(403,{error:"COMPANY_INACTIVE"},origin);
            actor={role:"company",companyId,companyStatus:profile.status,
              representativeVerificationStatus:profile.representativeVerificationStatus||"unverified"};
          } else return response(403,{error:"DOCUMENT_ACCESS_FORBIDDEN"},origin);
        }
        if(storage?.enabled!==true||typeof storage.createPrivateDownloadUrl!=="function")
          return response(503,{error:"DOCUMENT_STORAGE_NOT_CONFIGURED"},origin);
        if(typeof repository.getDocumentDownloadIntent!=="function"||
           typeof repository.recordDocumentAccessGrant!=="function")
          return response(503,{error:"DOCUMENT_ACCESS_NOT_CONFIGURED"},origin);
        let intent;
        try {
          intent=await repository.getDocumentDownloadIntent({documentId,versionId,actorRole,partnerId,companyId});
        } catch(error) {
          if(error?.code==="42P01"||error?.code==="42703")
            return response(503,{error:"DOCUMENT_REGISTRY_MIGRATION_REQUIRED"},origin);
          throw error;
        }
        if(intent?.notFound)return response(404,{error:"DOCUMENT_VERSION_NOT_FOUND"},origin);
        if(intent?.notAvailable)return response(409,{error:"DOCUMENT_NOT_AVAILABLE"},origin);
        if(!intent?.document||!canReadDocument(actor,intent.document))
          return response(404,{error:"DOCUMENT_VERSION_NOT_FOUND"},origin);
        let signed;
        try {
          signed=await storage.createPrivateDownloadUrl({objectKey:intent.objectKey,authorized:true,
            scanStatus:intent.document.currentVersion.scanStatus,
            reviewStatus:intent.document.currentVersion.reviewStatus,expiresInSeconds:60});
        } catch {
          return response(503,{error:"DOCUMENT_DOWNLOAD_URL_FAILED"},origin);
        }
        if(typeof signed?.downloadUrl!=="string"||!signed.downloadUrl.startsWith("https://"))
          return response(503,{error:"DOCUMENT_DOWNLOAD_URL_FAILED"},origin);
        try {
          const grant=await repository.recordDocumentAccessGrant({documentId,versionId,
            actorSubject:principal.userId,actorRole,partnerId,companyId,grantedAt:new Date().toISOString()});
          if(!grant?.granted)return response(404,{error:"DOCUMENT_VERSION_NOT_FOUND"},origin);
        } catch(error) {
          if(error?.code==="42P01"||error?.code==="42703")
            return response(503,{error:"DOCUMENT_REGISTRY_MIGRATION_REQUIRED"},origin);
          throw error;
        }
        return response(200,{downloadUrl:signed.downloadUrl,expiresAt:signed.expiresAt,
          filename:intent.filename,contentType:intent.contentType},origin);
      }

      const documentPublishMatch = path.match(/^\/admin\/documents\/([0-9a-f-]{36})\/versions\/([0-9a-f-]{36})\/publish$/i);
      if (method === "POST" && documentPublishMatch) {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal?.userId) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (storage?.enabled !== true || typeof storage.promoteQuarantinedObject !== "function")
          return response(503, { error: "DOCUMENT_STORAGE_NOT_CONFIGURED" }, origin);
        if (typeof repository.withDocumentPublicationLock !== "function" ||
            typeof repository.getDocumentPublicationIntent !== "function" ||
            typeof repository.markDocumentVersionAvailable !== "function")
          return response(503, { error: "DOCUMENT_PUBLICATION_NOT_CONFIGURED" }, origin);
        const documentId=documentPublishMatch[1], versionId=documentPublishMatch[2];
        const lockResult=await repository.withDocumentPublicationLock({documentId,versionId}, async () => {
          let publication;
          try { publication=await repository.getDocumentPublicationIntent({documentId,versionId}); }
          catch(error) {
            if(error?.code==="42P01" || error?.code==="42703")
              return response(503,{error:"DOCUMENT_REGISTRY_MIGRATION_REQUIRED"},origin);
            throw error;
          }
          if(publication?.notFound)return response(404,{error:"DOCUMENT_VERSION_NOT_FOUND"},origin);
          if(publication?.notPublishable)return response(409,{error:"DOCUMENT_VERSION_NOT_APPROVED_FOR_PUBLICATION"},origin);
          const sourceObjectKey=publication.sourceObjectKey;
          const destinationObjectKey=publication.destinationObjectKey;
          if(!publication.available) {
            try {
              await storage.promoteQuarantinedObject({
                sourceObjectKey,destinationObjectKey,authorized:true,
                scanStatus:publication.scanStatus,reviewStatus:"approved",expectedContentLength:publication.contentLength,
                expectedSha256Hex:publication.sha256Hex
              });
            } catch {
              return response(503,{error:"DOCUMENT_PRIVATE_COPY_FAILED"},origin);
            }
            let marked;
            try {
              marked=await repository.markDocumentVersionAvailable({
                documentId,versionId,publishedStorageKey:destinationObjectKey,
                actorSubject:principal.userId,publishedAt:new Date().toISOString()
              });
            } catch(error) {
              if(error?.code==="42P01" || error?.code==="42703")
                return response(503,{error:"DOCUMENT_REGISTRY_MIGRATION_REQUIRED"},origin);
              throw error;
            }
            const discardUnpublishedCopy=async()=>{
              if(typeof repository.enqueueOrphanedPublishedObject!=="function")
                throw new Error("DOCUMENT_ORPHAN_CLEANUP_NOT_CONFIGURED");
              const queued=await repository.enqueueOrphanedPublishedObject({
                documentId,versionId,objectKey:destinationObjectKey,
                actorSubject:principal.userId,createdAt:new Date().toISOString()
              });
              if(queued?.queued===true) return true;
              if(queued?.alreadyCleaned===true) return false;
              throw new Error("DOCUMENT_ORPHAN_CLEANUP_QUEUE_FAILED");
            };
            if(marked?.consentRevoked) {
              let cleanupPending=true;
              try { cleanupPending=await discardUnpublishedCopy(); }
              catch { return response(503,{error:"DOCUMENT_ORPHAN_CLEANUP_FAILED",cleanupPending:true},origin); }
              return response(409,{error:"CLIENT_CONSENT_REVOKED",cleanupPending},origin);
            }
            if(marked?.notFound) {
              let cleanupPending=true;
              try { cleanupPending=await discardUnpublishedCopy(); }
              catch { return response(503,{error:"DOCUMENT_ORPHAN_CLEANUP_FAILED",cleanupPending:true},origin); }
              return response(404,{error:"DOCUMENT_VERSION_NOT_FOUND",cleanupPending},origin);
            }
            if(marked?.notPublishable || marked?.conflict || !marked?.published) {
              let cleanupPending=true;
              try { cleanupPending=await discardUnpublishedCopy(); }
              catch { return response(503,{error:"DOCUMENT_ORPHAN_CLEANUP_FAILED",cleanupPending:true},origin); }
              return response(marked?.notPublishable?422:marked?.conflict?409:503,{
                error:marked?.notPublishable?"DOCUMENT_VERSION_NOT_APPROVED_FOR_PUBLICATION":
                  marked?.conflict?"DOCUMENT_PUBLICATION_STATE_CONFLICT":"DOCUMENT_PUBLICATION_FAILED",
                cleanupPending
              },origin);
            }
          }
          // Defer S3 deletion until the cleanup job has verified bucket versioning is disabled.
          const cleanupPending=true;
          return response(200,{
            documentId,versionId,uploadStatus:"available",
            cleanupPending
          },origin);
        });
        if(lockResult?.locked===false)
          return response(409,{error:"DOCUMENT_PUBLICATION_IN_PROGRESS"},origin);
        return lockResult?.result;
      }

      const documentReviewMatch = path.match(/^\/admin\/documents\/([0-9a-f-]{36})\/versions\/([0-9a-f-]{36})\/review$/i);
      if (method === "POST" && documentReviewMatch) {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal?.userId) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.reviewDocumentVersion !== "function")
          return response(503, { error: "DOCUMENT_REVIEW_NOT_CONFIGURED" }, origin);
        let body;
        try { body = readBody(event); }
        catch (error) {
          return response(error.message === "BODY_TOO_LARGE" ? 413 : 400,
            { error: error.message === "BODY_TOO_LARGE" ? "BODY_TOO_LARGE" : "INVALID_REQUEST_BODY" }, origin);
        }
        const decision = cleanString(body.decision, 16);
        const note = typeof body.note === "string" ? body.note.trim() : "";
        if (!["approved", "rejected"].includes(decision) || note.length < 3 || note.length > 2000)
          return response(400, { error: "INVALID_DOCUMENT_REVIEW_DECISION" }, origin);
        let result;
        try {
          result = await repository.reviewDocumentVersion({
            documentId: documentReviewMatch[1], versionId: documentReviewMatch[2],
            decision, note, actorSubject: principal.userId, reviewedAt: new Date().toISOString()
          });
        } catch (error) {
          if (error?.code === "42P01" || error?.code === "42703")
            return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
        if (result?.notFound) return response(404, { error: "DOCUMENT_VERSION_NOT_FOUND" }, origin);
        if (result?.notReviewable)
          return response(409, { error: "DOCUMENT_VERSION_NOT_READY_FOR_REVIEW" }, origin);
        if (result?.conflict) return response(409, { error: "DOCUMENT_VERSION_ALREADY_REVIEWED" }, origin);
        if (!result?.reviewed) return response(503, { error: "DOCUMENT_REVIEW_FAILED" }, origin);
        return response(200, {
          documentId: documentReviewMatch[1], versionId: documentReviewMatch[2],
          reviewStatus: result.decision, reviewedAt: result.reviewedAt
        }, origin);
      }

      const documentAccessMatch = path.match(/^\/admin\/documents\/([0-9a-f-]{36})\/access$/i);
      if (method === "PATCH" && documentAccessMatch) {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal?.userId) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.setDocumentAccessBlocked !== "function")
          return response(503, { error: "DOCUMENT_ACCESS_BLOCK_NOT_CONFIGURED" }, origin);
        let body;
        try { body = readBody(event); }
        catch (error) {
          return response(error.message === "BODY_TOO_LARGE" ? 413 : 400,
            { error: error.message === "BODY_TOO_LARGE" ? "BODY_TOO_LARGE" : "INVALID_REQUEST_BODY" }, origin);
        }
        if (typeof body.blocked !== "boolean" ||
            (typeof body.note !== "undefined" && (typeof body.note !== "string" || body.note.trim().length > 2000)))
          return response(400, { error: "INVALID_DOCUMENT_ACCESS_STATE" }, origin);
        try {
          const result = await repository.setDocumentAccessBlocked({
            documentId:documentAccessMatch[1],blocked:body.blocked,
            actorSubject:principal.userId,note:body.note||"",changedAt:new Date().toISOString()
          });
          if (result?.notFound) return response(404, { error: "DOCUMENT_NOT_FOUND" }, origin);
          return response(200, {documentId:documentAccessMatch[1],blocked:result.blocked,changed:result.changed}, origin);
        } catch (error) {
          if (error?.code === "42P01" || error?.code === "42703")
            return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
      }

      if (method === "GET" && path === "/admin/documents") {
        const principal = await auth?.requireAdmin?.(event);
        if (!principal) return response(401, { error: "ADMIN_AUTH_REQUIRED" }, origin);
        if (typeof repository.listAdminDocuments !== "function")
          return response(503, { error: "DOCUMENT_REGISTRY_NOT_CONFIGURED" }, origin);
        const query = event.queryStringParameters || {};
        const reviewStatus = cleanString(query.reviewStatus, 24);
        if (reviewStatus && !["pending_review", "approved", "rejected"].includes(reviewStatus))
          return response(400, { error: "INVALID_DOCUMENT_REVIEW_FILTER" }, origin);
        const limit = Math.min(Math.max(Number.parseInt(query.limit, 10) || 25, 1), 100);
        const offset = Math.min(Math.max(Number.parseInt(query.offset, 10) || 0, 0), 1_000_000);
        let result;
        try { result = await repository.listAdminDocuments({ reviewStatus: reviewStatus || null, limit, offset }); }
        catch (error) {
          if (error?.code === "42P01" || error?.code === "42703")
            return response(503, { error: "DOCUMENT_REGISTRY_MIGRATION_REQUIRED" }, origin);
          throw error;
        }
        const documents = result.items
          .filter(document => canReadDocument({ role: "admin", userId: principal.userId }, document));
        return response(200, { documents, total: result.total, limit, offset }, origin);
      }

      if (path === "/notifications" && method === "GET") {
        const principal = await auth?.requireRole?.(event, ["admin","partner","company"]);
        if (!principal?.userId) return response(401, { error: "AUTH_REQUIRED" }, origin);
        if (typeof repository.listNotifications !== "function") return response(503, { error: "NOTIFICATIONS_NOT_CONFIGURED" }, origin);
        if (principal.role === "partner" && principal.partnerId &&
            typeof repository.reconcilePartnerCommissionNotifications === "function") {
          await repository.reconcilePartnerCommissionNotifications(principal.partnerId);
        }
        const query = event.queryStringParameters || {};
        const limit = Math.min(Math.max(Number.parseInt(query.limit,10) || 25,1),100);
        const offset = Math.min(Math.max(Number.parseInt(query.offset,10) || 0,0),1_000_000);
        const result = await repository.listNotifications(principal.userId,{limit,offset});
        return response(200,{notifications:result.items,total:result.total,unreadCount:result.unreadCount,limit,offset},origin);
      }
      if (path === "/notifications" && method === "DELETE") {
        const principal = await auth?.requireRole?.(event, ["admin","partner","company"]);
        if (!principal?.userId) return response(401, { error: "AUTH_REQUIRED" }, origin);
        if (typeof repository.deleteAllNotifications !== "function") return response(503, { error: "NOTIFICATIONS_NOT_CONFIGURED" }, origin);
        const result = await repository.deleteAllNotifications(principal.userId);
        return response(200, result, origin);
      }
      if (path === "/notifications/read-all" && method === "POST") {
        const principal = await auth?.requireRole?.(event, ["admin","partner","company"]);
        if (!principal?.userId) return response(401, { error: "AUTH_REQUIRED" }, origin);
        if (typeof repository.markAllNotificationsRead !== "function") return response(503, { error: "NOTIFICATIONS_NOT_CONFIGURED" }, origin);
        const result = await repository.markAllNotificationsRead(principal.userId,new Date().toISOString());
        return response(200,result,origin);
      }
      const notificationRead = /^\/notifications\/([0-9a-f-]{36})\/read$/.exec(path);
      if (notificationRead && method === "PATCH") {
        const principal = await auth?.requireRole?.(event, ["admin","partner","company"]);
        if (!principal?.userId) return response(401, { error: "AUTH_REQUIRED" }, origin);
        if (typeof repository.markNotificationRead !== "function") return response(503, { error: "NOTIFICATIONS_NOT_CONFIGURED" }, origin);
        const result = await repository.markNotificationRead(principal.userId,notificationRead[1],new Date().toISOString());
        if (!result) return response(404,{error:"NOTIFICATION_NOT_FOUND"},origin);
        return response(200,{notification:result},origin);
      }
      return response(404, { error: "NOT_FOUND" }, origin);
    } catch (error) {
      if (error?.message === "BODY_TOO_LARGE") return response(413, { error: "BODY_TOO_LARGE" }, origin);
      if (error?.message === "INVALID_JSON") return response(400, { error: "INVALID_JSON" }, origin);
      // Log diagnostic metadata only; never log request bodies, SQL parameters, or contact fields.
      const errorMessage = cleanString(String(error?.message || "Unknown internal error"), 500)
        .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[redacted-email]")
        .replace(/\+?\d[\d\s().-]{7,}\d/g, "[redacted-phone]");
      console.error(JSON.stringify({
        requestId: requestId(event),
        route: cleanString(event?.rawPath || event?.path || event?.requestContext?.http?.path || "unknown", 160),
        errorClass: cleanString(String(error?.name || "Error"), 80),
        errorCode: cleanString(String(error?.code || ""), 40) || null,
        errorMessage
      }));
      return response(500, { error: "INTERNAL_ERROR" }, origin);
    }
  };
}