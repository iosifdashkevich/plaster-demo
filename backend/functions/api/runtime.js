import crypto from "node:crypto";
import { Pool } from "pg";
import { createHandler } from "./handler.js";
import { createSecurity } from "./security.js";
import { createPostgresRepository } from "./postgres-repository.js";
import { createPostgresAuthStores } from "./postgres-auth-store.js";
import { createAuthService } from "./auth.js";
import { createNotiSendMailer } from "./notisend.js";
import { createEmailAuthService } from "./email-auth.js";
import { createClientConsentOtpService } from "./client-consent-otp.js";
import { createYandexS3DocumentStorageAdapter } from "./yandex-s3-storage.js";
import { createSelectelS3DocumentStorageAdapter } from "./selectel-s3-storage.js";
import { createDisabledDocumentScanner, createDocumentScannerAdapter } from "./document-scanner.js";
import { createClamAvScanObject } from "./clamav-scanner.js";

/**
 * PostgreSQL-backed fixed-window rate limiter.
 * Buckets contain only keyed hashes, never raw IP addresses or personal data.
 * The table is shared across function instances; no in-memory fallback.
 */
export function createPostgresRateLimiter({ pool, security, clock = () => new Date() }) {
  if (!pool?.query || typeof security?.hashOpaque !== "function") throw new Error("RATE_LIMITER_DEPENDENCIES_REQUIRED");
  // Each API instance performs retention cleanup at most once per ten-minute
  // boundary. Set the marker before awaiting so concurrent requests do not all
  // issue the same DELETE; roll it back on failure so a later request can retry.
  let lastCleanupBoundary = null;
  return {
    async allow(ip, path) {
      const now = clock();
      const bucketStart = new Date(Math.floor(now.getTime() / 60_000) * 60_000);
      const cleanupBoundary = Math.floor(now.getTime() / 600_000) * 600_000;
      const key = security.hashOpaque(String(ip) + "|" + String(path));
      const limit = /otp/i.test(path) ? 5 : /login|activation|bootstrap|password|verification|email[/](change|verify)/i.test(path) ? 10 : 60;
      if (bucketStart.getUTCMinutes() % 10 === 0 && lastCleanupBoundary !== cleanupBoundary) {
        const previousBoundary = lastCleanupBoundary;
        lastCleanupBoundary = cleanupBoundary;
        try {
          await pool.query(
            "delete from api_rate_limits where bucket_start < $1::timestamptz - interval '24 hours'",
            [new Date(cleanupBoundary).toISOString()]
          );
        } catch (error) {
          if (lastCleanupBoundary === cleanupBoundary) lastCleanupBoundary = previousBoundary;
          throw error;
        }
      }
      const result = await pool.query(
        `insert into api_rate_limits(bucket_key,bucket_start,hits)
         values ($1,$2,1)
         on conflict(bucket_key,bucket_start) do update
         set hits=api_rate_limits.hits+1
         where api_rate_limits.hits < $3
         returning hits`,
        [key, bucketStart.toISOString(), limit]
      );
      return result.rowCount === 1;
    }
  };
}

export function createRuntime({ pool, env = process.env } = {}) {
  if (!pool?.query || !pool?.connect) throw new Error("POSTGRES_POOL_REQUIRED");
  const security = createSecurity({
    encryptionKey: env.PII_ENCRYPTION_KEY,
    hmacKey: env.PII_LOOKUP_HMAC_KEY
  });
  const repository = createPostgresRepository({ pool, security });
  const stores = createPostgresAuthStores({ pool, security });
  const auth = createAuthService({ ...stores, security });
  const limiter = createPostgresRateLimiter({ pool, security });
  const mailer = env.NOTISEND_API_TOKEN && env.NOTISEND_FROM_EMAIL && env.NOTISEND_PAYMENT_MODE
    ? createNotiSendMailer({
        apiToken: env.NOTISEND_API_TOKEN,
        fromEmail: env.NOTISEND_FROM_EMAIL,
        fromName: env.NOTISEND_FROM_NAME || "OBEKTIKA",
        payment: env.NOTISEND_PAYMENT_MODE
      })
    : null;
  const emailAuth = createEmailAuthService({
    repository, security, mailer, publicUrl: env.APP_PUBLIC_URL || "https://obektika.ru"
  });
  const clientConsentOtp = createClientConsentOtpService({ repository, security, mailer });
  const storageProvider = String(env.DOCUMENT_STORAGE_PROVIDER || "").trim().toLowerCase();
  let storage;
  if (!storageProvider || storageProvider === "selectel_s3") {
    // Selectel is the primary provider; an empty setting returns a disabled adapter.
    storage = createSelectelS3DocumentStorageAdapter({ env });
  } else if (storageProvider === "yandex_s3") {
    // Legacy Yandex storage is available only when explicitly selected.
    storage = createYandexS3DocumentStorageAdapter({ env });
  } else {
    throw new Error("DOCUMENT_STORAGE_PROVIDER_UNSUPPORTED");
  }
  const scannerProvider = String(env.DOCUMENT_SCANNER_PROVIDER || "").trim().toLowerCase();
  let scanner = createDisabledDocumentScanner();
  if (scannerProvider && scannerProvider !== "clamav") throw new Error("DOCUMENT_SCANNER_PROVIDER_UNSUPPORTED");
  if (scannerProvider === "clamav") {
    if (!storage.enabled || typeof storage.readQuarantineObject !== "function") {
      throw new Error("DOCUMENT_SCANNER_STORAGE_STREAM_UNAVAILABLE");
    }
    const scanObject = createClamAvScanObject({
      host: env.CLAMAV_HOST,
      port: env.CLAMAV_PORT ? Number(env.CLAMAV_PORT) : 3310,
      timeoutMs: env.CLAMAV_TIMEOUT_MS ? Number(env.CLAMAV_TIMEOUT_MS) : 30000,
      readObject: ({ objectKey }) => storage.readQuarantineObject({ objectKey, authorized: true })
    });
    scanner = createDocumentScannerAdapter({ scanObject, enabled: true });
  }
  return createHandler({
    repository, auth, limiter, security, emailAuth, clientConsentOtp, storage, scanner,
    bootstrapSecret: env.ADMIN_BOOTSTRAP_TOKEN || "",
    personalDataIntakeEnabled: String(env.PERSONAL_DATA_INTAKE_ENABLED || "").trim().toLowerCase() === "true"
  });
}

export function createPostgresPoolOptions(env = process.env) {
  return {
    connectionString: env.DATABASE_URL,
    // EthioDeploy's injected internal DATABASE_URL uses its private network and
    // needs no SSL override. External URLs can carry sslmode=require; when a
    // trusted CA is supplied, verify the server certificate explicitly.
    ...(env.PGSSL_CA ? { ssl: { ca: env.PGSSL_CA, rejectUnauthorized: true } } : {}),
    max: 5,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 30000
  };
}

function createConfiguredHandler() {
  const env = process.env;
  const required = ["DATABASE_URL", "PII_ENCRYPTION_KEY", "PII_LOOKUP_HMAC_KEY"];
  if (required.some(key => !env[key])) {
    return createHandler(); // fail-closed /health and API response; no storage fallback
  }
  const pool = new Pool(createPostgresPoolOptions(env));
  return createRuntime({ pool, env });
}

export const handler = createConfiguredHandler();
