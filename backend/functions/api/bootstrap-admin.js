import { Pool } from "pg";
import { createSecurity, hashPassword } from "./security.js";
import { createPostgresRepository } from "./postgres-repository.js";
import { createNotiSendMailer } from "./notisend.js";
import { createEmailAuthService } from "./email-auth.js";

const ADMIN_LOCK_ID = 741923601;

export function createBootstrapEmailConfiguration(env = {}) {
  const mailer = createNotiSendMailer({
    apiToken: env.NOTISEND_API_TOKEN,
    fromEmail: env.NOTISEND_FROM_EMAIL,
    fromName: env.NOTISEND_FROM_NAME || "OBEKTIKA",
    payment: env.NOTISEND_PAYMENT_MODE
  });
  let publicUrl;
  try {
    const parsed = new URL(String(env.APP_PUBLIC_URL || "").trim());
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) throw new Error();
    publicUrl = parsed.toString().replace(/\/$/, "");
  } catch {
    throw new Error("BOOTSTRAP_PUBLIC_URL_INVALID");
  }
  return { mailer, publicUrl };
}

export async function bootstrapAdmin({ pool, security, email, phone, password }) {
  const normalizedEmail = String(email ?? "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) throw new Error("VALID_ADMIN_EMAIL_REQUIRED");
  const phoneDigits = String(phone ?? "").replace(/\D/g, "");
  const normalizedPhone = phoneDigits.length === 11 && phoneDigits[0] === "8" ? "+7" + phoneDigits.slice(1)
    : phoneDigits.length === 11 && phoneDigits[0] === "7" ? "+" + phoneDigits : "+" + phoneDigits;
  if (!/^\+[1-9]\d{7,14}$/.test(normalizedPhone)) throw new Error("VALID_ADMIN_PHONE_REQUIRED");
  const passwordHash = await hashPassword(password);
  const client = await pool.connect();
  try {
    await client.query("begin");
    await client.query("select pg_advisory_xact_lock($1)", [ADMIN_LOCK_ID]);
    const existing = await client.query("select 1 from users where role='admin' limit 1");
    if (existing.rowCount) {
      await client.query("rollback");
      return { created: false, reason: "ADMIN_ALREADY_EXISTS" };
    }
    const emailHash = security.contactHash(normalizedEmail);
    await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [emailHash]);
    const emailConflict = await client.query(
      "select user_id from users where login_hash=$1 or email_hash=$1 or pending_email_hash=$1 limit 1",
      [emailHash]
    );
    if (emailConflict.rowCount) throw new Error("ADMIN_EMAIL_ALREADY_IN_USE");
    const applicationConflict = await client.query(
      "select application_id from partner_applications where email_hash=$1 and status in ('pending_review','approved') limit 1",
      [emailHash]
    );
    if (applicationConflict.rowCount) throw new Error("ADMIN_EMAIL_RESERVED_BY_PARTNER_APPLICATION");
    const emailCipher = security.encrypt(normalizedEmail);
    const inserted = await client.query(
      `insert into users(login_hash,login_cipher,email_hash,email_cipher,phone_cipher,password_hash,role,partner_id,active,token_version)
       values ($1,$2,$1,$2,$3,$4,'admin',null,true,0) returning user_id`,
      [emailHash, emailCipher, security.encrypt(normalizedPhone), passwordHash]
    );
    await client.query(
      `insert into audit_log(actor_subject,action,entity_type,entity_id,details)
       values ('bootstrap-cli','admin_bootstrapped','user',$1,'{"method":"one-time-cli"}'::jsonb)`,
      [inserted.rows[0].user_id]
    );
    await client.query("commit");
    return { created: true, userId: inserted.rows[0].user_id };
  } catch (error) {
    try { await client.query("rollback"); } catch {}
    throw error;
  } finally {
    client.release();
  }
}

async function main() {
  const env = process.env;
  const required = ["DATABASE_URL", "PII_ENCRYPTION_KEY", "PII_LOOKUP_HMAC_KEY", "BOOTSTRAP_ADMIN_EMAIL", "BOOTSTRAP_ADMIN_PHONE", "BOOTSTRAP_ADMIN_PASSWORD", "NOTISEND_API_TOKEN", "NOTISEND_FROM_EMAIL", "NOTISEND_PAYMENT_MODE", "APP_PUBLIC_URL"];
  if (required.some(key => !env[key])) {
    throw new Error("Set DATABASE_URL, PII_ENCRYPTION_KEY, PII_LOOKUP_HMAC_KEY, BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_PHONE, BOOTSTRAP_ADMIN_PASSWORD, NOTISEND_API_TOKEN, NOTISEND_FROM_EMAIL, NOTISEND_PAYMENT_MODE and APP_PUBLIC_URL");
  }
  const pool = new Pool({
    connectionString: env.DATABASE_URL,
    ...(env.PGSSL_CA ? { ssl: { ca: env.PGSSL_CA, rejectUnauthorized: true } } : {}),
    max: 1,
    connectionTimeoutMillis: 5000
  });
  try {
    const security = createSecurity({ encryptionKey: env.PII_ENCRYPTION_KEY, hmacKey: env.PII_LOOKUP_HMAC_KEY });
    // Validate provider credentials, billing mode and public HTTPS URL before
    // committing the first admin account; never leave an unverified orphan admin
    // because of a local mail configuration error.
    const { mailer, publicUrl } = createBootstrapEmailConfiguration(env);
    const repository = createPostgresRepository({ pool, security });
    const emailAuth = createEmailAuthService({ repository, security, mailer, publicUrl });
    if (!emailAuth.ready) throw new Error("BOOTSTRAP_EMAIL_DELIVERY_NOT_CONFIGURED");
    const result = await bootstrapAdmin({ pool, security, email: env.BOOTSTRAP_ADMIN_EMAIL, phone: env.BOOTSTRAP_ADMIN_PHONE, password: env.BOOTSTRAP_ADMIN_PASSWORD });
    if (result.created) {
      try {
        await emailAuth.sendVerification({ userId: result.userId, email: env.BOOTSTRAP_ADMIN_EMAIL });
        process.stdout.write("Initial admin created and verification email sent. Remove bootstrap credentials from the environment.\\n");
      } catch {
        process.stdout.write("Initial admin created, but verification email delivery failed. Retry at /account.html?action=resend. Remove bootstrap credentials from the environment.\\n");
      }
    } else process.stdout.write("An admin already exists; no account was changed.\\n");
  } finally {
    await pool.end();
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(error => {
    process.stderr.write(`Bootstrap failed: ${error.message}\n`);
    process.exitCode = 1;
  });
}
