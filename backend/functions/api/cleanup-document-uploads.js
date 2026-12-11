import { pathToFileURL } from "node:url";
import { Pool } from "pg";
import { createSecurity } from "./security.js";
import { createPostgresRepository } from "./postgres-repository.js";
import { createYandexS3DocumentStorageAdapter } from "./yandex-s3-storage.js";
import { cleanupExpiredDocumentUploads, cleanupPublishedDocumentQuarantine } from "./document-upload-cleanup.js";

export function parseCleanupInteger(value, fallback, minimum, maximum, errorCode) {
  if (value === undefined || value === null || value === "") return fallback;
  if (typeof value !== "string" || !/^\d+$/.test(value)) throw new Error(errorCode);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) throw new Error(errorCode);
  return parsed;
}

export async function runDocumentUploadCleanup({env=process.env,logger=console}={}) {
  const required=["DATABASE_URL","PII_ENCRYPTION_KEY","PII_LOOKUP_HMAC_KEY"];
  if(required.some(key=>!env[key])) throw new Error("DOCUMENT_CLEANUP_ENVIRONMENT_INCOMPLETE");
  const limit=parseCleanupInteger(env.DOCUMENT_CLEANUP_BATCH_SIZE,100,1,500,"DOCUMENT_CLEANUP_BATCH_SIZE_INVALID");
  const graceMinutes=parseCleanupInteger(env.DOCUMENT_CLEANUP_GRACE_MINUTES,15,1,1440,"DOCUMENT_CLEANUP_GRACE_INVALID");
  const pool=new Pool({
    connectionString:env.DATABASE_URL,
    ...(env.PGSSL_CA?{ssl:{ca:env.PGSSL_CA,rejectUnauthorized:true}}:{}),
    max:2,connectionTimeoutMillis:5000,idleTimeoutMillis:10000
  });
  try {
    const security=createSecurity({encryptionKey:env.PII_ENCRYPTION_KEY,hmacKey:env.PII_LOOKUP_HMAC_KEY});
    const repository=createPostgresRepository({pool,security});
    const storage=createYandexS3DocumentStorageAdapter({env});
    if(storage.enabled!==true) throw new Error("DOCUMENT_CLEANUP_STORAGE_NOT_CONFIGURED");
    const expiredUploads=await cleanupExpiredDocumentUploads({repository,storage,limit,graceMinutes});
    const publishedQuarantine=await cleanupPublishedDocumentQuarantine({repository,storage,limit});
    const result={expiredUploads,publishedQuarantine};
    logger.info(JSON.stringify(result));
    if(expiredUploads.failed>0||publishedQuarantine.failed>0) return {exitCode:1,result};
    return {exitCode:0,result};
  } finally {
    await pool.end();
  }
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  try {
    const outcome=await runDocumentUploadCleanup();
    if(outcome.exitCode!==0) process.exitCode=outcome.exitCode;
  } catch(error) {
    const code=typeof error?.code==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.code)?error.code:
      typeof error?.message==="string"&&/^[A-Z0-9_]{1,80}$/.test(error.message)?error.message:"DOCUMENT_CLEANUP_FAILED";
    console.error(JSON.stringify({error:code}));
    process.exitCode=1;
  }
}
