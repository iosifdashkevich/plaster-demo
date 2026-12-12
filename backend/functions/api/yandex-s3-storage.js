import {
  S3Client,
  PutObjectCommand,
  HeadObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
  CopyObjectCommand
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import {
  createDisabledDocumentStorageAdapter,
  createS3CompatibleDocumentStorageAdapter
} from "./storage-adapter.js";

const YANDEX_ENDPOINT = "https://storage.yandexcloud.net";
const YANDEX_REGION = "ru-central1";
const BUCKET_PATTERN = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

function configurationError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

/**
 * Builds the provider-specific S3 client while keeping document lifecycle,
 * authorization and quarantine rules in the provider-neutral adapter.
 *
 * Required secrets are read only from the backend environment. No credentials
 * are accepted from request data or returned to the caller.
 */
export function createYandexS3DocumentStorageAdapter({ env = process.env, sdk } = {}) {
  const provider = String(env.DOCUMENT_STORAGE_PROVIDER || "").trim().toLowerCase();
  if (!provider) return createDisabledDocumentStorageAdapter();
  if (provider !== "yandex_s3") throw configurationError("DOCUMENT_STORAGE_PROVIDER_UNSUPPORTED");

  const bucket = String(env.DOCUMENT_STORAGE_BUCKET || "").trim();
  const accessKeyId = String(env.DOCUMENT_STORAGE_ACCESS_KEY_ID || "").trim();
  const secretAccessKey = String(env.DOCUMENT_STORAGE_SECRET_ACCESS_KEY || "");
  const endpoint = String(env.DOCUMENT_STORAGE_ENDPOINT || YANDEX_ENDPOINT).trim();
  const region = String(env.DOCUMENT_STORAGE_REGION || YANDEX_REGION).trim();

  if (!bucket || !BUCKET_PATTERN.test(bucket) || !accessKeyId || !secretAccessKey) {
    throw configurationError("DOCUMENT_STORAGE_CONFIGURATION_INCOMPLETE");
  }
  if (endpoint !== YANDEX_ENDPOINT || region !== YANDEX_REGION) {
    throw configurationError("DOCUMENT_STORAGE_ENDPOINT_OR_REGION_INVALID");
  }

  const clientSdk = sdk || {
    S3Client,
    PutObjectCommand,
    HeadObjectCommand,
    GetObjectCommand,
    DeleteObjectCommand,
    CopyObjectCommand,
    getSignedUrl
  };
  if (typeof clientSdk.S3Client !== "function" ||
      typeof clientSdk.getSignedUrl !== "function" ||
      !clientSdk.PutObjectCommand ||
      !clientSdk.HeadObjectCommand ||
      !clientSdk.GetObjectCommand ||
      !clientSdk.DeleteObjectCommand ||
      !clientSdk.CopyObjectCommand) {
    throw configurationError("DOCUMENT_STORAGE_SDK_DEPENDENCIES_REQUIRED");
  }

  const client = new clientSdk.S3Client({
    endpoint,
    region,
    credentials: { accessKeyId, secretAccessKey },
    maxAttempts: 2,
    // Avoid SDK-injected checksum headers that are not needed for this
    // presigned upload flow; the scanner computes the authoritative digest.
    requestChecksumCalculation: "WHEN_REQUIRED",
    responseChecksumValidation: "WHEN_REQUIRED"
  });

  const adapter = createS3CompatibleDocumentStorageAdapter({
    client,
    bucket,
    commands: {
      PutObjectCommand: clientSdk.PutObjectCommand,
      HeadObjectCommand: clientSdk.HeadObjectCommand,
      GetObjectCommand: clientSdk.GetObjectCommand,
      DeleteObjectCommand: clientSdk.DeleteObjectCommand,
      CopyObjectCommand: clientSdk.CopyObjectCommand
    },
    presignPutObject: (s3Client, command, options) => clientSdk.getSignedUrl(s3Client, command, options),
    presignGetObject: (s3Client, command, options) => clientSdk.getSignedUrl(s3Client, command, options),
    // Yandex documents aws:kms (not AES256) as the explicit S3 SSE option.
    // The test bucket has no customer-managed KMS key configured.
    serverSideEncryption: null,
    enabled: true
  });

  // DeleteObject on a versioned bucket may only add a delete marker. Guard
  // every deletion path here, not only the standalone cleanup process.
  return Object.freeze({
    ...adapter,
    deleteObject: async args => {
      if (String(env.DOCUMENT_STORAGE_VERSIONING_MODE || "").trim().toLowerCase() !== "disabled")
        throw configurationError("DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED");
      return adapter.deleteObject(args);
    },
    deleteOrphanedPublishedObject: async args => {
      if (String(env.DOCUMENT_STORAGE_VERSIONING_MODE || "").trim().toLowerCase() !== "disabled")
        throw configurationError("DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED");
      return adapter.deleteOrphanedPublishedObject(args);
    }
  });
}

export const YANDEX_S3_DEFAULTS = Object.freeze({
  endpoint: YANDEX_ENDPOINT,
  region: YANDEX_REGION
});
