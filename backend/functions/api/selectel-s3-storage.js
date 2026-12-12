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

const SELECTEL_ENDPOINT = "https://s3.ru-6.storage.selcloud.ru";
const SELECTEL_REGION = "ru-6";
const BUCKET_PATTERN = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

function configurationError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

/**
 * Selectel S3 adapter. The provider-neutral storage adapter continues to own
 * document lifecycle, quarantine, validation and authorization boundaries.
 * Credentials are read exclusively from backend environment variables.
 */
export function createSelectelS3DocumentStorageAdapter({ env = process.env, sdk } = {}) {
  const provider = String(env.DOCUMENT_STORAGE_PROVIDER || "").trim().toLowerCase();
  if (!provider) return createDisabledDocumentStorageAdapter();
  if (provider !== "selectel_s3") throw configurationError("DOCUMENT_STORAGE_PROVIDER_UNSUPPORTED");

  const bucket = String(env.DOCUMENT_STORAGE_BUCKET || "").trim();
  const accessKeyId = String(env.DOCUMENT_STORAGE_ACCESS_KEY_ID || "").trim();
  const secretAccessKey = String(env.DOCUMENT_STORAGE_SECRET_ACCESS_KEY || "");
  const endpoint = String(env.DOCUMENT_STORAGE_ENDPOINT || SELECTEL_ENDPOINT).trim();
  const region = String(env.DOCUMENT_STORAGE_REGION || SELECTEL_REGION).trim();

  if (!bucket || !BUCKET_PATTERN.test(bucket) || !accessKeyId || !secretAccessKey) {
    throw configurationError("DOCUMENT_STORAGE_CONFIGURATION_INCOMPLETE");
  }
  // Pin the first integration to the documented Moscow ru-6 endpoint. A different
  // pool/endpoint must be added deliberately after its endpoint is verified.
  if (endpoint !== SELECTEL_ENDPOINT || region !== SELECTEL_REGION) {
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
    forcePathStyle: false,
    credentials: { accessKeyId, secretAccessKey },
    maxAttempts: 2,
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
    // Selectel S3 API does not expose bucket-side encryption configuration.
    // Keep encryption/provider settings out of requests until verified.
    serverSideEncryption: null,
    enabled: true
  });

  // Ordinary DeleteObject is not physical erasure on a versioned bucket.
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

export const SELECTEL_S3_DEFAULTS = Object.freeze({
  endpoint: SELECTEL_ENDPOINT,
  region: SELECTEL_REGION
});
