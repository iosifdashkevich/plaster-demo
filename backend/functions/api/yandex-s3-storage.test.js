import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createYandexS3DocumentStorageAdapter, YANDEX_S3_DEFAULTS } from "./yandex-s3-storage.js";

function fakeSdk() {
  const clients = [];
  class S3Client {
    constructor(options) { this.options = options; clients.push(this); this.commands = []; }
    async send(command) {
      this.commands.push(command);
      if (command instanceof GetObjectCommand) return { Body: { async *[Symbol.asyncIterator]() { yield Buffer.from("private quarantine stream"); } } };
      if (command instanceof HeadObjectCommand) return { ContentLength: 1024, ContentType: "application/pdf" };
      return {};
    }
  }
  class PutObjectCommand { constructor(input) { this.input = input; } }
  class HeadObjectCommand { constructor(input) { this.input = input; } }
  class GetObjectCommand { constructor(input) { this.input = input; } }
  class DeleteObjectCommand { constructor(input) { this.input = input; } }
  class CopyObjectCommand { constructor(input) { this.input = input; } }
  const signed = [];
  return {
    clients, signed,
    sdk: { S3Client, PutObjectCommand, HeadObjectCommand, GetObjectCommand, DeleteObjectCommand, CopyObjectCommand,
      getSignedUrl: async (client, command, options) => { signed.push({client,command,options}); return "https://obektika-documents-2026.storage.yandexcloud.net/signed"; }
    }
  };
}

const validEnv = {
  DOCUMENT_STORAGE_PROVIDER: "yandex_s3",
  DOCUMENT_STORAGE_BUCKET: "obektika-documents-2026",
  DOCUMENT_STORAGE_ACCESS_KEY_ID: "test-access-key-id",
  DOCUMENT_STORAGE_SECRET_ACCESS_KEY: "test-secret-access-key"
};

test("Yandex bucket CORS config permits only the signed browser upload flow", async () => {
  const config = JSON.parse(await readFile(new URL("../../yandex-object-storage-cors.json", import.meta.url), "utf8"));
  assert.equal(config.CORSRules.length, 1);
  const [rule] = config.CORSRules;
  assert.deepEqual(rule.AllowedMethods, ["PUT"]);
  assert.deepEqual(rule.AllowedHeaders, ["Content-Type", "If-None-Match"]);
  assert.deepEqual(rule.AllowedOrigins, [
    "https://iosifdashkevich.github.io",
    "https://obektika.ru",
    "https://www.obektika.ru",
    "https://partner.obektika.ru",
    "https://company.obektika.ru",
    "https://admin.obektika.ru"
  ]);
  assert.equal(rule.AllowedOrigins.includes("*"), false);
  assert.equal(rule.MaxAgeSeconds, 600);
});

test("Yandex S3 provider remains disabled when no provider is selected", async () => {
  const storage = createYandexS3DocumentStorageAdapter({ env: {}, sdk: fakeSdk().sdk });
  assert.equal(storage.enabled, false);
  await assert.rejects(storage.createQuarantineUpload({}), /STORAGE_NOT_CONFIGURED/);
});

test("Yandex S3 provider rejects unknown providers and incomplete secrets", () => {
  assert.throws(() => createYandexS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_PROVIDER: "aws_s3" }, sdk: fakeSdk().sdk
  }), /DOCUMENT_STORAGE_PROVIDER_UNSUPPORTED/);
  assert.throws(() => createYandexS3DocumentStorageAdapter({
    env: { DOCUMENT_STORAGE_PROVIDER: "yandex_s3", DOCUMENT_STORAGE_BUCKET: validEnv.DOCUMENT_STORAGE_BUCKET }, sdk: fakeSdk().sdk
  }), /DOCUMENT_STORAGE_CONFIGURATION_INCOMPLETE/);
});

test("Yandex S3 provider pins the official endpoint and region", () => {
  const { sdk } = fakeSdk();
  assert.throws(() => createYandexS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_ENDPOINT: "http://storage.yandexcloud.net" }, sdk
  }), /DOCUMENT_STORAGE_ENDPOINT_OR_REGION_INVALID/);
  assert.throws(() => createYandexS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_REGION: "us-east-1" }, sdk
  }), /DOCUMENT_STORAGE_ENDPOINT_OR_REGION_INVALID/);
  assert.deepEqual(YANDEX_S3_DEFAULTS, {
    endpoint: "https://storage.yandexcloud.net",
    region: "ru-central1"
  });
});

test("Yandex S3 adapter builds a private S3 client and signs quarantine uploads", async () => {
  const { sdk, clients, signed } = fakeSdk();
  const storage = createYandexS3DocumentStorageAdapter({ env: validEnv, sdk });
  assert.equal(storage.enabled, true);
  assert.equal(clients.length, 1);
  assert.equal(clients[0].options.endpoint, "https://storage.yandexcloud.net");
  assert.equal(clients[0].options.region, "ru-central1");
  assert.deepEqual(clients[0].options.credentials, {
    accessKeyId: "test-access-key-id",
    secretAccessKey: "test-secret-access-key"
  });
  assert.equal(clients[0].options.maxAttempts, 2);

  const documentId = "11111111-1111-4111-8111-111111111111";
  const versionId = "22222222-2222-4222-8222-222222222222";
  const upload = await storage.createQuarantineUpload({
    documentId, versionId, contentType: "application/pdf", contentLength: 1024, authorized: true
  });
  assert.equal(upload.objectKey, `quarantine/${documentId}/${versionId}`);
  assert.match(upload.uploadUrl, /^https:\/\//);
  assert.equal(signed.length, 1);
  assert.equal(signed[0].options.expiresIn, 120);
  assert.equal(signed[0].command.input.Bucket, "obektika-documents-2026");
  assert.equal(signed[0].command.input.ServerSideEncryption, undefined);
  assert.equal(signed[0].command.input.IfNoneMatch, "*");
});

test("Yandex S3 adapter blocks every quarantine deletion until bucket versioning is explicitly disabled", async () => {
  const { sdk, clients } = fakeSdk();
  const storage = createYandexS3DocumentStorageAdapter({ env: validEnv, sdk });
  const key = "quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222";
  await assert.rejects(storage.deleteObject({ objectKey: key, privileged: true }),
    /DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED/);
  assert.equal(clients[0].commands.some(command => command instanceof sdk.DeleteObjectCommand), false);

  const confirmed = createYandexS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_VERSIONING_MODE: "disabled" }, sdk
  });
  await confirmed.deleteObject({ objectKey: key, privileged: true });
  assert.equal(clients[1].commands.filter(command => command instanceof sdk.DeleteObjectCommand).length, 1);
});

test("Yandex S3 adapter streams only explicitly authorized quarantine objects for malware scanning", async () => {
  const { sdk, clients } = fakeSdk();
  const storage = createYandexS3DocumentStorageAdapter({ env: validEnv, sdk });
  const documentId = "11111111-1111-4111-8111-111111111111";
  const versionId = "22222222-2222-4222-8222-222222222222";
  const key = `quarantine/${documentId}/${versionId}`;
  await assert.rejects(storage.readQuarantineObject({ objectKey: key, authorized: false }), /STORAGE_SCAN_READ_FORBIDDEN/);
  await assert.rejects(storage.readQuarantineObject({ objectKey: "documents/../../public", authorized: true }), /STORAGE_OBJECT_KEY_INVALID/);
  assert.equal(clients[0].commands.length, 0);
  const stream = await storage.readQuarantineObject({ objectKey: key, authorized: true });
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  assert.equal(Buffer.concat(chunks).toString(), "private quarantine stream");
  assert.ok(clients[0].commands[0] instanceof sdk.GetObjectCommand);
  assert.deepEqual(clients[0].commands[0].input, { Bucket: validEnv.DOCUMENT_STORAGE_BUCKET, Key: key });
});

test("Yandex S3 adapter signs downloads only for released private documents", async () => {
  const { sdk, signed } = fakeSdk();
  const storage = createYandexS3DocumentStorageAdapter({ env: validEnv, sdk });
  const documentId = "11111111-1111-4111-8111-111111111111";
  const versionId = "22222222-2222-4222-8222-222222222222";
  await assert.rejects(storage.createPrivateDownloadUrl({
    objectKey: `documents/${documentId}/${versionId}`, authorized: true,
    scanStatus: "pending", reviewStatus: "approved"
  }), /STORAGE_DOCUMENT_NOT_RELEASED/);
  const result = await storage.createPrivateDownloadUrl({
    objectKey: `documents/${documentId}/${versionId}`, authorized: true,
    scanStatus: "clean", reviewStatus: "approved"
  });
  assert.match(result.downloadUrl, /^https:\/\//);
  assert.equal(signed.length, 1);
  assert.equal(signed[0].options.expiresIn, 60);
});

test("Yandex adapter guards orphaned published-object deletion until bucket versioning is explicitly disabled", async () => {
  const { sdk, clients } = fakeSdk();
  const key = "documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222";
  const storage = createYandexS3DocumentStorageAdapter({ env: validEnv, sdk });
  await assert.rejects(storage.deleteOrphanedPublishedObject({ objectKey: key, privileged: true }),
    /DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED/);
  assert.equal(clients[0].commands.some(command => command instanceof sdk.DeleteObjectCommand), false);
  const confirmed = createYandexS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_VERSIONING_MODE: "disabled" }, sdk
  });
  await confirmed.deleteOrphanedPublishedObject({ objectKey: key, privileged: true });
  assert.equal(clients[1].commands.filter(command => command instanceof sdk.DeleteObjectCommand).length, 1);
});
