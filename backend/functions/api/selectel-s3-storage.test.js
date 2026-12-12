import test from "node:test";
import assert from "node:assert/strict";
import { createSelectelS3DocumentStorageAdapter, SELECTEL_S3_DEFAULTS } from "./selectel-s3-storage.js";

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
      getSignedUrl: async (client, command, options) => { signed.push({client,command,options}); return "https://obektika-test.s3.ru-6.storage.selcloud.ru/signed"; }
    }
  };
}

const validEnv = {
  DOCUMENT_STORAGE_PROVIDER: "selectel_s3",
  DOCUMENT_STORAGE_BUCKET: "obektika-documents-test",
  DOCUMENT_STORAGE_ACCESS_KEY_ID: "test-access-key-id",
  DOCUMENT_STORAGE_SECRET_ACCESS_KEY: "test-secret-access-key"
};

test("Selectel provider remains disabled when no provider is selected", async () => {
  const storage = createSelectelS3DocumentStorageAdapter({ env: {}, sdk: fakeSdk().sdk });
  assert.equal(storage.enabled, false);
  await assert.rejects(storage.createQuarantineUpload({}), /STORAGE_NOT_CONFIGURED/);
});

test("Selectel provider rejects unknown providers and incomplete secrets", () => {
  assert.throws(() => createSelectelS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_PROVIDER: "aws_s3" }, sdk: fakeSdk().sdk
  }), /DOCUMENT_STORAGE_PROVIDER_UNSUPPORTED/);
  assert.throws(() => createSelectelS3DocumentStorageAdapter({
    env: { DOCUMENT_STORAGE_PROVIDER: "selectel_s3", DOCUMENT_STORAGE_BUCKET: validEnv.DOCUMENT_STORAGE_BUCKET }, sdk: fakeSdk().sdk
  }), /DOCUMENT_STORAGE_CONFIGURATION_INCOMPLETE/);
});

test("Selectel provider pins the verified Moscow ru-6 endpoint and signing region", () => {
  const { sdk } = fakeSdk();
  assert.throws(() => createSelectelS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_ENDPOINT: "http://s3.ru-6.storage.selcloud.ru" }, sdk
  }), /DOCUMENT_STORAGE_ENDPOINT_OR_REGION_INVALID/);
  assert.throws(() => createSelectelS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_REGION: "us-east-1" }, sdk
  }), /DOCUMENT_STORAGE_ENDPOINT_OR_REGION_INVALID/);
  assert.deepEqual(SELECTEL_S3_DEFAULTS, {
    endpoint: "https://s3.ru-6.storage.selcloud.ru",
    region: "ru-6"
  });
});

test("Selectel adapter signs private quarantine uploads with If-None-Match", async () => {
  const { sdk, clients, signed } = fakeSdk();
  const storage = createSelectelS3DocumentStorageAdapter({ env: validEnv, sdk });
  assert.equal(storage.enabled, true);
  assert.equal(clients.length, 1);
  assert.equal(clients[0].options.endpoint, SELECTEL_S3_DEFAULTS.endpoint);
  assert.equal(clients[0].options.region, "ru-6");
  assert.equal(clients[0].options.forcePathStyle, false);
  assert.deepEqual(clients[0].options.credentials, {
    accessKeyId: "test-access-key-id",
    secretAccessKey: "test-secret-access-key"
  });

  const upload = await storage.createQuarantineUpload({
    documentId: "11111111-1111-4111-8111-111111111111",
    versionId: "22222222-2222-4222-8222-222222222222",
    contentType: "application/pdf",
    contentLength: 1024,
    authorized: true
  });
  assert.equal(upload.objectKey, "quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222");
  assert.match(upload.uploadUrl, /^https:\/\//);
  assert.deepEqual(upload.requiredHeaders, { "content-type": "application/pdf", "if-none-match": "*" });
  assert.equal(signed[0].command.input.IfNoneMatch, "*");
  assert.equal(signed[0].command.input.ServerSideEncryption, undefined);
});

test("Selectel adapter blocks object deletion until versioning is explicitly disabled", async () => {
  const { sdk, clients } = fakeSdk();
  const storage = createSelectelS3DocumentStorageAdapter({ env: validEnv, sdk });
  const objectKey = "quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222";
  await assert.rejects(storage.deleteObject({ objectKey, privileged: true }),
    /DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED/);
  assert.equal(clients[0].commands.some(command => command instanceof sdk.DeleteObjectCommand), false);
  const confirmed = createSelectelS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_VERSIONING_MODE: "disabled" }, sdk
  });
  await confirmed.deleteObject({ objectKey, privileged: true });
  assert.equal(clients[1].commands.filter(command => command instanceof sdk.DeleteObjectCommand).length, 1);
});

test("Selectel adapter signs downloads only for released private documents", async () => {
  const { sdk, signed } = fakeSdk();
  const storage = createSelectelS3DocumentStorageAdapter({ env: validEnv, sdk });
  await assert.rejects(storage.createPrivateDownloadUrl({
    objectKey: "documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
    authorized: true, scanStatus: "pending", reviewStatus: "approved"
  }), /STORAGE_DOCUMENT_NOT_RELEASED/);
  const result = await storage.createPrivateDownloadUrl({
    objectKey: "documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
    authorized: true, scanStatus: "not_scanned", reviewStatus: "approved"
  });
  assert.match(result.downloadUrl, /^https:\/\//);
  assert.equal(signed.length, 1);
  assert.equal(signed[0].options.expiresIn, 60);
});

test("Selectel adapter guards orphaned published-object deletion until bucket versioning is explicitly disabled", async () => {
  const { sdk, clients } = fakeSdk();
  const key = "documents/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222";
  const storage = createSelectelS3DocumentStorageAdapter({ env: validEnv, sdk });
  await assert.rejects(storage.deleteOrphanedPublishedObject({ objectKey: key, privileged: true }),
    /DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED/);
  assert.equal(clients[0].commands.some(command => command instanceof sdk.DeleteObjectCommand), false);
  const confirmed = createSelectelS3DocumentStorageAdapter({
    env: { ...validEnv, DOCUMENT_STORAGE_VERSIONING_MODE: "disabled" }, sdk
  });
  await confirmed.deleteOrphanedPublishedObject({ objectKey: key, privileged: true });
  assert.equal(clients[1].commands.filter(command => command instanceof sdk.DeleteObjectCommand).length, 1);
});
