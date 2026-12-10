import test from "node:test";
import assert from "node:assert/strict";
import { createDisabledDocumentScanner, createDocumentScannerAdapter } from "./document-scanner.js";

const objectKey = "quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222";
const sha256Hex = "a".repeat(64);
const input = { objectKey, expectedContentType: "application/pdf", expectedContentLength: 1024 };

test("scanner is disabled by default and fails closed", async () => {
  const scanner = createDisabledDocumentScanner();
  assert.equal(scanner.enabled, false);
  await assert.rejects(scanner.scanQuarantineObject(input), /DOCUMENT_SCANNER_NOT_CONFIGURED/);
});

test("enabled scanner requires a real inspection provider", () => {
  assert.throws(() => createDocumentScannerAdapter({ enabled: true }), /DOCUMENT_SCANNER_DEPENDENCY_REQUIRED/);
});

test("scanner validates quarantine identity and upload bounds before reading", async () => {
  let calls = 0;
  const scanner = createDocumentScannerAdapter({ enabled: true, scanObject: async () => { calls++; return {}; } });
  await assert.rejects(scanner.scanQuarantineObject({ ...input, objectKey: "quarantine/../../public" }), /DOCUMENT_SCAN_OBJECT_KEY_INVALID/);
  await assert.rejects(scanner.scanQuarantineObject({ ...input, expectedContentType: "text/html" }), /DOCUMENT_SCAN_CONTENT_TYPE_UNSUPPORTED/);
  await assert.rejects(scanner.scanQuarantineObject({ ...input, expectedContentLength: 16 * 1024 * 1024 }), /DOCUMENT_SCAN_CONTENT_LENGTH_INVALID/);
  assert.equal(calls, 0);
});

test("clean scan returns only verified digest and detected MIME", async () => {
  let received;
  const scanner = createDocumentScannerAdapter({
    enabled: true,
    scanObject: async args => { received = args; return { status: "clean", sha256Hex, detectedContentType: "application/pdf" }; }
  });
  assert.deepEqual(await scanner.scanQuarantineObject(input), {
    status: "clean", sha256Hex, detectedContentType: "application/pdf"
  });
  assert.deepEqual(received, input);
});

test("infected and scanner-error outcomes can never be mistaken for clean", async () => {
  for (const result of [
    { status: "infected", sha256Hex, detectedContentType: "application/pdf" },
    { status: "error", sha256Hex }
  ]) {
    const scanner = createDocumentScannerAdapter({ enabled: true, scanObject: async () => result });
    const output = await scanner.scanQuarantineObject(input);
    assert.equal(output.status, result.status);
    assert.notEqual(output.status, "clean");
  }
});

test("scanner rejects malformed evidence and MIME mismatch", async () => {
  for (const result of [
    { status: "clean", sha256Hex: "not-a-digest", detectedContentType: "application/pdf" },
    { status: "clean", sha256Hex, detectedContentType: "application/pdf.exe" },
    { status: "clean", sha256Hex, detectedContentType: "image/png" },
    { status: "unknown", sha256Hex, detectedContentType: "application/pdf" }
  ]) {
    const scanner = createDocumentScannerAdapter({ enabled: true, scanObject: async () => result });
    await assert.rejects(scanner.scanQuarantineObject(input));
  }
});
