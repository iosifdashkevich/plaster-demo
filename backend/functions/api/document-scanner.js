const MAX_DOCUMENT_BYTES = 15 * 1024 * 1024;
const ALLOWED_CONTENT_TYPES = new Set(["application/pdf","image/jpeg","image/png","image/webp"]);
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
function scannerError(code) { const error = new Error(code); error.code = code; return error; }
function validQuarantineKey(value) {
  if (typeof value !== "string") return false;
  const parts = value.split("/");
  return parts.length === 3 && parts[0] === "quarantine" &&
    UUID_PATTERN.test(parts[1]) && UUID_PATTERN.test(parts[2]);
}

/**
 * Fail-closed malware/content-inspection boundary.
 * The injected provider must read the private quarantine object and inspect its
 * bytes; metadata supplied by the browser is never treated as scan evidence.
 */
export function createDisabledDocumentScanner(reason = "DOCUMENT_SCANNER_NOT_CONFIGURED") {
  return Object.freeze({
    enabled: false,
    scanQuarantineObject: async () => { throw scannerError(reason); }
  });
}

export function createDocumentScannerAdapter({ scanObject, enabled = false } = {}) {
  if (!enabled) return createDisabledDocumentScanner();
  if (typeof scanObject !== "function") throw scannerError("DOCUMENT_SCANNER_DEPENDENCY_REQUIRED");

  async function scanQuarantineObject({ objectKey, expectedContentType, expectedContentLength } = {}) {
    if (!validQuarantineKey(objectKey)) throw scannerError("DOCUMENT_SCAN_OBJECT_KEY_INVALID");
    if (!ALLOWED_CONTENT_TYPES.has(expectedContentType)) throw scannerError("DOCUMENT_SCAN_CONTENT_TYPE_UNSUPPORTED");
    if (!Number.isSafeInteger(expectedContentLength) || expectedContentLength < 1 || expectedContentLength > MAX_DOCUMENT_BYTES) {
      throw scannerError("DOCUMENT_SCAN_CONTENT_LENGTH_INVALID");
    }

    const result = await scanObject(Object.freeze({ objectKey, expectedContentType, expectedContentLength }));
    if (!result || !["clean", "infected", "error"].includes(result.status)) {
      throw scannerError("DOCUMENT_SCAN_RESULT_INVALID");
    }
    if (!SHA256_PATTERN.test(result.sha256Hex || "")) throw scannerError("DOCUMENT_SCAN_DIGEST_INVALID");
    if (result.status === "error") {
      return Object.freeze({ status: "error", sha256Hex: result.sha256Hex, detectedContentType: null });
    }
    if (!ALLOWED_CONTENT_TYPES.has(result.detectedContentType)) throw scannerError("DOCUMENT_SCAN_DETECTED_TYPE_UNSUPPORTED");
    if (result.status === "clean" && result.detectedContentType !== expectedContentType) {
      throw scannerError("DOCUMENT_SCAN_CONTENT_TYPE_MISMATCH");
    }
    return Object.freeze({
      status: result.status,
      sha256Hex: result.sha256Hex,
      detectedContentType: result.detectedContentType
    });
  }

  return Object.freeze({ enabled: true, scanQuarantineObject });
}
