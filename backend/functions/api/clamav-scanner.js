import net from "node:net";
import crypto from "node:crypto";

const MAX_DOCUMENT_BYTES = 15 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 30_000;
const CONTENT_SIGNATURES = Object.freeze([
  { type: "application/pdf", test: b => b.length >= 5 && b.subarray(0, 5).toString("ascii") === "%PDF-" },
  { type: "image/jpeg", test: b => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  { type: "image/png", test: b => b.length >= 8 && b.subarray(0, 8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a])) },
  { type: "image/webp", test: b => b.length >= 12 && b.subarray(0, 4).toString("ascii") === "RIFF" && b.subarray(8, 12).toString("ascii") === "WEBP" }
]);

function scannerError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function detectContentType(prefix) {
  return CONTENT_SIGNATURES.find(signature => signature.test(prefix))?.type || null;
}

/**
 * ClamAV daemon adapter using the INSTREAM protocol.
 * The daemon must be reachable only over a private, trusted network or a
 * mutually authenticated tunnel. clamd TCP is not an authenticated public API.
 *
 * readObject must return a fresh async-iterable byte stream for the private
 * quarantine object. Object keys and document bytes are never logged.
 */
export function createClamAvScanObject({
  readObject,
  host,
  port = 3310,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBytes = MAX_DOCUMENT_BYTES,
  connect = net.createConnection
} = {}) {
  if (typeof readObject !== "function") throw scannerError("CLAMAV_OBJECT_READER_REQUIRED");
  if (typeof host !== "string" || !host.trim()) throw scannerError("CLAMAV_HOST_REQUIRED");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw scannerError("CLAMAV_PORT_INVALID");
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 120000) throw scannerError("CLAMAV_TIMEOUT_INVALID");
  if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_DOCUMENT_BYTES) throw scannerError("CLAMAV_MAX_BYTES_INVALID");

  return async function scanObject({ objectKey, expectedContentType, expectedContentLength } = {}) {
    if (typeof objectKey !== "string" || !objectKey.startsWith("quarantine/")) throw scannerError("CLAMAV_OBJECT_KEY_INVALID");
    if (!Number.isSafeInteger(expectedContentLength) || expectedContentLength < 1 || expectedContentLength > maxBytes) throw scannerError("CLAMAV_OBJECT_LENGTH_INVALID");

    const source = await readObject({ objectKey });
    if (!source || typeof source[Symbol.asyncIterator] !== "function") throw scannerError("CLAMAV_OBJECT_STREAM_INVALID");

    const socket = connect({ host: host.trim(), port });
    let fatalError = null;
    const abortSource = error => {
      if (!fatalError) fatalError = error;
      if (typeof source.destroy === "function" && !source.destroyed) source.destroy();
    };
    const digest = crypto.createHash("sha256");
    let bytesRead = 0;
    let prefix = Buffer.alloc(0);
    let response = "";
    let resolveResponse;
    let rejectResponse;
    const daemonResult = new Promise((resolve, reject) => {
      resolveResponse = resolve;
      rejectResponse = reject;
    });
    // A scan can fail before the daemon responds (for example, malformed file
    // signature or truncated object). Attach a rejection observer immediately
    // so that early validation failures never leak an unhandled promise.
    daemonResult.catch(function ignoreEarlyDaemonFailure() {});
    const timer = setTimeout(() => {
      const error = scannerError("CLAMAV_TIMEOUT");
      abortSource(error);
      rejectResponse(error);
      socket.destroy();
    }, timeoutMs);

    socket.setEncoding("utf8");
    socket.on("data", chunk => {
      response += chunk;
      if (response.length > 4096) {
        const error = scannerError("CLAMAV_RESPONSE_INVALID");
        abortSource(error);
        socket.destroy();
        rejectResponse(error);
        return;
      }
      if (response.includes("\0")) resolveResponse(response.slice(0, response.indexOf("\0")));
    });
    socket.on("error", () => {
      const error = scannerError("CLAMAV_CONNECTION_FAILED");
      abortSource(error);
      rejectResponse(error);
    });
    socket.on("close", () => {
      if (!response.includes("\0")) {
        const error = scannerError("CLAMAV_RESPONSE_TRUNCATED");
        abortSource(error);
        rejectResponse(error);
      }
    });

    try {
      await Promise.race([
        new Promise((resolve, reject) => {
          socket.once("connect", resolve);
          socket.once("error", () => reject(scannerError("CLAMAV_CONNECTION_FAILED")));
          socket.once("close", () => reject(scannerError("CLAMAV_CONNECTION_FAILED")));
        }),
        daemonResult
      ]);
      socket.write(Buffer.from("zINSTREAM\0", "ascii"));

      for await (const value of source) {
        const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
        if (!chunk.length) continue;
        bytesRead += chunk.length;
        if (bytesRead > maxBytes || bytesRead > expectedContentLength) throw scannerError("CLAMAV_OBJECT_TOO_LARGE");
        digest.update(chunk);
        if (prefix.length < 32) prefix = Buffer.concat([prefix, chunk.subarray(0, 32 - prefix.length)]);
        const size = Buffer.alloc(4);
        size.writeUInt32BE(chunk.length, 0);
        const canContinue = socket.write(Buffer.concat([size, chunk]));
        if (!canContinue) {
          await new Promise((resolve, reject) => {
            socket.once("drain", resolve);
            socket.once("error", () => reject(scannerError("CLAMAV_CONNECTION_FAILED")));
          });
        }
      }

      if (fatalError) throw fatalError;
      if (bytesRead !== expectedContentLength) throw scannerError("CLAMAV_OBJECT_LENGTH_MISMATCH");
      const detectedContentType = detectContentType(prefix);
      if (!detectedContentType || detectedContentType !== expectedContentType) throw scannerError("CLAMAV_CONTENT_TYPE_MISMATCH");
      socket.write(Buffer.alloc(4));
      const answer = await daemonResult;
      const sha256Hex = digest.digest("hex");
      if (answer === "stream: OK") return Object.freeze({ status: "clean", sha256Hex, detectedContentType });
      if (/^stream: .+ FOUND$/.test(answer)) return Object.freeze({ status: "infected", sha256Hex, detectedContentType });
      throw scannerError("CLAMAV_RESPONSE_INVALID");
    } catch (error) {
      abortSource(fatalError || error);
      socket.destroy();
      const failure = fatalError || error;
      throw failure?.code ? failure : scannerError("CLAMAV_SCAN_FAILED");
    } finally {
      clearTimeout(timer);
      if (!socket.destroyed) socket.end();
    }
  };
}
