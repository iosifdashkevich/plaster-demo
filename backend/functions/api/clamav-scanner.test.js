import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { Readable } from "node:stream";
import { createClamAvScanObject } from "./clamav-scanner.js";

const pdf = Buffer.from("%PDF-1.7\\nOBEKTIKA test fixture");

async function fakeClamd(answer) {
  const server = net.createServer(socket => {
    let buffer = Buffer.alloc(0);
    let commandRead = false;
    let replied = false;
    socket.on("data", chunk => {
      if (replied) return;
      buffer = Buffer.concat([buffer, chunk]);
      if (!commandRead) {
        const terminator = buffer.indexOf(0);
        if (terminator < 0) return;
        const command = buffer.subarray(0, terminator).toString("ascii");
        if (command !== "zINSTREAM") {
          socket.destroy();
          return;
        }
        buffer = buffer.subarray(terminator + 1);
        commandRead = true;
      }
      while (commandRead && buffer.length >= 4) {
        const frameLength = buffer.readUInt32BE(0);
        if (frameLength === 0) {
          replied = true;
          socket.end(Buffer.from(answer + "\0", "utf8"));
          return;
        }
        if (buffer.length < 4 + frameLength) return;
        buffer = buffer.subarray(4 + frameLength);
      }
    });
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  return { host: "127.0.0.1", port: server.address().port, close: () => new Promise(resolve => server.close(resolve)) };
}

test("ClamAV INSTREAM returns clean with computed digest", async () => {
  const daemon = await fakeClamd("stream: OK");
  try {
    const scanObject = createClamAvScanObject({
      host: daemon.host, port: daemon.port,
      readObject: async () => Readable.from([pdf.subarray(0, 7), pdf.subarray(7)])
    });
    const result = await scanObject({
      objectKey: "quarantine/123e4567-e89b-42d3-a456-426614174000/123e4567-e89b-42d3-a456-426614174001",
      expectedContentType: "application/pdf",
      expectedContentLength: pdf.length
    });
    assert.equal(result.status, "clean");
    assert.match(result.sha256Hex, /^[a-f0-9]{64}$/);
    assert.equal(result.detectedContentType, "application/pdf");
  } finally { await daemon.close(); }
});

test("ClamAV FOUND result is never treated as clean", async () => {
  const daemon = await fakeClamd("stream: Eicar-Test-Signature FOUND");
  try {
    const scanObject = createClamAvScanObject({
      host: daemon.host, port: daemon.port,
      readObject: async () => Readable.from([pdf])
    });
    const result = await scanObject({
      objectKey: "quarantine/123e4567-e89b-42d3-a456-426614174000/123e4567-e89b-42d3-a456-426614174001",
      expectedContentType: "application/pdf",
      expectedContentLength: pdf.length
    });
    assert.equal(result.status, "infected");
  } finally { await daemon.close(); }
});

test("unsupported or mismatched file signatures fail before daemon acceptance", async () => {
  const daemon = await fakeClamd("stream: OK");
  try {
    const scanObject = createClamAvScanObject({
      host: daemon.host, port: daemon.port,
      readObject: async () => Readable.from([Buffer.from("not a PDF")])
    });
    await assert.rejects(scanObject({
      objectKey: "quarantine/123e4567-e89b-42d3-a456-426614174000/123e4567-e89b-42d3-a456-426614174001",
      expectedContentType: "application/pdf",
      expectedContentLength: 9
    }), { code: "CLAMAV_CONTENT_TYPE_MISMATCH" });
  } finally { await daemon.close(); }
});

test("ClamAV adapter rejects an object stream whose byte count differs from HEAD metadata", async () => {
  const daemon = await fakeClamd("stream: OK");
  try {
    const scanObject = createClamAvScanObject({
      host: daemon.host, port: daemon.port,
      readObject: async () => Readable.from([pdf])
    });
    await assert.rejects(scanObject({
      objectKey: "quarantine/123e4567-e89b-42d3-a456-426614174000/123e4567-e89b-42d3-a456-426614174001",
      expectedContentType: "application/pdf",
      expectedContentLength: pdf.length + 1
    }), { code: "CLAMAV_OBJECT_LENGTH_MISMATCH" });
  } finally { await daemon.close(); }
});


test("ClamAV timeout aborts a stalled quarantine object stream", async () => {
  const daemon = await fakeClamd("stream: OK");
  let source;
  let destroyed = false;
  try {
    const scanObject = createClamAvScanObject({
      host: daemon.host,
      port: daemon.port,
      timeoutMs: 1000,
      readObject: async () => {
        source = new Readable({ read() {} });
        source.on("close", () => { destroyed = true; });
        return source;
      }
    });
    await assert.rejects(scanObject({
      objectKey: "quarantine/123e4567-e89b-42d3-a456-426614174000/123e4567-e89b-42d3-a456-426614174001",
      expectedContentType: "application/pdf",
      expectedContentLength: pdf.length
    }), { code: "CLAMAV_TIMEOUT" });
    assert.equal(source.destroyed, true);
    assert.equal(destroyed, true);
  } finally { await daemon.close(); }
});


test("ClamAV disconnect aborts a stalled quarantine object stream immediately", async () => {
  const server = net.createServer(socket => socket.destroy());
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const source = new Readable({ read() {} });
  try {
    const scanObject = createClamAvScanObject({
      host: "127.0.0.1",
      port: server.address().port,
      timeoutMs: 5000,
      readObject: async () => source
    });
    await assert.rejects(scanObject({
      objectKey: "quarantine/123e4567-e89b-42d3-a456-426614174000/123e4567-e89b-42d3-a456-426614174001",
      expectedContentType: "application/pdf",
      expectedContentLength: pdf.length
    }), error => ["CLAMAV_CONNECTION_FAILED", "CLAMAV_RESPONSE_TRUNCATED"].includes(error.code));
    assert.equal(source.destroyed, true);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});
