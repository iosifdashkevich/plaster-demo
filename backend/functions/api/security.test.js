import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createSecurity, hashPassword, verifyPassword, createOpaqueSessionToken, hashSessionToken } from "./security.js";

const key = () => crypto.randomBytes(32).toString("base64");

test("AES-256-GCM encrypts and decrypts personal data", () => {
  const security = createSecurity({ encryptionKey: key(), hmacKey: key() });
  const encrypted = security.encrypt("Client name");
  assert.notEqual(encrypted, "Client name");
  assert.equal(security.decrypt(encrypted), "Client name");
});

test("ciphertext tampering is rejected", () => {
  const security = createSecurity({ encryptionKey: key(), hmacKey: key() });
  const encrypted = security.encrypt("sensitive");
  const parts = encrypted.split(".");
  parts[3] = Buffer.from("tampered").toString("base64url");
  assert.throws(() => security.decrypt(parts.join(".")));
});

test("contact hashes are keyed and stable", () => {
  const hmacKey = key();
  const security = createSecurity({ encryptionKey: key(), hmacKey });
  assert.equal(security.contactHash("+7 (999) 123-45-67"), security.contactHash("+79991234567"));
  assert.notEqual(security.contactHash("79991234567"), createSecurity({ encryptionKey: key(), hmacKey: key() }).contactHash("79991234567"));
});

test("passwords use scrypt and verify without storing plaintext", async () => {
  const hash = await hashPassword("VeryLongStrongPassword!2026");
  assert.notEqual(hash, "VeryLongStrongPassword!2026");
  assert.equal(await verifyPassword("VeryLongStrongPassword!2026", hash), true);
  assert.equal(await verifyPassword("incorrect-password", hash), false);
  await assert.rejects(() => hashPassword("short"), /PASSWORD_POLICY/);
});

test("session token is opaque and stored as a hash", () => {
  const token = createOpaqueSessionToken();
  assert.ok(token.length >= 40);
  assert.notEqual(hashSessionToken(token), token);
  assert.equal(hashSessionToken(token), hashSessionToken(token));
});
