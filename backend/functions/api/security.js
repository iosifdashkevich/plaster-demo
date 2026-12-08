import crypto from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(crypto.scrypt);
const VERSION = "v1";

function decodeKey(value, name) {
  if (!value) throw new Error(`Missing secret: ${name}`);

  // Accept either a 32-byte key encoded as base64 or as 64 hexadecimal characters.
  // Hex is a common secret format in deployment dashboards and must not be
  // accidentally decoded as base64 (which produces the wrong byte length).
  if (/^[0-9a-fA-F]{64}$/.test(value)) {
    return Buffer.from(value, "hex");
  }

  const key = Buffer.from(value, "base64");
  if (key.length !== 32) {
    throw new Error(`${name} must be 32 bytes encoded as base64 or 64 hexadecimal characters`);
  }
  return key;
}

export function createSecurity({ encryptionKey, hmacKey }) {
  const aesKey = decodeKey(encryptionKey, "PII_ENCRYPTION_KEY");
  const lookupKey = decodeKey(hmacKey, "PII_LOOKUP_HMAC_KEY");

  function encrypt(value) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
    const ciphertext = Buffer.concat([cipher.update(String(value), "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return [VERSION, iv.toString("base64url"), tag.toString("base64url"), ciphertext.toString("base64url")].join(".");
  }

  function decrypt(encoded) {
    const [version, ivText, tagText, ciphertextText] = String(encoded).split(".");
    if (version !== VERSION || !ivText || !tagText || ciphertextText === undefined) throw new Error("INVALID_CIPHERTEXT");
    const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, Buffer.from(ivText, "base64url"));
    decipher.setAuthTag(Buffer.from(tagText, "base64url"));
    return Buffer.concat([decipher.update(Buffer.from(ciphertextText, "base64url")), decipher.final()]).toString("utf8");
  }

  function contactHash(value) {
    const raw = String(value).trim().toLowerCase();
    const normalized = raw.includes("@") ? "email:" + raw : "phone:" + raw.replace(/\D/g, "");
    return crypto.createHmac("sha256", lookupKey).update(normalized).digest("hex");
  }

  function hashOpaque(value) {
    return crypto.createHmac("sha256", lookupKey).update(String(value)).digest("hex");
  }

  return { encrypt, decrypt, contactHash, hashOpaque };
}

export async function hashPassword(password) {
  if (typeof password !== "string" || password.length < 12 || password.length > 256) {
    throw new Error("PASSWORD_POLICY");
  }
  const salt = crypto.randomBytes(16);
  const derived = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `scrypt$${salt.toString("base64url")}$${Buffer.from(derived).toString("base64url")}`;
}

export async function verifyPassword(password, encoded) {
  const [algorithm, saltText, hashText] = String(encoded).split("$");
  if (algorithm !== "scrypt" || !saltText || !hashText) return false;
  const expected = Buffer.from(hashText, "base64url");
  const actual = Buffer.from(await scrypt(String(password), Buffer.from(saltText, "base64url"), expected.length, {
    N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024
  }));
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

export function createOpaqueSessionToken() {
  return crypto.randomBytes(32).toString("base64url");
}

export function hashSessionToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}
