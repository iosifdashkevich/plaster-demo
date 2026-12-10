import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration = await readFile(new URL("../../migrations/20261214_account_email_identity.sql", import.meta.url), "utf8");

test("account email identity migration makes email the only login and preserves encrypted phone contacts", () => {
  assert.match(migration, /add column if not exists login_hash text/i);
  assert.match(migration, /add column if not exists login_cipher text/i);
  assert.match(migration, /add column if not exists phone_cipher text/i);
  assert.match(migration, /set login_hash = coalesce\\(login_hash, email_hash\\)/i);
  assert.match(migration, /phone_cipher = coalesce\\(u\\.phone_cipher, p\\.contact_cipher\\)/i);
  assert.match(migration, /join partner_applications a on a\\.application_id = i\\.application_id/i);
  assert.match(migration, /join partners p on p\\.contact_hash = i\\.contact_hash/i);
  assert.match(migration, /set login_hash = e\\.email_hash,[\\s\\S]*email_hash = e\\.email_hash/i);
  assert.match(migration, /email_verified_at = null/i);
  assert.match(migration, /having count\\(distinct p\\.user_id\\) = 1/i);
  assert.match(migration, /alter column login_hash set not null/i);
  assert.match(migration, /alter column email_hash drop not null/i);
  assert.match(migration, /create unique index if not exists users_login_hash_unique_idx/i);
});

test("email tokens are single-purpose, hashed, expiring and single-use", () => {
  assert.match(migration, /token_hash text not null unique/i);
  assert.match(migration, /purpose in \\('verify_email','password_reset'\\)/i);
  assert.match(migration, /expires_at timestamptz not null/i);
  assert.match(migration, /consumed_at timestamptz/i);
  assert.match(migration, /references users\\(user_id\\) on delete cascade/i);
  assert.doesNotMatch(migration, /token_plaintext|raw_token|token_value/i);
});

test("transactional outbox stores encrypted payload fields and provider metadata only", () => {
  const section = migration.slice(migration.indexOf("create table if not exists transactional_email_outbox"));
  assert.match(section, /recipient_cipher text not null/i);
  assert.match(section, /subject_cipher text not null/i);
  assert.match(section, /text_cipher text not null/i);
  assert.match(section, /provider_message_id text/i);
  assert.match(section, /last_error_code text/i);
  assert.doesNotMatch(section, /recipient_email text|recipient_phone text|body_plaintext/i);
});
