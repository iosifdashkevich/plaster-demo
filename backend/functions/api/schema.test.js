import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const schema = await readFile(new URL("../../schema.sql", import.meta.url), "utf8");

test("PostgreSQL reference schema stores direct contact identifiers as ciphertext", () => {
  for (const column of ["name_cipher", "contact_cipher", "client_name_cipher", "client_phone_cipher", "email_cipher"]) {
    assert.match(schema, new RegExp("\\b" + column + "\\b"));
  }
  assert.doesNotMatch(schema, /client_phone_normalized\s+text/i);
  assert.doesNotMatch(schema, /client_name\s+text/i);
});

test("lead schema covers every server workflow status", () => {
  for (const status of ["submitted", "duplicate_check", "approved", "duplicate", "rejected", "needs_info", "transferred", "in_progress", "contract", "paid", "reward_due", "reward_paid", "closed"]) {
    assert.match(schema, new RegExp("'" + status + "'"));
  }
});

test("commission platform share is derived from pool and partner rate", () => {
  assert.match(schema, /platform_percent numeric\(5,2\) generated always as \(total_pool_percent - partner_percent\) stored/i);
  assert.match(schema, /round\(admin_amount,2\)=round\(estimate_amount\*platform_percent\/100,2\)/i);
  assert.doesNotMatch(schema, /admin_percent numeric\(5,2\) not null check \(admin_percent between 3 and 5\)/i);
});

test("schema includes session revocation and append-only event records", () => {
  assert.match(schema, /create table if not exists auth_sessions/i);
  assert.match(schema, /revoked_at timestamptz/i);
  assert.match(schema, /create table if not exists lead_status_events/i);
  assert.match(schema, /create table if not exists audit_log/i);
});

test("notifications are user-scoped and separate from client PII and ledger events", () => {
  assert.match(schema, /create table if not exists user_notifications/i);
  assert.match(schema, /recipient_user_id uuid not null references users\(user_id\)/i);
  assert.match(schema, /recipient_role text not null check \(recipient_role in \('admin','partner','company'\)\)/i);
  assert.match(schema, /where read_at is null/i);
  assert.match(schema, /dedupe_key text unique/i);
  assert.doesNotMatch(schema.slice(schema.indexOf("create table if not exists user_notifications"), schema.indexOf("create table if not exists audit_log")), /client_phone|client_name|contact_cipher|email_cipher/i);
});

test("platform remainder migration preflights legacy rows and guards constraints idempotently", async () => {
  const migration = await readFile(new URL("../../migrations/20261210_platform_remainder_commission.sql", import.meta.url), "utf8");
  assert.match(migration, /add column if not exists platform_percent[\\s\\S]*generated always as \\(total_pool_percent - partner_percent\\) stored/i);
  assert.match(migration, /PLATFORM_REMAINDER_MIGRATION_REQUIRES_RECONCILIATION/);
  assert.match(migration, /select count\\(\\*\\) into invalid_rows[\\s\\S]*platform_percent not between 2 and 7/i);
  assert.match(migration, /if not exists\\(select 1 from pg_constraint[\\s\\S]*deal_commission_platform_amount_match/i);
  assert.match(migration, /admin_percent drop not null/i);
  assert.doesNotMatch(migration, /update public\\.deal_commission_terms/i);
});

test("notifications migration is role-scoped and stores no client contact data", async () => {
  const migration = await readFile(new URL("../../migrations/20261210_user_notifications.sql", import.meta.url), "utf8");
  assert.match(migration, /create table if not exists user_notifications/i);
  assert.match(migration, /recipient_user_id uuid not null references users\\(user_id\\) on delete cascade/i);
  assert.match(migration, /recipient_role text not null check \\(recipient_role in \\('admin','partner','company'\\)\\)/i);
  assert.match(migration, /dedupe_key text unique/i);
  assert.match(migration, /where read_at is null/i);
  assert.doesNotMatch(migration, /client_phone|client_name|contact_cipher|email_cipher/i);
});
